//! Declined welcomes (admission.md, 3.10 Welcomes, "A declined welcome",
//! and 3.17 Leave requests, "At a decliner"): the one commit, what a
//! restart finds, the acknowledgements a decliner takes and refuses, the
//! 30 days, the bound, and the welcomes and routes that meet a pending
//! decline.

use crate::advanced::{AdapterRegistry, DeviceBoundSlot, Engine, ManualClock, MemorySlot};
use crate::advanced::{MemoryStore, Platform};
use crate::checkpoints::CheckpointPolicy;
use crate::declines::{DeclineState, MAX_DECLINES};
use crate::device::WelcomeNews;
use crate::error::Error;
use crate::holding_tests::{Stoppable, granted, hold_many, welcome};
use crate::received::{Route, forged};
use crate::{Level, WelcomePolicy};
use frasil_admission::leave::LeaveDone;
use frasil_events::EventId;
use frasil_space::{HistoryMode, MemberRef, Via};
use frasil_store::tables::{Table, TableValue};
use std::sync::Arc;

/// The wall clock the devices start at: 2026-10-21.
const NOW: u64 = 1_792_540_800;

/// A peer the welcome named.
const PEER: &str = "https://peer.example";

async fn device(key: u8, clock: &Arc<ManualClock>) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone());
    Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device")
        .0
}

/// A device that holds unrequested welcomes, on a store that outlasts it,
/// and what opens it again.
async fn reopenable(key: u8, clock: &Arc<ManualClock>) -> (Engine, impl AsyncFn() -> Engine) {
    let store = Arc::new(MemoryStore::new());
    let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
    let platform = Platform::new(store, slot).with_clock(clock.clone());
    let registry = AdapterRegistry::with_builtins();
    let (engine, sealed) = Engine::create(platform.clone(), &[key; 32], registry.clone())
        .await
        .unwrap();
    engine.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let open = async move || {
        let engine = Engine::open(platform.clone(), &sealed, &[key; 32], registry.clone())
            .await
            .unwrap();
        engine.set_welcome_policy(WelcomePolicy::HoldUnrequested);
        engine
    };
    (engine, open)
}

/// A space `granter` grants `to` at `level`, which `to` holds: the space
/// and the grant.
async fn held(granter: &Engine, to: &Engine, level: Level) -> (EventId, EventId) {
    let (space, welcome, taken) = granted(granter, to, level).await;
    let _ = to.settle_received(&welcome, &taken, Ok(())).await;
    assert!(to.is_held(&space).await, "held");
    (space, welcome.event)
}

/// How `engine`'s decline of `space` stands, if it keeps one.
async fn state_of(engine: &Engine, space: EventId) -> Option<DeclineState> {
    engine
        .declines()
        .await
        .into_iter()
        .find(|d| d.space == space)
        .map(|d| d.state)
}

/// The `declined` records at rest: each space and record.
async fn records(engine: &Engine) -> Vec<(EventId, frasil_store::DeclinedRecord)> {
    let state = engine.lock().await;
    state
        .vault
        .scan_device(Table::Declined)
        .await
        .unwrap()
        .into_iter()
        .map(|(item, value)| match value {
            TableValue::Declined(record) => (EventId(item.try_into().unwrap()), record),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// How many `deposit` records `engine` keeps at rest.
async fn deposits(engine: &Engine) -> usize {
    let state = engine.lock().await;
    state.vault.scan_device(Table::Deposit).await.unwrap().len()
}

/// The request IDs of the decline of `space`, ascending.
async fn requests(engine: &Engine, space: EventId) -> Vec<[u8; 16]> {
    engine.lock().await.declines.by_space[&space]
        .record
        .requests
        .iter()
        .map(|r| r.request)
        .collect()
}

/// An acknowledgement `signer` signs for `request` in `space`.
fn ack(space: EventId, request: [u8; 16], signer: &Engine) -> Vec<u8> {
    LeaveDone {
        space: space.0,
        request,
        device: signer.device_id(),
    }
    .sign(signer.signer())
}

/// What `rx` was told since it last looked.
fn told(rx: &mut tokio::sync::broadcast::Receiver<WelcomeNews>) -> Vec<WelcomeNews> {
    let mut out = Vec::new();
    while let Ok(news) = rx.try_recv() {
        out.push(news);
    }
    out
}

/// Bob declines a space he holds with no connection: one commit keeps the
/// decline's record, a deposit of its request at the welcome's peer and
/// the space's entry on the forgotten list, and the space is forgotten as
/// an ignored one is. A restart finds the decline pending, and its item
/// is still handed to the administering device it is sealed to.
#[tokio::test]
async fn a_decline_is_one_commit_that_outlasts_a_restart() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let (bob, reopen) = reopenable(2, &clock).await;
    let (space, grant) = held(&alice, &bob, Level::Write).await;

    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    assert!(!bob.is_held(&space).await);
    assert!(bob.read(&space, |_| ()).await.is_err(), "forgotten");
    assert!(bob.forgotten_knows(&space, &grant).await);
    let kept = records(&bob).await;
    assert_eq!(kept.len(), 1);
    let (at, record) = &kept[0];
    assert_eq!(*at, space);
    assert_eq!(record.requests.len(), 1);
    assert_eq!(record.requests[0].member, (0, bob.device_id().0));
    assert_eq!(record.grants, vec![grant.0]);
    assert_eq!(record.devices.len(), 1);
    assert_eq!(record.devices[0].device, alice.device_id().0);
    assert!(record.settled.is_none());
    assert_eq!(deposits(&bob).await, 1, "one item at one peer");
    let listed = bob.declines().await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].members, vec![MemberRef::device(bob.device_id())]);
    assert_eq!(listed[0].state, DeclineState::Pending);

    let bob = reopen().await;
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Pending));
    assert!(bob.held_spaces().await.is_empty());
    assert!(bob.forgotten_knows(&space, &grant).await);
    assert_eq!(deposits(&bob).await, 1);
    let items = bob.leave_items_for(&alice.device_id()).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].space, space);
    // The request is an ordinary one: Alice takes it, and removes Bob.
    assert_eq!(
        alice
            .take_handed_item(&bob.device_id(), &items[0].item)
            .await
            .unwrap(),
        None
    );
    assert!(alice.act_on_leave_requests(space).await.unwrap().is_some());
}

/// Only a held space is declined: one the device does not hold, and one it
/// keeps, are `UnknownSpace`, and nothing is kept.
#[tokio::test]
async fn only_a_held_space_is_declined() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(3, &clock).await;
    let bob = device(4, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let unknown = alice.create_space().await.unwrap();
    assert_eq!(
        bob.decline_held(unknown, &[PEER.to_owned()])
            .await
            .unwrap_err(),
        Error::UnknownSpace
    );
    let own = bob.create_space().await.unwrap();
    assert_eq!(
        bob.decline_held(own, &[PEER.to_owned()]).await.unwrap_err(),
        Error::UnknownSpace
    );
    assert!(bob.declines().await.is_empty());
    assert!(records(&bob).await.is_empty());
    assert_eq!(deposits(&bob).await, 0);
}

/// Alice removes Bob on his decline's request and answers: the
/// acknowledgement confirms the decline, in one commit that keeps the
/// outcome and drops the items, the keys and the deposits, and tells the
/// application once. The same acknowledgement again is `UnknownRequest`.
#[tokio::test]
async fn an_acknowledgement_confirms_a_decline_once() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(5, &clock).await;
    let bob = device(6, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let (space, _) = held(&alice, &bob, Level::Write).await;
    let mut news = bob.subscribe_welcomes();
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    let items = bob.leave_items_for(&alice.device_id()).await;
    alice
        .take_handed_item(&bob.device_id(), &items[0].item)
        .await
        .unwrap();
    alice.act_on_leave_requests(space).await.unwrap().unwrap();
    let answers = alice.answers_for(&bob.device_id(), usize::MAX).await;
    assert_eq!(answers.len(), 1);

    clock.advance(60);
    bob.take_handed_item(&alice.device_id(), &answers[0])
        .await
        .unwrap();
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Confirmed));
    assert_eq!(told(&mut news), [WelcomeNews::DeclineConfirmed(space)]);
    let (_, record) = &records(&bob).await[0];
    assert!(record.devices.is_empty());
    assert!(record.requests.iter().all(|r| r.items.is_empty()));
    assert_eq!(
        record.settled,
        Some((frasil_store::DeclineOutcome::Confirmed, 60))
    );
    assert_eq!(deposits(&bob).await, 0);
    assert!(bob.leave_items_for(&alice.device_id()).await.is_empty());
    let listed = &bob.declines().await[0];
    assert_eq!(listed.settled_for, Some(0));
    assert_eq!(listed.declined_for, 60);

    assert_eq!(
        bob.take_handed_item(&alice.device_id(), &answers[0])
            .await
            .unwrap_err(),
        Error::Class("UnknownRequest")
    );
    assert!(told(&mut news).is_empty(), "told once");
    // Upkeep tells nothing more either.
    bob.settle_declines().await.unwrap();
    assert!(told(&mut news).is_empty());
}

/// A decliner takes an acknowledgement only from a device its requests
/// were sealed to, for a request its pending decline keeps: one from
/// another member, one for an unknown request, and one whose signature
/// does not verify are refused and change nothing. One from a device the
/// record lists confirms it, though that device is no longer an
/// administrator: the decliner holds no roster to tell.
#[tokio::test]
async fn a_decliner_takes_acknowledgements_from_the_devices_it_sealed_to() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(7, &clock).await;
    let dave = device(8, &clock).await;
    let carol = device(9, &clock).await;
    let bob = device(10, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let space = alice.create_space().await.unwrap();
    alice
        .grant_administrator(
            space,
            dave.public_keys().clone(),
            100,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let grant = alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let taken = bob.check_followed(space).await;
    let _ = bob
        .settle_received(&welcome(space, grant, &alice), &taken, Ok(()))
        .await;
    assert!(bob.is_held(&space).await);
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    let (_, record) = &records(&bob).await[0];
    let mut sealed: Vec<[u8; 32]> = record.devices.iter().map(|d| d.device).collect();
    let mut admins = vec![alice.device_id().0, dave.device_id().0];
    admins.sort_unstable();
    sealed.sort_unstable();
    assert_eq!(sealed, admins, "both administering devices, not Carol");
    assert_eq!(deposits(&bob).await, 2);
    let request = requests(&bob, space).await[0];

    let refusals = [
        (ack(space, request, &carol), "UnknownRequest"),
        (ack(space, [0xee; 16], &alice), "UnknownRequest"),
        (ack(EventId([0xdd; 32]), request, &alice), "UnknownRequest"),
        (ack(space, request, &bob), "UnknownRequest"),
    ];
    for (signed, class) in refusals {
        assert_eq!(
            bob.take_leave_done(&signed).await.unwrap_err(),
            Error::Class(class)
        );
    }
    // Dave's ID under Alice's signature.
    let forged_ack = {
        let signed = ack(space, request, &alice);
        let decoded = frasil_base::cbor::decode(&signed).unwrap();
        let signature = decoded.as_map().unwrap()[&2].as_bytes().unwrap().to_vec();
        let record = LeaveDone {
            space: space.0,
            request,
            device: dave.device_id(),
        }
        .encode();
        let mut out = Vec::new();
        frasil_base::cbor::map_head(&mut out, 2);
        frasil_base::cbor::unsigned(&mut out, 1);
        frasil_base::cbor::bytes(&mut out, &record);
        frasil_base::cbor::unsigned(&mut out, 2);
        frasil_base::cbor::bytes(&mut out, &signature);
        out
    };
    assert_eq!(
        bob.take_leave_done(&forged_ack).await.unwrap_err(),
        Error::Class("BadSignature")
    );
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Pending));
    assert_eq!(deposits(&bob).await, 2);

    // Alice lowers Dave; Bob, holding no roster, takes Dave's answer.
    alice
        .set_level(space, MemberRef::device(dave.device_id()), Level::Write)
        .await
        .unwrap();
    bob.take_leave_done(&ack(space, request, &dave))
        .await
        .unwrap();
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Confirmed));
    assert_eq!(deposits(&bob).await, 0);
}

/// A device in through its device member and its person declines both:
/// two requests, each sealed to Alice. One acknowledgement ends its
/// request's items and deposit; the decline is confirmed with the second.
#[tokio::test]
async fn a_decline_through_a_person_asks_for_both_members() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(11, &clock).await;
    let bob = device(12, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let person = bob.make_person(&[40; 32]).await.unwrap().person;
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    let grant = alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice
        .grant_person(
            space,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Link,
        )
        .await
        .unwrap();
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let taken = bob.check_followed(space).await;
    let _ = bob
        .settle_received(&welcome(space, grant, &alice), &taken, Ok(()))
        .await;
    assert!(bob.is_held(&space).await);
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    let listed = &bob.declines().await[0];
    let mut members = listed.members.clone();
    members.sort_by_key(|m| m.kind.code());
    assert_eq!(
        members,
        [
            MemberRef::device(bob.device_id()),
            MemberRef::person(person)
        ]
    );
    assert_eq!(records(&bob).await[0].1.grants.len(), 2);
    assert_eq!(deposits(&bob).await, 2);
    let [first, second] = requests(&bob, space).await[..] else {
        panic!("two requests");
    };
    bob.take_leave_done(&ack(space, first, &alice))
        .await
        .unwrap();
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Pending));
    assert_eq!(deposits(&bob).await, 1, "the first request's went");
    assert_eq!(bob.leave_items_for(&alice.device_id()).await.len(), 1);
    assert_eq!(
        bob.take_leave_done(&ack(space, first, &alice))
            .await
            .unwrap_err(),
        Error::Class("UnknownRequest"),
        "its items ended"
    );
    bob.take_leave_done(&ack(space, second, &alice))
        .await
        .unwrap();
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Confirmed));
    assert_eq!(deposits(&bob).await, 0);
}

/// 30 days after it declined, a decline still pending is unconfirmed: its
/// items are handed over no more, its deposits go, the application is told
/// once, and an acknowledgement then is `UnknownRequest`. 30 days after it
/// settled, it goes.
#[tokio::test]
async fn thirty_days_leave_a_decline_unconfirmed() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(13, &clock).await;
    let bob = device(14, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let (space, _) = held(&alice, &bob, Level::Read).await;
    let mut news = bob.subscribe_welcomes();
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    let request = requests(&bob, space).await[0];

    clock.advance(crate::leave_done::KEEP_ITEMS - 1);
    bob.settle_declines().await.unwrap();
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Pending));
    assert_eq!(bob.leave_items_for(&alice.device_id()).await.len(), 1);
    clock.advance(1);
    assert!(
        bob.leave_items_for(&alice.device_id()).await.is_empty(),
        "not handed over past its 30 days"
    );
    bob.settle_declines().await.unwrap();
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Unconfirmed));
    assert_eq!(told(&mut news), [WelcomeNews::DeclineUnconfirmed(space)]);
    assert_eq!(deposits(&bob).await, 0);
    let (_, record) = &records(&bob).await[0];
    assert!(record.devices.is_empty());
    assert_eq!(
        bob.take_leave_done(&ack(space, request, &alice))
            .await
            .unwrap_err(),
        Error::Class("UnknownRequest")
    );
    bob.settle_declines().await.unwrap();
    assert!(told(&mut news).is_empty(), "told once");

    clock.advance(crate::leave_done::KEEP_ITEMS - 1);
    bob.settle_declines().await.unwrap();
    assert_eq!(bob.declines().await.len(), 1);
    clock.advance(1);
    assert!(bob.declines().await.is_empty(), "past its 30 days");
    bob.settle_declines().await.unwrap();
    assert!(records(&bob).await.is_empty());
    assert!(bob.lock().await.declines.by_space.is_empty());
}

/// An acknowledgement that arrives once the 30 days passed, before the
/// upkeep settled the decline, finds it unconfirmed.
#[tokio::test]
async fn a_late_acknowledgement_finds_the_decline_unconfirmed() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(15, &clock).await;
    let bob = device(16, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let (space, _) = held(&alice, &bob, Level::Read).await;
    let mut news = bob.subscribe_welcomes();
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    let request = requests(&bob, space).await[0];
    clock.advance(crate::leave_done::KEEP_ITEMS);
    assert_eq!(
        bob.take_leave_done(&ack(space, request, &alice))
            .await
            .unwrap_err(),
        Error::Class("UnknownRequest")
    );
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Unconfirmed));
    assert_eq!(told(&mut news), [WelcomeNews::DeclineUnconfirmed(space)]);
}

/// At most 64 declines are kept: with 64 pending, a decline is refused
/// and the space stays held; once one settled, a new decline takes out
/// the settled one that settled first.
#[tokio::test]
async fn declines_are_bounded() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(17, &clock).await;
    let bob = device(18, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let (first, _) = held(&alice, &bob, Level::Read).await;
    bob.decline_held(first, &[PEER.to_owned()]).await.unwrap();
    // 63 more pending, as the first.
    {
        let mut state = bob.lock().await;
        let decline = state.declines.by_space[&first].clone();
        for n in 1..MAX_DECLINES as u8 {
            state
                .declines
                .by_space
                .insert(EventId([n; 32]), decline.clone());
        }
    }
    let (space, _) = held(&alice, &bob, Level::Read).await;
    assert_eq!(
        bob.decline_held(space, &[PEER.to_owned()])
            .await
            .unwrap_err(),
        Error::NotAllowed(
            "64 declines are pending: the space stays held until one is confirmed or unconfirmed"
        )
    );
    assert!(bob.is_held(&space).await, "still held");
    assert_eq!(deposits(&bob).await, 1, "nothing more kept");

    // Two settle, the second first.
    {
        let mut state = bob.lock().await;
        for (n, at) in [(1u8, 20), (2, 10)] {
            let decline = state.declines.by_space.get_mut(&EventId([n; 32])).unwrap();
            decline.record.settled = Some((frasil_store::DeclineOutcome::Confirmed, at));
        }
    }
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    let state = bob.lock().await;
    assert_eq!(state.declines.by_space.len(), MAX_DECLINES);
    assert!(!state.declines.by_space.contains_key(&EventId([2; 32])));
    assert!(state.declines.by_space.contains_key(&EventId([1; 32])));
    assert!(state.declines.by_space.contains_key(&space));
}

/// A new grant's welcome while a decline is pending, Alice having removed
/// Bob on her own and granted him again, is held again, and the decline
/// goes on beside it, through a restart: the held space's roster reaches
/// the device by a grant the decline does not name.
/// Accepting the space then ends the pending decline, with its record
/// and deposits.
#[tokio::test]
async fn a_new_grant_while_a_decline_is_pending_is_held_again() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(19, &clock).await;
    let (bob, reopen) = reopenable(20, &clock).await;
    let (space, old) = held(&alice, &bob, Level::Read).await;
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();

    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let again = alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    assert!(!bob.forgotten_knows(&space, &again).await);
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let taken = bob.check_followed(space).await;
    let _ = bob
        .settle_received(&welcome(space, again, &alice), &taken, Ok(()))
        .await;
    assert!(bob.is_held(&space).await, "held again");
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Pending));

    let bob = reopen().await;
    assert!(bob.is_held(&space).await, "a new grant: not the decline's");
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Pending));
    assert_eq!(deposits(&bob).await, 1);
    assert!(bob.forgotten_knows(&space, &old).await);

    bob.accept_held(&space).await.unwrap();
    assert!(bob.declines().await.is_empty());
    assert!(records(&bob).await.is_empty());
    assert_eq!(deposits(&bob).await, 0);
    assert!(bob.leave_items_for(&alice.device_id()).await.is_empty());
}

/// Declining a space held again replaces the pending decline: the new
/// record names the new grants, and the earlier deposits go in its commit.
#[tokio::test]
async fn declining_again_replaces_the_decline() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(21, &clock).await;
    let bob = device(22, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let (space, _) = held(&alice, &bob, Level::Read).await;
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    let earlier = requests(&bob, space).await;
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let again = alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let taken = bob.check_followed(space).await;
    let _ = bob
        .settle_received(&welcome(space, again, &alice), &taken, Ok(()))
        .await;
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    assert_ne!(requests(&bob, space).await, earlier);
    assert_eq!(bob.declines().await.len(), 1);
    assert_eq!(deposits(&bob).await, 1, "the earlier deposit went");
    assert!(records(&bob).await[0].1.grants.contains(&again.0));
    assert_eq!(
        bob.take_leave_done(&ack(space, earlier[0], &alice))
            .await
            .unwrap_err(),
        Error::Class("UnknownRequest")
    );
}

/// A route of the device's own that takes the space up ends a pending
/// decline, as taking the space off the forgotten list does; a settled
/// decline stays.
#[tokio::test]
async fn a_route_of_its_own_ends_a_pending_decline() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(23, &clock).await;
    let bob = device(24, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let (space, _) = held(&alice, &bob, Level::Read).await;
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    let route = bob.take_up(space).await.unwrap();
    route.followed().await.unwrap();
    drop(route);
    assert!(bob.declines().await.is_empty());
    assert!(records(&bob).await.is_empty());
    assert_eq!(deposits(&bob).await, 0);

    let (other, _) = held(&alice, &bob, Level::Read).await;
    bob.decline_held(other, &[PEER.to_owned()]).await.unwrap();
    assert!(bob.unforget(&other).await.unwrap());
    assert!(bob.declines().await.is_empty(), "off the list: ended");

    let (third, _) = held(&alice, &bob, Level::Read).await;
    bob.decline_held(third, &[PEER.to_owned()]).await.unwrap();
    let request = requests(&bob, third).await[0];
    bob.take_leave_done(&ack(third, request, &alice))
        .await
        .unwrap();
    assert!(bob.unforget(&third).await.unwrap());
    assert_eq!(
        state_of(&bob, third).await,
        Some(DeclineState::Confirmed),
        "a settled decline stays"
    );
}

/// The application expecting the space ends a pending decline too.
#[tokio::test]
async fn expecting_the_space_ends_a_pending_decline() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(25, &clock).await;
    let bob = device(26, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let (space, _) = held(&alice, &bob, Level::Read).await;
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    assert!(!bob.expect_space(&space).await.unwrap());
    assert!(bob.declines().await.is_empty());
    assert_eq!(deposits(&bob).await, 0);
}

/// Declining with every held slot taken frees one: the welcome refused
/// while 64 were held is taken when it comes again.
#[tokio::test]
async fn declining_frees_a_held_slot() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(27, &clock).await;
    let bob = device(28, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let spaces = hold_many(&alice, &bob, crate::MAX_HELD).await;
    let refused = alice.create_space().await.unwrap();
    let sealed = forged(&bob, refused.0, &alice);
    assert!(
        bob.take_received(&sealed, Route::Member)
            .await
            .unwrap()
            .is_none()
    );
    bob.decline_held(spaces[0], &[PEER.to_owned()])
        .await
        .unwrap();
    assert_eq!(bob.held_spaces().await.len(), crate::MAX_HELD - 1);
    assert!(
        bob.take_received(&sealed, Route::Member)
            .await
            .unwrap()
            .is_some()
    );
}

/// With no other administering device's keys to seal to, nothing is
/// declined: the space stays held, with nothing signed or kept.
#[tokio::test]
async fn no_administering_device_to_seal_to_leaves_the_space_held() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(29, &clock).await;
    let bob = device(30, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let space = alice.create_space().await.unwrap();
    let grant = alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            100,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice
        .set_level(space, MemberRef::device(alice.device_id()), Level::Write)
        .await
        .unwrap();
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let taken = bob.check_followed(space).await;
    let _ = bob
        .settle_received(&welcome(space, grant, &alice), &taken, Ok(()))
        .await;
    assert!(bob.is_held(&space).await);
    assert!(matches!(
        bob.decline_held(space, &[PEER.to_owned()]).await,
        Err(Error::NotAllowed(_))
    ));
    assert!(bob.is_held(&space).await);
    assert!(bob.declines().await.is_empty());
    assert_eq!(deposits(&bob).await, 0);
    assert!(!bob.forgotten_knows(&space, &grant).await);
}

/// A decline stops where the store stops: a commit that fails keeps
/// nothing, and the space stays held through a restart; one that kept the
/// decline but not the forget is finished as the device opens, which
/// forgets the space and keeps the decline pending.
#[tokio::test]
async fn a_decline_stops_where_the_store_stops() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(31, &clock).await;
    let (stoppable, bob) = Stoppable::create().await;
    let (space, grant) = held(&alice, &bob, Level::Read).await;

    stoppable.store.allow(0);
    assert!(matches!(
        bob.decline_held(space, &[PEER.to_owned()]).await,
        Err(Error::Store(_))
    ));
    let bob = stoppable.reopen(bob).await;
    assert!(bob.is_held(&space).await, "held through the restart");
    assert!(bob.declines().await.is_empty());
    assert!(records(&bob).await.is_empty());
    assert_eq!(deposits(&bob).await, 0);

    // The decline's commit made, the forget's not: the decline stands, and
    // the space is held no more.
    stoppable.store.allow(1);
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    assert!(!bob.is_held(&space).await);
    assert!(bob.read(&space, |_| ()).await.is_err());
    assert_eq!(records(&bob).await.len(), 1);
    let bob = stoppable.reopen(bob).await;
    assert!(
        !bob.is_held(&space).await,
        "the decline finished as it opened"
    );
    assert!(bob.read(&space, |_| ()).await.is_err());
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Pending));
    assert!(bob.forgotten_knows(&space, &grant).await);
    assert_eq!(deposits(&bob).await, 1);
    assert_eq!(bob.leave_items_for(&alice.device_id()).await.len(), 1);

    // An acknowledgement's commit that fails changes nothing.
    let request = requests(&bob, space).await[0];
    stoppable.store.allow(0);
    assert!(
        bob.take_leave_done(&ack(space, request, &alice))
            .await
            .is_err()
    );
    let bob = stoppable.reopen(bob).await;
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Pending));
    bob.take_leave_done(&ack(space, request, &alice))
        .await
        .unwrap();
    let bob = stoppable.reopen(bob).await;
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Confirmed));
    assert_eq!(deposits(&bob).await, 0);
}

/// Holds again, by its own welcome, a space `bob` declined under `grant`.
async fn hold_again(alice: &Engine, bob: &Engine, space: EventId, grant: EventId) {
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let taken = bob.check_followed(space).await;
    let _ = bob
        .settle_received(&welcome(space, grant, alice), &taken, Ok(()))
        .await;
}

/// A settled decline does not forget a later hold of the same grant: Bob's
/// decline is confirmed by a device that removed no one, the application
/// takes the space off the forgotten list, and the same grant's welcome
/// is held again. The hold outlasts restarts, and is answered as any: a
/// second decline replaces the settled one.
#[tokio::test]
async fn a_settled_decline_leaves_a_later_hold_of_its_grant_held() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(41, &clock).await;
    let (bob, reopen) = reopenable(42, &clock).await;
    let (space, grant) = held(&alice, &bob, Level::Read).await;
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    let request = requests(&bob, space).await[0];
    bob.take_leave_done(&ack(space, request, &alice))
        .await
        .unwrap();
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Confirmed));
    assert!(bob.unforget(&space).await.unwrap());

    clock.advance(60);
    hold_again(&alice, &bob, space, grant).await;
    assert!(bob.is_held(&space).await, "held again");
    let bob = reopen().await;
    assert!(bob.is_held(&space).await, "a later hold: not the decline's");
    clock.advance(86_400);
    let bob = reopen().await;
    assert!(bob.is_held(&space).await, "nor at the next open");
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Confirmed));

    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    assert!(!bob.is_held(&space).await);
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Pending));
    assert_eq!(records(&bob).await.len(), 1, "replaced");
}

/// An unconfirmed decline does not forget a later hold of the same grant
/// held in the same second it settled either.
#[tokio::test]
async fn an_unconfirmed_decline_leaves_a_later_hold_held() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(43, &clock).await;
    let (bob, reopen) = reopenable(44, &clock).await;
    let (space, grant) = held(&alice, &bob, Level::Read).await;
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    clock.advance(crate::leave_done::KEEP_ITEMS);
    bob.settle_declines().await.unwrap();
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Unconfirmed));
    assert!(bob.unforget(&space).await.unwrap());
    hold_again(&alice, &bob, space, grant).await;
    assert!(bob.is_held(&space).await);
    let bob = reopen().await;
    assert!(bob.is_held(&space).await);
}

/// A device granted `administer` declines too, by a leave request for its
/// own device member, which no leaver sends: Alice, of a higher rank, acts
/// on it and removes Bob, and her acknowledgement confirms the decline;
/// Carol, of a lower rank, refuses it as `HigherRank`.
#[tokio::test]
async fn an_administering_device_declines_and_a_higher_rank_removes_it() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(45, &clock).await;
    let carol = device(46, &clock).await;
    let bob = device(47, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let space = alice.create_space().await.unwrap();
    alice
        .grant_administrator(
            space,
            carol.public_keys().clone(),
            50,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let grant = alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            100,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carol.follow(space).await;
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    hold_again(&alice, &bob, space, grant).await;
    assert!(bob.is_held(&space).await);
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    assert_eq!(
        bob.declines().await[0].members,
        [MemberRef::device(bob.device_id())]
    );

    let to_carol = bob.leave_items_for(&carol.device_id()).await;
    assert_eq!(to_carol.len(), 1);
    assert!(
        carol
            .take_handed_item(&bob.device_id(), &to_carol[0].item)
            .await
            .is_err(),
        "a lower rank refuses it"
    );
    assert!(
        carol
            .answers_for(&bob.device_id(), usize::MAX)
            .await
            .is_empty()
    );

    let to_alice = bob.leave_items_for(&alice.device_id()).await;
    alice
        .take_handed_item(&bob.device_id(), &to_alice[0].item)
        .await
        .unwrap();
    alice.act_on_leave_requests(space).await.unwrap().unwrap();
    assert!(
        alice
            .read(&space, |replica| replica
                .roster()
                .is_in(&MemberRef::device(bob.device_id())))
            .await
            .is_ok_and(|is_in| !is_in),
        "removed"
    );
    let answers = alice.answers_for(&bob.device_id(), usize::MAX).await;
    assert_eq!(answers.len(), 1);
    bob.take_handed_item(&alice.device_id(), &answers[0])
        .await
        .unwrap();
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Confirmed));
}

/// With more than 64 other administering devices, a decline of an
/// administering device seals to 64 of them, those of at least its rank,
/// which may remove it, first: the 8 of the lowest device IDs are of a
/// lower rank, and only 3 of them are sealed to, beside the 61 that may
/// act.
#[tokio::test]
async fn past_64_administering_devices_a_decline_seals_to_those_that_may_act() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(48, &clock).await;
    let bob = device(49, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let space = alice.create_space().await.unwrap();
    let mut others = Vec::new();
    for key in 150..218u8 {
        others.push(device(key, &clock).await);
    }
    others.sort_by_key(|other| other.device_id().0);
    let mut lower = std::collections::BTreeSet::new();
    for (i, other) in others.iter().enumerate() {
        let rank = if i < 8 { 10 } else { 200 };
        if i < 8 {
            lower.insert(other.device_id().0);
        }
        alice
            .grant_administrator(
                space,
                other.public_keys().clone(),
                rank,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let grant = alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            100,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    hold_again(&alice, &bob, space, grant).await;
    assert!(bob.is_held(&space).await);
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();

    let (_, record) = &records(&bob).await[0];
    let sealed: Vec<[u8; 32]> = record.devices.iter().map(|d| d.device).collect();
    assert_eq!(sealed.len(), 64);
    assert!(sealed.windows(2).all(|w| w[0] < w[1]), "by device ID");
    assert!(sealed.contains(&alice.device_id().0));
    for other in &others[8..] {
        assert!(sealed.contains(&other.device_id().0), "each that may act");
    }
    let lowered: Vec<&[u8; 32]> = sealed.iter().filter(|d| lower.contains(*d)).collect();
    assert_eq!(lowered.len(), 3);
    assert!(
        lower.iter().take(3).all(|d| sealed.contains(d)),
        "the lowest IDs of the rest"
    );
    assert_eq!(deposits(&bob).await, 64);
}

/// A decline of a space kept in memory only is kept in memory only: no
/// record and no deposit at rest. Each acknowledgement drops the deposits
/// kept in memory of its own request, and a restart loses the decline.
#[cfg(feature = "ext-guests")]
#[tokio::test]
async fn a_memory_only_decline_drops_its_deposits_per_request() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(37, &clock).await;
    let (bob, reopen) = reopenable(38, &clock).await;
    let person = bob.make_person(&[41; 32]).await.unwrap().person;
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    let grant = alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice
        .grant_person(
            space,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Link,
        )
        .await
        .unwrap();
    bob.lock()
        .await
        .vault
        .keep_in_memory(&space.0)
        .await
        .unwrap();
    hold_again(&alice, &bob, space, grant).await;
    assert!(bob.is_held(&space).await);
    let kept = bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    assert!(!kept.at_rest);
    assert_eq!(kept.kept.len(), 2, "one deposit for each request");
    assert!(records(&bob).await.is_empty());
    assert_eq!(deposits(&bob).await, 0);
    let ids: Vec<[u8; 16]> = kept.kept.iter().map(|(id, _)| *id).collect();

    let [first, second] = requests(&bob, space).await[..] else {
        panic!("two requests");
    };
    bob.take_leave_done(&ack(space, first, &alice))
        .await
        .unwrap();
    let dropped = bob.take_ended_unkept().await;
    assert_eq!(dropped.len(), 1, "the first request's deposit");
    assert!(ids.contains(&dropped[0]));
    bob.take_leave_done(&ack(space, second, &alice))
        .await
        .unwrap();
    let rest = bob.take_ended_unkept().await;
    assert_eq!(rest.len(), 1);
    assert_ne!(rest[0], dropped[0]);
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Confirmed));

    let bob = reopen().await;
    assert!(bob.declines().await.is_empty(), "lost with the restart");
}

/// With no peer to keep a deposit at, a build that opens no member
/// connection declines nothing: the space stays held, with nothing signed
/// or kept. A build that opens member connections declines, keeping no
/// deposit; with none made in 30 days, the decline ends unconfirmed.
#[tokio::test]
async fn with_no_peer_a_decline_needs_member_connections() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(39, &clock).await;
    let bob = device(40, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let (space, grant) = held(&alice, &bob, Level::Read).await;
    let declined = bob.decline_held(space, &[]).await;
    if cfg!(feature = "iroh") {
        declined.unwrap();
        assert!(!bob.is_held(&space).await);
        assert_eq!(deposits(&bob).await, 0);
        assert!(records(&bob).await[0].1.peers.is_empty());
        assert!(bob.decline_peers().await.is_empty());
        clock.advance(crate::leave_done::KEEP_ITEMS);
        bob.settle_declines().await.unwrap();
        assert_eq!(state_of(&bob, space).await, Some(DeclineState::Unconfirmed));
    } else {
        assert!(matches!(declined, Err(Error::Connection(_))));
        assert!(bob.is_held(&space).await);
        assert!(bob.declines().await.is_empty());
        assert!(records(&bob).await.is_empty());
        assert_eq!(deposits(&bob).await, 0);
        assert!(!bob.forgotten_knows(&space, &grant).await);
    }
}

/// The peers a pending decline names are where the device collects its
/// device mailbox, each once; a settled decline names none.
#[tokio::test]
async fn a_pending_decline_names_its_peers_until_it_settles() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(50, &clock).await;
    let (bob, reopen) = reopenable(51, &clock).await;
    let (space, _) = held(&alice, &bob, Level::Read).await;
    let (other, _) = held(&alice, &bob, Level::Read).await;
    let peers = ["https://a.example".to_owned(), PEER.to_owned()];
    bob.decline_held(space, &peers).await.unwrap();
    clock.advance(1);
    bob.decline_held(other, &[PEER.to_owned()]).await.unwrap();
    assert_eq!(bob.decline_peers().await, peers);
    let bob = reopen().await;
    assert_eq!(bob.decline_peers().await, peers, "kept at rest");
    assert_eq!(
        records(&bob)
            .await
            .iter()
            .find(|(s, _)| *s == space)
            .unwrap()
            .1
            .peers,
        peers
    );
    let request = requests(&bob, space).await[0];
    bob.take_leave_done(&ack(space, request, &alice))
        .await
        .unwrap();
    assert_eq!(bob.decline_peers().await, [PEER.to_owned()]);
    assert!(
        records(&bob)
            .await
            .iter()
            .find(|(s, _)| *s == space)
            .unwrap()
            .1
            .peers
            .is_empty(),
        "none once settled"
    );
}

/// Carries every event of `space` and the objects they name from `from`
/// to `to`, which follows it.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &stored).await.unwrap();
        }
    }
}

/// A decline that a restart cut short before its forget is finished as
/// the device opens in a space whose roster a checkpoint carries, where
/// the most senior grant of Bob's state is his own grant and the grant in
/// force the checkpoint's: the open compares the grants the decline
/// named, found as it found them.
#[tokio::test]
async fn a_decline_cut_short_is_finished_in_a_checkpointed_space() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(51, &clock).await;
    alice.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    let (stoppable, bob) = Stoppable::create().await;
    let space = alice.create_space().await.unwrap();
    let grant = alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &bob, space).await;
    let taken = bob.check_followed(space).await;
    let _ = bob
        .settle_received(&welcome(space, grant, &alice), &taken, Ok(()))
        .await;
    assert!(bob.is_held(&space).await);
    let (senior, in_force) = bob
        .read(&space, |replica| {
            let state = replica
                .roster()
                .state(&MemberRef::device(bob.device_id()))
                .unwrap()
                .clone();
            (state.seniority.grant, state.grants)
        })
        .await
        .unwrap();
    assert_eq!(senior, grant);
    assert!(
        !in_force.contains(&grant),
        "the checkpoint's grant in force"
    );

    stoppable.store.allow(1);
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    let bob = stoppable.reopen(bob).await;
    assert!(
        !bob.is_held(&space).await,
        "the decline finished as it opened"
    );
    assert!(bob.read(&space, |_| ()).await.is_err());
    assert!(bob.held_spaces().await.is_empty());
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Pending));
}

/// A space held again while a decline of it is pending, in the second the
/// decline was made and reaching the device by the very grants it named,
/// as when the forgotten list's bound took the space's entry out, is held
/// later than the decline: a restart leaves it held, and the decline
/// pending.
#[tokio::test]
async fn a_hold_beside_a_pending_decline_in_its_second_stays_held() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(53, &clock).await;
    let (bob, reopen) = reopenable(54, &clock).await;
    let (space, grant) = held(&alice, &bob, Level::Read).await;
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    {
        let mut state = bob.lock().await;
        let mut batch = crate::at_rest::Batch::default();
        state
            .vault
            .delete_device(&mut batch, Table::Forgotten, &space.0);
        state.vault.commit(batch).await.unwrap();
        crate::forgotten::drop_entry(&mut state, &space);
    }
    hold_again(&alice, &bob, space, grant).await;
    assert!(bob.is_held(&space).await, "held again");
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Pending));

    let bob = reopen().await;
    assert!(bob.is_held(&space).await, "held later than the decline");
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Pending));
}

/// A decline whose forget failed after its commit leaves the space taken
/// up as after one whose forget finished: expecting it ends the decline
/// and the space is expected, not held, after a restart; a route of the
/// device's own follows it afresh, and a restart finds it the device's,
/// not held.
#[tokio::test]
async fn a_decline_whose_forget_failed_is_taken_up_as_any() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(55, &clock).await;
    let (stoppable, bob) = Stoppable::create().await;
    let (space, _) = held(&alice, &bob, Level::Read).await;
    stoppable.store.allow(1);
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    stoppable.store.allow(usize::MAX);
    assert!(!bob.expect_space(&space).await.unwrap());
    assert!(bob.declines().await.is_empty());
    let bob = stoppable.reopen(bob).await;
    assert!(!bob.is_held(&space).await, "expected, not held");
    assert!(bob.expects(&space).await);
    assert!(bob.read(&space, |_| ()).await.is_err());
    assert!(bob.declines().await.is_empty());

    let (other, _) = held(&alice, &bob, Level::Read).await;
    stoppable.store.allow(1);
    bob.decline_held(other, &[PEER.to_owned()]).await.unwrap();
    stoppable.store.allow(usize::MAX);
    let route = bob.take_up(other).await.unwrap();
    bob.follow(other).await;
    bob.ingest(other, alice.events(&other).await).await.unwrap();
    route.followed().await.unwrap();
    drop(route);
    assert!(bob.declines().await.is_empty());
    let bob = stoppable.reopen(bob).await;
    assert!(!bob.is_held(&other).await, "the device's, not held");
    assert!(bob.read(&other, |_| ()).await.is_ok());
    assert!(bob.declines().await.is_empty());
}

/// A decline whose forget failed settles only once what it left is
/// forgotten, at the acknowledgement that confirms it: a restart then
/// finds the space neither held nor followed.
#[tokio::test]
async fn a_decline_whose_forget_failed_forgets_before_it_settles() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(57, &clock).await;
    let (stoppable, bob) = Stoppable::create().await;
    let (space, _) = held(&alice, &bob, Level::Read).await;
    stoppable.store.allow(1);
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    stoppable.store.allow(usize::MAX);
    let request = requests(&bob, space).await[0];
    bob.take_leave_done(&ack(space, request, &alice))
        .await
        .unwrap();
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Confirmed));
    let bob = stoppable.reopen(bob).await;
    assert!(!bob.is_held(&space).await);
    assert!(bob.read(&space, |_| ()).await.is_err());
    assert_eq!(state_of(&bob, space).await, Some(DeclineState::Confirmed));
}

/// Past 64 other administering devices, a decline through a device member
/// at `administer` and a person seals first to those that may remove both,
/// then to those that may remove one of them, the person alone, by device
/// ID: the 9 of a lower rank than Bob's device member may remove only his
/// person, and the 2 of the lowest IDs of them are sealed to beside the 62
/// that may remove both.
#[tokio::test]
async fn past_64_a_decline_through_a_person_seals_next_to_those_that_may_remove_one() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(58, &clock).await;
    let bob = device(59, &clock).await;
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let person = bob.make_person(&[60; 32]).await.unwrap().person;
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    let mut others = Vec::new();
    for key in 150..220u8 {
        others.push(device(key, &clock).await);
    }
    others.sort_by_key(|other| other.device_id().0);
    let mut one = Vec::new();
    for (i, other) in others.iter().enumerate() {
        let rank = if i % 8 == 0 { 10 } else { 200 };
        if i % 8 == 0 {
            one.push(other.device_id().0);
        }
        alice
            .grant_administrator(
                space,
                other.public_keys().clone(),
                rank,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let grant = alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            100,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice
        .grant_person(
            space,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Link,
        )
        .await
        .unwrap();
    hold_again(&alice, &bob, space, grant).await;
    assert!(bob.is_held(&space).await);
    bob.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    assert_eq!(bob.declines().await[0].members.len(), 2);

    let (_, record) = &records(&bob).await[0];
    let sealed: Vec<[u8; 32]> = record.devices.iter().map(|d| d.device).collect();
    assert_eq!(sealed.len(), 64);
    assert!(sealed.contains(&alice.device_id().0));
    for other in &others {
        let id = other.device_id().0;
        if !one.contains(&id) {
            assert!(sealed.contains(&id), "each that may remove both");
        }
    }
    assert_eq!(one.len(), 9);
    let of_one: Vec<&[u8; 32]> = one.iter().filter(|d| sealed.contains(*d)).collect();
    assert_eq!(
        of_one,
        [&one[0], &one[1]],
        "the lowest IDs of those that may remove one"
    );
    assert_eq!(deposits(&bob).await, 2 * 64);
}
