//! What a leaver keeps of its leave requests, and the acknowledgements
//! that answer them (admission.md, 3.17 Leave requests, "How the leaver
//! sends", "When the items end", "The answer" and "An acknowledgement at
//! the leaver"), with the items carried by hand as a member connection
//! carries them.

use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use crate::advanced::{DeviceBoundSlot, MemorySlot, MemoryStore};
use crate::error::Error;
use frasil_admission::leave::{LeaveDone, LeaveRequest};
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_store::tables::{Table, TableValue};
use std::sync::Arc;

/// The wall clock the devices start at: 2026-10-21.
const NOW: u64 = 1_792_540_800;

/// A peer a leaver keeps its deposits for.
const PEER: &str = "https://peer.example";

async fn device(key: u8, clock: &Arc<ManualClock>) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone());
    Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device")
        .0
}

/// An engine whose store outlasts it, and what opens it again.
async fn reopenable(key: u8, clock: &Arc<ManualClock>) -> (Engine, impl AsyncFn() -> Engine) {
    let store = Arc::new(MemoryStore::new());
    let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
    let platform = Platform::new(store, slot).with_clock(clock.clone());
    let registry = AdapterRegistry::with_builtins();
    let (engine, sealed) = Engine::create(platform.clone(), &[key; 32], registry.clone())
        .await
        .unwrap();
    let open = async move || {
        Engine::open(platform.clone(), &sealed, &[key; 32], registry.clone())
            .await
            .unwrap()
    };
    (engine, open)
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.ingest(space, from.events(&space).await).await.unwrap();
}

/// Grants `newcomer` `write` in `space`, an ordinary device member.
async fn admit(alice: &Engine, space: EventId, newcomer: &Engine) {
    alice
        .grant_device(
            space,
            newcomer.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    newcomer.follow(space).await;
    carry(alice, newcomer, space).await;
}

/// Grants `admin` `administer` at `rank` in `space`.
async fn administrator(alice: &Engine, space: EventId, admin: &Engine, rank: u8) {
    alice
        .grant_administrator(
            space,
            admin.public_keys().clone(),
            rank,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    admin.follow(space).await;
    carry(alice, admin, space).await;
}

/// The grants in force of `of`'s device member, as `engine` holds them.
async fn grants(engine: &Engine, space: EventId, of: &Engine) -> Vec<EventId> {
    engine
        .read(&space, |r| {
            r.roster()
                .state(&MemberRef::device(of.device_id()))
                .map(|s| s.grants.iter().copied().collect())
                .unwrap_or_default()
        })
        .await
        .unwrap()
}

/// A leave request `signer` signs for `member`, naming `grants`.
fn request(
    space: EventId,
    signer: &Engine,
    member: MemberRef,
    grants: Vec<EventId>,
    id: u8,
) -> Vec<u8> {
    LeaveRequest {
        space: space.0,
        member,
        grants,
        request: [id; 16],
        device: signer.device_id(),
    }
    .sign(signer.signer())
}

/// The request IDs of the requests `engine` sent in `space`, and whether
/// each is acted on, as it keeps them in memory.
async fn sent(engine: &Engine, space: EventId) -> Vec<([u8; 16], bool)> {
    engine
        .lock()
        .await
        .leaves
        .sent
        .get(&space)
        .map(|sent| {
            sent.iter()
                .map(|s| (s.request, s.record.acted_on()))
                .collect()
        })
        .unwrap_or_default()
}

/// The `leave` records `engine` keeps at rest in `space`: each request ID,
/// and whether it is acted on.
async fn at_rest(engine: &Engine, space: EventId) -> Vec<(Vec<u8>, bool)> {
    let state = engine.lock().await;
    state
        .vault
        .scan(&space.0, Table::Leave)
        .await
        .unwrap()
        .into_iter()
        .map(|(id, value)| match value {
            TableValue::Leave(record) => (id, record.acted_on()),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// How many `deposit` records `engine` keeps at rest.
async fn deposits(engine: &Engine) -> usize {
    let state = engine.lock().await;
    state.vault.scan_device(Table::Deposit).await.unwrap().len()
}

async fn member(engine: &Engine, space: EventId, of: &Engine) -> bool {
    engine
        .read(&space, |r| {
            r.roster()
                .state(&MemberRef::device(of.device_id()))
                .is_some()
        })
        .await
        .unwrap()
}

/// Bob leaves while Alice is away: his request, handed over a member
/// connection with her, waits its rank delay, and when Alice signs his
/// removal she answers. The acknowledgement ends Bob's items and their
/// deposits, keeps his request as acted on, and tells his application
/// once; the same acknowledgement again changes nothing.
#[tokio::test]
async fn a_request_handed_over_is_answered_with_its_removal_and_the_answer_settles_it() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let carol = device(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    admit(&alice, space, &carol).await;
    carry(&alice, &bob, space).await;
    let mut acted = bob.leave_acted();
    bob.leave_via(space, &[PEER.to_owned()]).await.unwrap();
    assert_eq!(deposits(&bob).await, 1);
    let kept = sent(&bob, space).await;
    assert_eq!(kept.len(), 1);
    assert_eq!(at_rest(&bob, space).await, [(kept[0].0.to_vec(), false)]);

    // Items only for the administering device they are sealed to.
    assert!(bob.leave_items_for(&carol.device_id()).await.is_empty());
    let items = bob.leave_items_for(&alice.device_id()).await;
    assert_eq!(items.len(), 1);
    // Carol cannot hand Bob's request over as hers.
    assert_eq!(
        alice
            .take_handed_item(&carol.device_id(), &items[0].item)
            .await
            .unwrap_err(),
        Error::Class("WrongApprover")
    );
    // Taken from Bob: it waits, and nothing is answered yet.
    assert_eq!(
        alice
            .take_handed_item(&bob.device_id(), &items[0].item)
            .await
            .unwrap(),
        None
    );
    assert_eq!(alice.leave_requests_waiting(space).await, 1);
    assert!(
        alice
            .answers_for(&bob.device_id(), usize::MAX)
            .await
            .is_empty()
    );
    assert!(alice.act_on_leave_requests(space).await.unwrap().is_some());
    assert!(!member(&alice, space, &bob).await);
    // One answer, handed over once.
    let answers = alice.answers_for(&bob.device_id(), usize::MAX).await;
    assert_eq!(answers.len(), 1);
    assert!(
        alice
            .answers_for(&bob.device_id(), usize::MAX)
            .await
            .is_empty()
    );
    // In a space shown to peers, it is also deposited, once.
    assert_eq!(
        alice.take_answer_deposits().await.len(),
        usize::from(alice.shown_to_peers(&space).await)
    );

    assert_eq!(
        bob.take_handed_item(&alice.device_id(), &answers[0])
            .await
            .unwrap(),
        None
    );
    assert_eq!(acted.try_recv().unwrap(), space);
    assert!(bob.leave_acted_on(space).await);
    assert_eq!(sent(&bob, space).await, [(kept[0].0, true)]);
    assert_eq!(at_rest(&bob, space).await, [(kept[0].0.to_vec(), true)]);
    assert_eq!(deposits(&bob).await, 0, "its deposits went with its items");
    assert!(bob.leave_items_for(&alice.device_id()).await.is_empty());

    // Replayed, the acknowledgement names a request acted on already.
    assert_eq!(
        bob.take_handed_item(&alice.device_id(), &answers[0])
            .await
            .unwrap_err(),
        Error::Class("UnknownRequest")
    );
    assert!(acted.try_recv().is_err(), "told once");
    // The removal, once it reaches Bob, tells nothing more.
    carry(&alice, &bob, space).await;
    bob.settle_leaves().await.unwrap();
    assert!(bob.leave_acted_on(space).await);
    assert!(acted.try_recv().is_err());
}

/// A request for a member out of the roster already, under the grants
/// that admitted it, is answered: over the connection it came over, or,
/// from the mailbox, by the next connection, once however often it comes.
/// One under a grant the log does not hold, or under a roster event that
/// granted another member, is not, nor one for a device never in the
/// roster under an event that granted it nothing.
#[tokio::test]
async fn a_request_for_a_member_already_removed_is_answered() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let carol = device(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    admit(&alice, space, &carol).await;
    let carols = grants(&alice, space, &carol).await;
    let bobs = grants(&alice, space, &bob).await;
    let leaving = bob.leave(space).await.unwrap();
    let (_, item) = &leaving.deposits[0];
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    alice
        .remove(space, MemberRef::device(carol.device_id()))
        .await
        .unwrap();

    // Over a member connection, the answer goes back at once.
    let answer = alice
        .take_handed_item(&bob.device_id(), item)
        .await
        .unwrap()
        .expect("an answer");
    assert!(
        alice
            .answers_for(&bob.device_id(), usize::MAX)
            .await
            .is_empty()
    );
    // From the mailbox, it waits for the next connection, once.
    for _ in 0..3 {
        assert_eq!(
            alice.take_mailbox_item(item).await.unwrap_err(),
            Error::Class("NoSuchMember")
        );
    }
    assert_eq!(
        alice.answers_for(&bob.device_id(), usize::MAX).await.len(),
        1
    );
    bob.take_leave_done(
        &frasil_transport::mailbox::open_item(
            &answer,
            &bob.device_id(),
            bob.xwing_seed(),
            frasil_transport::mailbox::content::implemented,
        )
        .unwrap()
        .body,
    )
    .await
    .unwrap();
    assert!(bob.leave_acted_on(space).await);

    // Carol, removed, asks under her grants: answered. Under a grant the
    // log does not hold: refused, and not answered.
    let member = MemberRef::device(carol.device_id());
    let (taken, answer) = alice
        .take_request_over(
            space,
            &request(space, &carol, member, carols, 1),
            false,
            true,
        )
        .await;
    assert_eq!(taken.unwrap_err(), Error::Class("NoSuchMember"));
    assert!(answer.is_some());
    let unheld = vec![EventId([9; 32])];
    let (taken, answer) = alice
        .take_request_over(
            space,
            &request(space, &carol, member, unheld, 2),
            false,
            true,
        )
        .await;
    assert_eq!(taken.unwrap_err(), Error::Class("NoSuchMember"));
    assert!(answer.is_none());
    // Under Bob's grant, a roster event that granted another member: not
    // answered.
    let (taken, answer) = alice
        .take_request_over(space, &request(space, &carol, member, bobs, 3), false, true)
        .await;
    assert_eq!(taken.unwrap_err(), Error::Class("NoSuchMember"));
    assert!(answer.is_none());
    assert!(
        alice
            .answers_for(&carol.device_id(), usize::MAX)
            .await
            .is_empty()
    );

    // Dave, never in the roster, whose keys Alice holds from another space,
    // asks for himself under the space ID, which her log holds: not
    // answered.
    let dave = device(4, &clock).await;
    let other = alice.create_space().await.unwrap();
    admit(&alice, other, &dave).await;
    let daves = MemberRef::device(dave.device_id());
    let (taken, answer) = alice
        .take_request_over(
            space,
            &request(space, &dave, daves, vec![space], 4),
            false,
            true,
        )
        .await;
    assert_eq!(taken.unwrap_err(), Error::Class("NoSuchMember"));
    assert!(answer.is_none());
    assert!(
        alice
            .answers_for(&dave.device_id(), usize::MAX)
            .await
            .is_empty()
    );
}

/// A request refused as `Stale`, `HigherRank` or `NotTheMember` is not
/// answered, over a connection or from the mailbox.
#[tokio::test]
async fn no_answer_comes_for_a_request_refused_as_stale_higher_rank_or_not_the_member() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let carol = device(3, &clock).await;
    let kim = device(4, &clock).await;
    let lee = device(5, &clock).await;
    let space = alice.create_space().await.unwrap();
    administrator(&alice, space, &kim, 100).await;
    administrator(&alice, space, &lee, 50).await;
    admit(&alice, space, &bob).await;
    admit(&alice, space, &carol).await;
    for admin in [&kim, &lee] {
        carry(&alice, admin, space).await;
    }
    let bobs = grants(&alice, space, &bob).await;
    let kims = grants(&alice, space, &kim).await;
    let bob_member = MemberRef::device(bob.device_id());
    let cases = [
        (
            &alice,
            request(space, &bob, bob_member, vec![EventId([9; 32])], 1),
            "Stale",
        ),
        (
            &alice,
            request(space, &carol, bob_member, bobs, 2),
            "NotTheMember",
        ),
        (
            &lee,
            request(space, &kim, MemberRef::device(kim.device_id()), kims, 3),
            "HigherRank",
        ),
    ];
    for (admin, signed, class) in cases {
        for over in [true, false] {
            let (taken, answer) = admin.take_request_over(space, &signed, false, over).await;
            assert_eq!(taken.unwrap_err(), Error::Class(class));
            assert!(answer.is_none(), "{class}");
        }
        assert!(
            admin
                .answers_for(&bob.device_id(), usize::MAX)
                .await
                .is_empty()
        );
        assert!(
            admin
                .answers_for(&carol.device_id(), usize::MAX)
                .await
                .is_empty()
        );
        assert!(
            admin
                .answers_for(&kim.device_id(), usize::MAX)
                .await
                .is_empty()
        );
        assert!(admin.take_answer_deposits().await.is_empty());
    }
}

/// An acknowledgement from a device the request was not sealed to, one
/// whose signature is not its named device's, and one for a request the
/// leaver never sent each change nothing.
#[tokio::test]
async fn a_forged_acknowledgement_changes_nothing() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let carol = device(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    admit(&alice, space, &carol).await;
    carry(&alice, &bob, space).await;
    let mut acted = bob.leave_acted();
    bob.leave(space).await.unwrap();
    let id = sent(&bob, space).await[0].0;
    let done = |request: [u8; 16], device: DeviceId, signer: &Engine| {
        LeaveDone {
            space: space.0,
            request,
            device,
        }
        .sign(signer.signer())
    };
    let cases = [
        (done(id, carol.device_id(), &carol), "UnknownRequest"),
        (done(id, alice.device_id(), &carol), "BadSignature"),
        (done([0; 16], alice.device_id(), &alice), "UnknownRequest"),
    ];
    for (signed, class) in cases {
        assert_eq!(
            bob.take_leave_done(&signed).await.unwrap_err(),
            Error::Class(class)
        );
    }
    // Handed over by a device other than its signer, even a genuine one
    // is dropped.
    let genuine = frasil_transport::mailbox::seal_leave_done_item_with(
        &done(id, alice.device_id(), &alice),
        bob.public_keys(),
        &[5; frasil_crypto::wrap::ENCAPSULATION_RANDOMNESS],
    )
    .unwrap();
    assert_eq!(
        bob.take_handed_item(&carol.device_id(), &genuine)
            .await
            .unwrap_err(),
        Error::Class("WrongApprover")
    );
    assert!(!bob.leave_acted_on(space).await);
    assert_eq!(sent(&bob, space).await, [(id, false)]);
    assert_eq!(bob.leave_items_for(&alice.device_id()).await.len(), 1);
    assert!(acted.try_recv().is_err());
    // Its own signer's, it is taken.
    bob.take_handed_item(&alice.device_id(), &genuine)
        .await
        .unwrap();
    assert_eq!(acted.try_recv().unwrap(), space);
}

/// What a member hands over is bounded as what its mailbox holds is:
/// junk is dropped, a request handed over by a device other than its
/// signer is dropped, one member's many requests wait as one, and requests
/// whose signer's keys are missing are kept within the bound for one
/// space.
#[tokio::test]
async fn junk_and_replayed_requests_handed_over_are_bounded() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    let bobs = grants(&alice, space, &bob).await;
    let member = MemberRef::device(bob.device_id());

    assert!(
        alice
            .take_handed_item(&bob.device_id(), &[0; 2_000])
            .await
            .is_err()
    );
    // Many requests and replays from Bob: one waits, from its first sight.
    let mut first = None;
    for id in 0..100u8 {
        let signed = request(space, &bob, member, bobs.clone(), id % 10);
        let item = frasil_transport::mailbox::seal_leave_item_with(
            &signed,
            alice.public_keys(),
            &[id; frasil_crypto::wrap::ENCAPSULATION_RANDOMNESS],
        )
        .unwrap();
        alice
            .take_handed_item(&bob.device_id(), &item)
            .await
            .unwrap();
        let sight = alice.lock().await.leaves.waiting[&space][0].first;
        assert_eq!(*first.get_or_insert(sight), sight);
        clock.advance(1);
    }
    assert_eq!(alice.leave_requests_waiting(space).await, 1);

    // A device whose keys Alice lacks hands over requests it signed: they
    // wait for its keys, at most 16 of them for the space.
    let stranger = device(9, &clock).await;
    for id in 0..20u8 {
        let signed = request(
            space,
            &stranger,
            MemberRef::device(stranger.device_id()),
            vec![EventId([id; 32])],
            id,
        );
        let item = frasil_transport::mailbox::seal_leave_item_with(
            &signed,
            alice.public_keys(),
            &[id; frasil_crypto::wrap::ENCAPSULATION_RANDOMNESS],
        )
        .unwrap();
        assert_eq!(
            alice
                .take_handed_item(&stranger.device_id(), &item)
                .await
                .unwrap_err(),
            Error::Class("NoHybridKey")
        );
    }
    assert_eq!(alice.lock().await.leaves.unverified.len(), 16);
    assert!(
        alice
            .answers_for(&stranger.device_id(), usize::MAX)
            .await
            .is_empty()
    );
}

/// Once the leaver holds its removal, its items end with their deposits
/// and its requests are acted on, with nothing told but the removal: an
/// acknowledgement that arrives after is `UnknownRequest`.
#[tokio::test]
async fn kept_items_end_when_the_roster_shows_the_removal() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    let mut acted = bob.leave_acted();
    let leaving = bob.leave_via(space, &[PEER.to_owned()]).await.unwrap().0;
    assert_eq!(deposits(&bob).await, 1);
    alice
        .take_mailbox_item(&leaving.deposits[0].1)
        .await
        .unwrap();
    alice.act_on_leave_requests(space).await.unwrap().unwrap();
    let answers = alice.answers_for(&bob.device_id(), usize::MAX).await;
    assert_eq!(answers.len(), 1);

    carry(&alice, &bob, space).await;
    bob.settle_leaves().await.unwrap();
    assert!(bob.leave_acted_on(space).await);
    assert!(bob.leave_items_for(&alice.device_id()).await.is_empty());
    assert_eq!(deposits(&bob).await, 0);
    assert!(at_rest(&bob, space).await.iter().all(|(_, acted)| *acted));
    assert_eq!(
        bob.take_handed_item(&alice.device_id(), &answers[0])
            .await
            .unwrap_err(),
        Error::Class("UnknownRequest")
    );
    assert!(acted.try_recv().is_err(), "only the removal tells");
}

/// Items kept 30 days end with their records and deposits: at the
/// upkeep, and when the device opens.
#[tokio::test]
async fn kept_items_end_after_thirty_days() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let (bob, reopen) = reopenable(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    bob.leave_via(space, &[PEER.to_owned()]).await.unwrap();
    clock.advance(crate::leave_done::KEEP_ITEMS - 1);
    bob.settle_leaves().await.unwrap();
    assert_eq!(bob.leave_items_for(&alice.device_id()).await.len(), 1);
    clock.advance(1);
    assert!(bob.leave_items_for(&alice.device_id()).await.is_empty());
    bob.settle_leaves().await.unwrap();
    assert!(sent(&bob, space).await.is_empty());
    assert!(at_rest(&bob, space).await.is_empty());
    assert_eq!(deposits(&bob).await, 0);
    assert!(!bob.leave_acted_on(space).await);

    // Asked again, then opened again past the 30 days.
    bob.leave_via(space, &[PEER.to_owned()]).await.unwrap();
    bob.keep_reading().await.unwrap();
    drop(bob);
    clock.advance(crate::leave_done::KEEP_ITEMS);
    let bob = reopen().await;
    assert!(sent(&bob, space).await.is_empty());
    assert!(at_rest(&bob, space).await.is_empty());
    assert_eq!(deposits(&bob).await, 0);
}

/// Items outlast a restart, as the same bytes, and go with the space when
/// the device forgets it.
#[tokio::test]
async fn kept_items_outlast_a_restart_and_go_when_the_space_is_forgotten() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let (bob, reopen) = reopenable(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    bob.leave(space).await.unwrap();
    let before = bob.leave_items_for(&alice.device_id()).await;
    bob.keep_reading().await.unwrap();
    drop(bob);
    let bob = reopen().await;
    let after = bob.leave_items_for(&alice.device_id()).await;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].item, before[0].item);
    assert_eq!(after[0].request, before[0].request);
    bob.forget_space(&space).await.unwrap();
    assert!(bob.leave_items_for(&alice.device_id()).await.is_empty());
    assert!(!bob.leave_acted_on(space).await);
}

/// Asking again replaces the earlier requests' records and the deposits
/// that carry their items, in the commit that keeps the new ones.
#[tokio::test]
async fn asking_again_replaces_the_items_and_their_deposits() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let (bob, reopen) = reopenable(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    bob.leave_via(space, &[PEER.to_owned()]).await.unwrap();
    bob.keep_reading().await.unwrap();
    drop(bob);
    // After a restart the device no longer knows its deposits' IDs: the
    // items they carry name them.
    let bob = reopen().await;
    assert_eq!(deposits(&bob).await, 1);
    bob.leave_via(space, &[PEER.to_owned()]).await.unwrap();
    let kept = sent(&bob, space).await;
    assert_eq!(kept.len(), 1);
    assert_eq!(at_rest(&bob, space).await, [(kept[0].0.to_vec(), false)]);
    assert_eq!(deposits(&bob).await, 1, "one set is kept");
}

/// Grants `of`'s person `write` in `space`, which `alice` administers, and
/// carries the space to `of`: `of` is then in through its device member
/// and through its person.
async fn through_person(alice: &Engine, space: EventId, of: &Engine) -> [u8; 32] {
    let person = of.make_person(&[40; 32]).await.unwrap().person;
    alice
        .receive_list(of.list_events(&person).await)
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
    carry(alice, of, space).await;
    person
}

/// The request IDs `engine` sent in `space`, by the member each names:
/// its device member's, then its person's.
async fn by_member(engine: &Engine, space: EventId) -> ([u8; 16], [u8; 16]) {
    let state = engine.lock().await;
    let sent = &state.leaves.sent[&space];
    let find = |member: MemberRef| {
        sent.iter()
            .find(|s| crate::leave_done::record_member(&s.record) == member)
            .map(|s| s.request)
            .expect("a request for the member")
    };
    let person = state.person.expect("a person");
    (
        find(MemberRef::device(engine.device_id())),
        find(MemberRef::person(person)),
    )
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

/// A leaver in through its device member and its person asks for both.
/// One acknowledged, the other never answered: its leave is not acted on,
/// nor once the other's 30 days have passed and its record is gone, while
/// the person's grant stays in force. Its removal settles it.
#[tokio::test]
async fn an_unanswered_request_keeps_the_leave_open_past_its_thirty_days() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    let person = through_person(&alice, space, &bob).await;
    let mut acted = bob.leave_acted();
    bob.leave(space).await.unwrap();
    let (own, persons) = by_member(&bob, space).await;

    bob.take_leave_done(&ack(space, own, &alice)).await.unwrap();
    assert!(
        !bob.leave_acted_on(space).await,
        "its person's request waits"
    );
    assert!(acted.try_recv().is_err());
    clock.advance(crate::leave_done::KEEP_ITEMS);
    bob.settle_leaves().await.unwrap();
    assert_eq!(sent(&bob, space).await, [(own, true)]);
    assert_eq!(at_rest(&bob, space).await, [(own.to_vec(), true)]);
    assert!(
        !bob.leave_acted_on(space).await,
        "still in through its person, whose request went unanswered"
    );
    assert!(acted.try_recv().is_err());
    let _ = persons;

    // The roster holds neither any longer: acted on, with nothing told.
    alice
        .remove(space, MemberRef::person(person))
        .await
        .unwrap();
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(&alice, &bob, space).await;
    bob.settle_leaves().await.unwrap();
    assert!(bob.leave_acted_on(space).await);
    assert!(acted.try_recv().is_err());
}

/// A leave acted on stays so only while the device is not granted again: a
/// new grant after its removal makes it false, and its records go; and a
/// removal and a new grant that reach the leaver together settle its
/// requests as not acted on, and it writes again.
#[tokio::test]
async fn a_new_grant_ends_a_leave_acted_on() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    let leaving = bob.leave(space).await.unwrap();
    alice
        .take_mailbox_item(&leaving.deposits[0].1)
        .await
        .unwrap();
    alice.act_on_leave_requests(space).await.unwrap().unwrap();
    let answers = alice.answers_for(&bob.device_id(), usize::MAX).await;
    bob.take_handed_item(&alice.device_id(), &answers[0])
        .await
        .unwrap();
    assert!(bob.leave_acted_on(space).await);
    carry(&alice, &bob, space).await;
    bob.settle_leaves().await.unwrap();
    assert!(bob.leave_acted_on(space).await);

    // Granted again after its removal.
    admit(&alice, space, &bob).await;
    assert!(!bob.leave_acted_on(space).await);
    bob.settle_leaves().await.unwrap();
    assert!(sent(&bob, space).await.is_empty());
    assert!(at_rest(&bob, space).await.is_empty());

    // Asked again, then removed and granted again before the leaver hears
    // of either: no grant it named is in force, but another is, so its
    // requests are not acted on, their records go, and it writes again.
    let before = grants(&alice, space, &bob).await;
    bob.leave(space).await.unwrap();
    assert!(Engine::has_left(
        &*bob.lock().await,
        &space,
        &bob.device_id()
    ));
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    assert_ne!(grants(&alice, space, &bob).await, before);
    carry(&alice, &bob, space).await;
    assert!(!bob.leave_acted_on(space).await);
    assert!(!Engine::has_left(
        &*bob.lock().await,
        &space,
        &bob.device_id()
    ));
    bob.settle_leaves().await.unwrap();
    assert!(sent(&bob, space).await.is_empty());
    assert!(at_rest(&bob, space).await.is_empty());
    assert!(!bob.leave_acted_on(space).await);
}

/// An acknowledgement counts only from a device the leaver's roster holds
/// at `administer`, or as the author of the removal of the request's
/// member: Lee, lowered having removed no one, is refused; Kim, lowered
/// after it removed Bob's person, is taken for the person's request and
/// refused for his device member's; Alice, who still administers, is
/// taken. A refusal changes nothing.
#[tokio::test]
async fn an_acknowledgement_needs_an_administrator_or_the_removal_s_author() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let kim = device(3, &clock).await;
    let lee = device(4, &clock).await;
    let space = alice.create_space().await.unwrap();
    administrator(&alice, space, &kim, 100).await;
    administrator(&alice, space, &lee, 50).await;
    admit(&alice, space, &bob).await;
    let person = through_person(&alice, space, &bob).await;
    bob.leave(space).await.unwrap();
    let (own, persons) = by_member(&bob, space).await;

    carry(&alice, &kim, space).await;
    kim.remove(space, MemberRef::person(person)).await.unwrap();
    carry(&kim, &alice, space).await;
    for lowered in [&kim, &lee] {
        alice
            .set_level(space, MemberRef::device(lowered.device_id()), Level::Write)
            .await
            .unwrap();
    }
    carry(&alice, &bob, space).await;
    for lowered in [&kim, &lee] {
        let level = bob
            .read(&space, |r| {
                r.roster().level(&MemberRef::device(lowered.device_id()))
            })
            .await
            .unwrap();
        assert_eq!(level, Some(Level::Write));
    }
    bob.settle_leaves().await.unwrap();
    assert_eq!(sent(&bob, space).await.len(), 2);
    assert!(sent(&bob, space).await.iter().all(|(_, acted)| !acted));

    for (request, signer) in [(own, &lee), (persons, &lee), (own, &kim)] {
        assert_eq!(
            bob.take_leave_done(&ack(space, request, signer)).await,
            Err(Error::Class("NotAnAdministrator"))
        );
    }
    assert!(sent(&bob, space).await.iter().all(|(_, acted)| !acted));
    bob.take_leave_done(&ack(space, persons, &kim))
        .await
        .unwrap();
    assert!(!bob.leave_acted_on(space).await);
    bob.take_leave_done(&ack(space, own, &alice)).await.unwrap();
    assert!(sent(&bob, space).await.iter().all(|(_, acted)| *acted));
    assert!(bob.leave_acted_on(space).await);
}

/// An administering device answers a request for a member out already
/// only from a device that could have asked for that member, and for one
/// member at most four times a run: the latest answer again, with no new
/// signature, for its own request ID, and none for an earlier one or past
/// the four. Each new one is deposited once, in a space shown to peers.
#[tokio::test]
async fn answers_for_a_removed_member_are_bounded() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let carol = device(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    admit(&alice, space, &carol).await;
    let carols = grants(&alice, space, &carol).await;
    for member in [&bob, &carol] {
        alice
            .remove(space, MemberRef::device(member.device_id()))
            .await
            .unwrap();
    }
    let shown = usize::from(alice.shown_to_peers(&space).await);
    let member = MemberRef::device(carol.device_id());
    let ask = async |signer: &Engine, id: u8| {
        alice
            .take_request_over(
                space,
                &request(space, signer, member, carols.clone(), id),
                false,
                true,
            )
            .await
    };

    // Bob, whose keys Alice holds, asks for Carol: no answer.
    let (taken, answer) = ask(&bob, 1).await;
    assert_eq!(taken.unwrap_err(), Error::Class("NoSuchMember"));
    assert!(answer.is_none());
    assert!(alice.take_answer_deposits().await.is_empty());

    // Carol asks under six request IDs: four answers.
    let mut answered = Vec::new();
    for id in 10..16u8 {
        let (taken, answer) = ask(&carol, id).await;
        assert_eq!(taken.unwrap_err(), Error::Class("NoSuchMember"));
        answered.push(answer);
    }
    assert!(answered[..4].iter().all(Option::is_some));
    assert!(answered[4..].iter().all(Option::is_none));
    assert_eq!(alice.take_answer_deposits().await.len(), 4 * shown);
    // The latest again: the same answer, not deposited again; an earlier
    // one gets none.
    let (_, again) = ask(&carol, 13).await;
    assert_eq!(again, answered[3]);
    let (_, earlier) = ask(&carol, 10).await;
    assert!(earlier.is_none());
    assert!(alice.take_answer_deposits().await.is_empty());
}

/// In a build without member connections, a member with no peer of the
/// space to keep its request for, and no administering device connected,
/// has no way to send it: nothing is signed or recorded, and it writes on
/// (admission.md, 3.17 Leave requests, "How the leaver sends").
#[cfg(not(feature = "iroh"))]
#[tokio::test]
async fn without_member_connections_a_leaver_with_no_way_to_send_signs_nothing() {
    use crate::{Device, Options, Storage};
    let open = async |key: u8| {
        Device::open_with(Storage::Memory, &[key; 32], Options::new().never_restored())
            .await
            .expect("a device")
    };
    let alice = open(11).await;
    let bob = open(12).await;
    let space = alice.create_space().await.unwrap();
    let id = EventId(*space.id().as_bytes());
    admit(alice.engine(), id, bob.engine()).await;
    let theirs = bob.space(space.id()).await.unwrap();
    assert!(matches!(theirs.leave().await, Err(Error::Connection(_))));
    let state = bob.engine().lock().await;
    assert!(!state.leaves.left.contains_key(&id));
    assert!(!state.leaves.sent.contains_key(&id));
    assert!(!Engine::has_left(&state, &id, &bob.engine().device_id()));
}

/// "The answer": an administering device keeps the latest answer and the
/// count of at most 256 members in a run, the first it answers, and none
/// goes, so that no member's count of four starts again: past 256, a
/// removal it signs is still answered, keeping nothing, and no other
/// member is answered in the second case. The answers waiting to be handed
/// over and to be deposited are 256 each at most, the oldest out first.
#[test]
fn the_answers_kept_stay_within_their_bounds() {
    use crate::leave_done::{ANSWERS, Answer, Answers, MEMBER_ANSWERS, Turn};
    let space = EventId([1; 32]);
    let device = |member: usize| {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&(member as u64).to_be_bytes());
        DeviceId(id)
    };
    let request = |member: usize, id: u8| LeaveRequest {
        space: space.0,
        member: MemberRef::device(device(member)),
        grants: vec![EventId([2; 32])],
        request: [id; 16],
        device: device(member),
    };
    let answer = |request: &LeaveRequest| Answer {
        space,
        to: request.device,
        request: request.request,
        item: request.request.to_vec(),
        at: Vec::new(),
    };
    let mut answers = Answers::default();
    for member in 0..ANSWERS {
        for id in 0..6u8 {
            let asked = request(member, id);
            match answers.turn(&space, &asked, false) {
                Turn::Sign => answers.made(asked.member, &answer(&asked)),
                Turn::Refuse => assert!(id >= MEMBER_ANSWERS, "{member} {id}"),
                Turn::Again(_) => panic!("{member} {id}"),
            }
        }
    }
    assert_eq!(answers.made.len(), ANSWERS);
    // A member past 256: not answered in the second case; a removal of it
    // is answered and kept nowhere, so it stays unanswered in the second
    // case.
    let more = request(ANSWERS, 0);
    assert_eq!(answers.turn(&space, &more, false), Turn::Refuse);
    assert_eq!(answers.turn(&space, &more, true), Turn::Sign);
    answers.made(more.member, &answer(&more));
    assert_eq!(answers.made.len(), ANSWERS);
    assert_eq!(answers.turn(&space, &more, false), Turn::Refuse);
    // The first member answered is still kept: its count holds, and its
    // latest answer goes again for its request ID.
    assert_eq!(answers.turn(&space, &request(0, 9), false), Turn::Refuse);
    let latest = request(0, MEMBER_ANSWERS - 1);
    assert_eq!(
        answers.turn(&space, &latest, false),
        Turn::Again(answer(&latest))
    );
    // A removal of a member kept is answered past its four, and counted.
    assert_eq!(answers.turn(&space, &request(0, 20), true), Turn::Sign);

    // 257 answers to send: the oldest of each queue goes.
    let mut queued = Answers::default();
    for member in 0..=ANSWERS {
        queued.queue(answer(&request(member, 0)), true, true);
    }
    assert_eq!(queued.to_hand.len(), ANSWERS);
    assert_eq!(queued.to_deposit.len(), ANSWERS);
    assert_eq!(queued.to_hand.front().unwrap().to, device(1));
    assert_eq!(queued.to_deposit.front().unwrap().to, device(1));
    // One that waits to be handed over already is not kept twice.
    queued.queue(answer(&request(ANSWERS, 0)), false, true);
    assert_eq!(queued.to_hand.len(), ANSWERS);
    assert_eq!(queued.to_hand.front().unwrap().to, device(1));
}

/// Over a live member connection, Alice takes Bob's request as he hands it
/// over and signs his removal, which detaches the connection's last attach
/// and so closes it; the acknowledgement she hands him just before goes
/// out before the close. On a runtime of one thread nothing sends what she
/// wrote unless the close waits for it (transport.md, 3.16 The iroh
/// binding).
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "current_thread")]
async fn an_acknowledgement_handed_over_as_the_connection_closes_arrives() {
    use crate::advanced::node::Node;
    use frasil_transport::ticket::TicketKind;
    use std::time::Duration;

    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    let mut acted = bob.leave_acted();
    bob.leave(space).await.unwrap();
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    alice_node
        .dial(&bob_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        while alice.leave_requests_waiting(space).await == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Bob's request at Alice");
    assert!(alice.act_on_leave_requests(space).await.unwrap().is_some());
    let told = tokio::time::timeout(Duration::from_secs(20), acted.recv())
        .await
        .expect("the acknowledgement at Bob");
    assert_eq!(told.unwrap(), space);
    assert!(bob.leave_acted_on(space).await);
}

/// Alice holds Bob out and took his request from the mailbox already, so
/// the acknowledgement waits for the next member connection with his
/// device. She dials him, hands it over once his `Identify` verifies,
/// detaches the attach as soon as she checks him, and closes the
/// connection. `hooks` are set on Bob, with `alice_hooks` on Alice, before
/// the dial. Whether Bob was told of the space, once his side of the
/// connection ended.
#[cfg(feature = "iroh")]
async fn acknowledged_on_a_connection_closed_at_once(
    keys: (u8, u8),
    alice_hooks: &[&std::sync::Mutex<std::collections::BTreeSet<DeviceId>>],
    hooks: &[&std::sync::Mutex<std::collections::BTreeSet<DeviceId>>],
) -> bool {
    use crate::advanced::node::Node;
    use frasil_transport::ticket::TicketKind;
    use std::time::Duration;

    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(keys.0, &clock).await;
    let bob = device(keys.1, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    let mut acted = bob.leave_acted();
    let leaving = bob.leave(space).await.unwrap();
    let (_, item) = &leaving.deposits[0];
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    assert_eq!(
        alice.take_mailbox_item(item).await.unwrap_err(),
        Error::Class("NoSuchMember")
    );
    for hook in alice_hooks {
        crate::member::hooks::add(hook, alice.device_id());
    }
    for hook in hooks {
        crate::member::hooks::add(hook, bob.device_id());
    }
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    alice_node
        .dial(&bob_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    // Bob's side of the connection ends once it took what was left.
    tokio::time::timeout(Duration::from_secs(20), async {
        while bob_node.served() == 0 || bob_node.connected_to(&alice_node.key()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the connection ends at Bob");
    let told = acted.try_recv().ok();
    assert_eq!(told.is_some(), bob.leave_acted_on(space).await);
    told.is_some_and(|told| told == space)
}

/// Bob's own hand-over of his request finds the connection Alice closed
/// with `done`. He takes the acknowledgement all the same (transport.md,
/// 3.14 Mailboxes, "Over a member connection").
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "current_thread")]
async fn an_acknowledgement_on_a_connection_closed_at_once_is_taken() {
    use crate::member::hooks;
    assert!(
        acknowledged_on_a_connection_closed_at_once(
            (91, 92),
            &[],
            &[&hooks::HAND_OVER_AFTER_CLOSE]
        )
        .await
    );
}

/// As [`an_acknowledgement_on_a_connection_closed_at_once_is_taken`], but
/// Alice closes with `malformed`, as for a failure of Bob's: Bob takes
/// nothing more of what she sent.
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "current_thread")]
async fn an_acknowledgement_on_a_connection_closed_with_an_error_is_not_taken() {
    use crate::member::hooks;
    assert!(
        !acknowledged_on_a_connection_closed_at_once(
            (93, 94),
            &[&hooks::CLOSE_FAILED],
            &[&hooks::HAND_OVER_AFTER_CLOSE]
        )
        .await
    );
}

/// Bob sends nothing after his own `Identify` until Alice closed the
/// connection with `done`, so that his next send fails with her `Identify`
/// still unread before her acknowledgement: it verifies first, and he takes
/// the acknowledgement.
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "current_thread")]
async fn an_acknowledgement_behind_an_identify_left_unread_is_taken() {
    use crate::member::hooks;
    assert!(
        acknowledged_on_a_connection_closed_at_once((95, 96), &[], &[&hooks::SEND_AFTER_CLOSE])
            .await
    );
}

/// Alice and Bob share two spaces; she removed him from one, and he hands
/// her his request to leave it over the connection of the other. She
/// answers it, but the connection is closed before her answer goes: she
/// keeps the answer, to hand over on the next connection with his device
/// (admission.md, 3.17 Leave requests, "The answer").
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "current_thread")]
async fn an_answer_the_connection_could_not_send_is_kept() {
    use crate::advanced::node::Node;
    use crate::member::hooks;
    use frasil_transport::ticket::TicketKind;
    use std::time::Duration;

    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(97, &clock).await;
    let bob = device(98, &clock).await;
    let left = alice.create_space().await.unwrap();
    let kept = alice.create_space().await.unwrap();
    admit(&alice, left, &bob).await;
    admit(&alice, kept, &bob).await;
    bob.leave(left).await.unwrap();
    alice
        .remove(left, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    hooks::add(&hooks::CLOSE_BEFORE_ANSWER, alice.device_id());
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    alice_node
        .dial(&bob_node.ticket(TicketKind::Member), vec![kept])
        .await
        .unwrap();
    let answers = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let answers = alice.answers_for(&bob.device_id(), 8).await;
            if !answers.is_empty() {
                return answers;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the answer kept at Alice");
    assert_eq!(answers.len(), 1);
}

/// Hooks a test sets on one device.
#[cfg(feature = "iroh")]
type Hooks<'a> = &'a [&'a std::sync::Mutex<std::collections::BTreeSet<DeviceId>>];

/// Alice signed Bob's removal at his request and restarted, keeping no
/// answer; then, with `hooks` set on Bob, Bob dials her and the connection
/// hands his request over again. Gives Alice, Bob, the space and their
/// nodes, once the dial is made.
#[cfg(feature = "iroh")]
async fn handed_over_again(
    keys: (u8, u8),
    hooks: Hooks<'_>,
) -> (
    Engine,
    Engine,
    EventId,
    crate::advanced::node::Node,
    crate::advanced::node::Node,
) {
    let (alice, bob, space, ()) = removed_at_request(keys, async |_, _, _| {}).await;
    set(&bob, hooks);
    let (bob_node, alice_node) = dialed(&bob, &alice, space).await;
    (alice, bob, space, alice_node, bob_node)
}

/// `admin` signed the removal of `leaver` from a space at its request, and
/// then restarted before it handed its acknowledgement over: it keeps
/// none, and `leaver` does not hold its removal. `prepare` runs on both
/// and the space once `leaver` is a member, before it leaves. Gives the admin as it
/// opened again, the leaver, the space, and what `prepare` gave.
#[cfg(feature = "iroh")]
async fn removed_at_request<T>(
    keys: (u8, u8),
    prepare: impl AsyncFnOnce(&Engine, &Engine, EventId) -> T,
) -> (Engine, Engine, EventId, T) {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let (admin, reopen) = reopenable(keys.0, &clock).await;
    let leaver = device(keys.1, &clock).await;
    let space = admin.create_space().await.unwrap();
    admit(&admin, space, &leaver).await;
    carry(&admin, &leaver, space).await;
    let prepared = prepare(&admin, &leaver, space).await;
    leaver.leave(space).await.unwrap();
    let items = leaver.leave_items_for(&admin.device_id()).await;
    assert_eq!(items.len(), 1);
    assert_eq!(
        admin
            .take_handed_item(&leaver.device_id(), &items[0].item)
            .await
            .unwrap(),
        None
    );
    assert!(admin.act_on_leave_requests(space).await.unwrap().is_some());
    assert!(!member(&admin, space, &leaver).await);
    drop(admin);
    let admin = reopen().await;
    assert!(
        admin
            .answers_for(&leaver.device_id(), usize::MAX)
            .await
            .is_empty()
    );
    assert!(!leaver.leave_acted_on(space).await);
    (admin, leaver, space, prepared)
}

/// Sets `hooks` on `device`'s member connections.
#[cfg(feature = "iroh")]
fn set(device: &Engine, hooks: Hooks<'_>) {
    for hook in hooks {
        crate::member::hooks::add(hook, device.device_id());
    }
}

/// The nodes of `dialer` and `listener`, once `dialer` dialed `listener`
/// leading with `space`.
#[cfg(feature = "iroh")]
async fn dialed(
    dialer: &Engine,
    listener: &Engine,
    space: EventId,
) -> (crate::advanced::node::Node, crate::advanced::node::Node) {
    use crate::advanced::node::Node;
    use frasil_transport::ticket::TicketKind;

    let dialing = Node::loopback(dialer.clone()).await.unwrap();
    let listening = Node::loopback(listener.clone()).await.unwrap();
    dialing
        .dial(&listening.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    (dialing, listening)
}

/// Waits until `done` holds, for at most 20 seconds.
#[cfg(feature = "iroh")]
async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let waited = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while !done().await {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "not within 20 seconds: {what}");
}

/// Whether the member connection `node` made or took with `other` ended
/// at `node`.
#[cfg(feature = "iroh")]
fn ended(node: &crate::advanced::node::Node, other: &crate::advanced::node::Node) -> bool {
    node.served() > 0 && !node.connected_to(&other.key())
}

/// Waits until the connection between two nodes ended at both, and checks
/// that each ended well within the close's bound of `closer`'s last close
/// with `done`: no step of it waited for the bound.
#[cfg(feature = "iroh")]
async fn ends_at_once(
    closer: &Engine,
    nodes: (&crate::advanced::node::Node, &crate::advanced::node::Node),
) {
    let (one, two) = nodes;
    let mut ends = Vec::new();
    for (node, other) in [(one, two), (two, one)] {
        until("the connection ended", async || ended(node, other)).await;
        ends.push(std::time::Instant::now());
    }
    let started = crate::member::hooks::closed_at(&closer.device_id()).expect("a close");
    for end in ends {
        let took = end.saturating_duration_since(started);
        assert!(took < crate::member::CLOSE_WAIT / 3, "{took:?}");
    }
}

/// Alice signed Bob's removal at his request, and then restarted before
/// she handed her acknowledgement over: she keeps none. Bob, who does not
/// hold his removal yet, dials her again and hands the same request over.
/// Her roster check holds him out, so she detaches the connection's only
/// attach and closes it; the request he handed over just after his
/// `Identify` is read before the close all the same, and her answer
/// reaches him on that connection (admission.md, 3.17 Leave requests,
/// "The answer").
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_handed_over_again_after_the_removal_is_answered() {
    let (alice, bob, space, alice_node, bob_node) = handed_over_again((111, 112), &[]).await;
    until("the acknowledgement at Bob", async || {
        bob.leave_acted_on(space).await
    })
    .await;
    ends_at_once(&alice, (&alice_node, &bob_node)).await;
    // One connection carried it.
    assert_eq!(bob_node.served(), 1);
    assert!(
        alice
            .answers_for(&bob.device_id(), usize::MAX)
            .await
            .is_empty()
    );
    alice_node.close().await;
    bob_node.close().await;
}

/// As [`a_request_handed_over_again_after_the_removal_is_answered`], but
/// Bob sends Alice, just before his request, a message her check refuses:
/// she closes the connection with `malformed`, and takes nothing he sent
/// after it.
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_after_a_failed_check_is_taken_as_the_connection_closes() {
    use crate::member::hooks;

    let (alice, bob, space, alice_node, bob_node) =
        handed_over_again((113, 114), &[&hooks::MALFORMED_BEFORE_ITEMS]).await;
    until("the connection ends at Bob", async || {
        ended(&bob_node, &alice_node)
    })
    .await;
    assert!(!bob.leave_acted_on(space).await);
    assert!(
        alice
            .answers_for(&bob.device_id(), usize::MAX)
            .await
            .is_empty(),
        "Alice took no request"
    );
    alice_node.close().await;
    bob_node.close().await;
}

/// As [`a_request_handed_over_again_after_the_removal_is_answered`], but
/// Alice and Bob share a second space, which Bob offers just after he
/// hands his request over: his `Offer` crosses Alice's `Detach` of the
/// connection's only attach. Her close reads it with her side of the
/// control stream still open, and answers it as on a live connection: the
/// second space attaches, the close is called off, and the connection
/// carries on, and Alice's node serves it again (transport.md, 3.16 The
/// iroh binding).
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_that_crosses_the_close_attaches_its_space() {
    let (alice, bob, space, other) = removed_at_request((161, 162), async |alice, bob, _| {
        let other = alice.create_space().await.unwrap();
        admit(alice, other, bob).await;
        other
    })
    .await;
    let (bob_node, alice_node) = dialed(&bob, &alice, space).await;
    until("the acknowledgement at Bob", async || {
        bob.leave_acted_on(space).await
    })
    .await;
    until("the second space attached at both", async || {
        alice.attaches_with(&other, &bob.device_id()) > 0
            && bob.attaches_with(&other, &alice.device_id()) > 0
    })
    .await;
    let started = crate::member::hooks::closed_at(&alice.device_id()).expect("Alice's close");
    let took = started.elapsed();
    assert!(took < crate::member::CLOSE_WAIT / 3, "{took:?}");
    // The one connection carries on. Alice's node serves it once her close
    // has read what the connection brought, just after the space attaches.
    until("Alice's node serves the connection", async || {
        alice_node.serving(&bob_node.key())
    })
    .await;
    assert_eq!(bob_node.served(), 1);
    assert!(bob_node.connected_to(&alice_node.key()));
    assert!(
        alice
            .answers_for(&bob.device_id(), usize::MAX)
            .await
            .is_empty()
    );
    alice_node.close().await;
    bob_node.close().await;
}

/// As [`an_offer_that_crosses_the_close_attaches_its_space`], but Alice
/// also removed Bob from the second space: his offer of it is proved in
/// her close, and her roster check then detaches it. Her close carries on
/// as the one close it was, and ends at once.
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_detached_in_the_close_leaves_it_one_close() {
    let (alice, bob, space, other) = removed_at_request((194, 195), async |alice, bob, _| {
        let other = alice.create_space().await.unwrap();
        admit(alice, other, bob).await;
        other
    })
    .await;
    alice
        .remove(other, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let (bob_node, alice_node) = dialed(&bob, &alice, space).await;
    ends_at_once(&alice, (&alice_node, &bob_node)).await;
    assert!(bob.leave_acted_on(space).await);
    assert_eq!(bob.attaches_with(&other, &alice.device_id()), 0);
    let me = alice.device_id();
    let closes = crate::member::hooks::CLOSES
        .lock()
        .unwrap()
        .iter()
        .filter(|(device, _)| *device == me)
        .count();
    assert_eq!(closes, 1);
    alice_node.close().await;
    bob_node.close().await;
}

/// As [`an_offer_that_crosses_the_close_attaches_its_space`], but Alice
/// forgot the second space before her restart: she refuses each of Bob's
/// offers of it. Once she refused his last, Bob has nothing attached or
/// offered on the connection, and closes it as the end her `Detach`
/// detached: both ends close at once, not at the close's bound.
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_refused_in_the_close_ends_it_at_once() {
    let (alice, bob, space, other) = removed_at_request((163, 164), async |alice, bob, _| {
        let other = alice.create_space().await.unwrap();
        admit(alice, other, bob).await;
        alice.forget_space(&other).await.unwrap();
        other
    })
    .await;
    let (bob_node, alice_node) = dialed(&bob, &alice, space).await;
    ends_at_once(&alice, (&alice_node, &bob_node)).await;
    assert!(bob.leave_acted_on(space).await);
    assert_eq!(bob.attaches_with(&other, &alice.device_id()), 0);
    alice_node.close().await;
    bob_node.close().await;
}

/// As [`a_request_handed_over_again_after_the_removal_is_answered`], but
/// Bob also admitted Alice to a space of his own, and hands her its
/// welcome just before his request. Alice reads it in her close and does
/// not take it, while she answers the request behind it: its check would
/// attach the space on a connection that closes (transport.md, 3.14
/// Mailboxes, "Over a member connection").
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_welcome_read_in_a_close_is_not_taken() {
    let (alice, bob, space, ()) = removed_at_request((165, 166), async |_, _, _| {}).await;
    let welcomed = bob.create_space().await.unwrap();
    bob.admit_member(welcomed, space, alice.device_id(), Level::Read, None)
        .await
        .unwrap();
    assert!(!bob.links().welcomes_for(&alice.device_id()).is_empty());
    let (bob_node, alice_node) = dialed(&bob, &alice, space).await;
    ends_at_once(&alice, (&alice_node, &bob_node)).await;
    assert!(
        bob.leave_acted_on(space).await,
        "the request behind it read"
    );
    assert!(!alice.spaces().await.contains(&welcomed));
    assert!(!alice.is_checking(&welcomed).await);
    alice_node.close().await;
    bob_node.close().await;
}

/// Bob signed Alice's removal at her request and restarted, keeping no
/// answer; she also admitted him to a space of her own. She dials him and
/// detaches the connection's only attach before she hands him her request
/// again and the space's welcome, so that he reads both after her
/// `Detach`, in his close as the end it detached: he takes the request and
/// keeps his answer for a later connection, since his side of the control
/// stream is already finished, and does not take the welcome.
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_detached_keeps_its_answers_and_takes_no_welcome() {
    use crate::member::hooks;

    let (bob, alice, space, welcomed) =
        removed_at_request((167, 168), async |bob, alice, space| {
            let welcomed = alice.create_space().await.unwrap();
            alice
                .admit_member(welcomed, space, bob.device_id(), Level::Read, None)
                .await
                .unwrap();
            welcomed
        })
        .await;
    assert!(!alice.links().welcomes_for(&bob.device_id()).is_empty());
    // Bob's roster check waits for heads Alice never sends: he does not
    // detach the attach himself.
    set(&bob, &[&hooks::CHECK_AFTER_HEADS]);
    set(&alice, &[&hooks::ITEMS_AFTER_DETACH]);
    let (alice_node, bob_node) = dialed(&alice, &bob, space).await;
    ends_at_once(&alice, (&alice_node, &bob_node)).await;
    assert_eq!(
        bob.answers_for(&alice.device_id(), usize::MAX).await.len(),
        1
    );
    assert!(!alice.leave_acted_on(space).await);
    assert!(!bob.spaces().await.contains(&welcomed));
    assert!(!bob.is_checking(&welcomed).await);
    alice_node.close().await;
    bob_node.close().await;
}

/// As [`a_request_handed_over_again_after_the_removal_is_answered`], but
/// as her close begins Alice's side of the connection has sent as many
/// items as the span allows: her answer is kept for a later connection
/// (transport.md, 3.14 Mailboxes, "Over a member connection").
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_past_the_span_in_a_close_is_kept() {
    use crate::member::hooks;

    let (alice, bob, space, ()) = removed_at_request((169, 170), async |_, _, _| {}).await;
    set(&alice, &[&hooks::FULL_SEND_WINDOW]);
    let (bob_node, alice_node) = dialed(&bob, &alice, space).await;
    ends_at_once(&alice, (&alice_node, &bob_node)).await;
    assert_eq!(
        alice.answers_for(&bob.device_id(), usize::MAX).await.len(),
        1
    );
    assert!(!bob.leave_acted_on(space).await);
    alice_node.close().await;
    bob_node.close().await;
}

/// As [`a_request_handed_over_again_after_the_removal_is_answered`], but
/// the send of Alice's answer in her close fails: she keeps the answer
/// for a later connection, and closes at once.
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_whose_send_fails_in_a_close_is_kept() {
    use crate::member::hooks;

    let (alice, bob, space, ()) = removed_at_request((171, 172), async |_, _, _| {}).await;
    set(&alice, &[&hooks::CLOSE_BEFORE_ANSWER]);
    let (bob_node, alice_node) = dialed(&bob, &alice, space).await;
    ends_at_once(&alice, (&alice_node, &bob_node)).await;
    assert_eq!(
        alice.answers_for(&bob.device_id(), usize::MAX).await.len(),
        1
    );
    assert!(!bob.leave_acted_on(space).await);
    alice_node.close().await;
    bob_node.close().await;
}

/// As [`a_request_handed_over_again_after_the_removal_is_answered`], but
/// the send of Alice's answer in her close never ends, as when Bob leaves
/// no room on the control stream: it fails when the close's time runs out,
/// she keeps the answer for a later connection, and the close ends then
/// (transport.md, 3.16 The iroh binding).
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_that_never_ends_holds_a_close_no_longer_than_its_bound() {
    use crate::member::{CLOSE_WAIT, hooks};

    let (alice, bob, space, ()) = removed_at_request((190, 191), async |_, _, _| {}).await;
    set(&alice, &[&hooks::SEND_STALLS]);
    let (bob_node, alice_node) = dialed(&bob, &alice, space).await;
    until("the connection ended at both", async || {
        ended(&bob_node, &alice_node) && ended(&alice_node, &bob_node)
    })
    .await;
    let began = hooks::closed_at(&alice.device_id()).expect("Alice's close");
    let took = began.elapsed();
    assert!(took >= CLOSE_WAIT, "{took:?}");
    assert!(took < CLOSE_WAIT * 2, "{took:?}");
    assert_eq!(
        alice.answers_for(&bob.device_id(), usize::MAX).await.len(),
        1
    );
    assert!(!bob.leave_acted_on(space).await);
    alice_node.close().await;
    bob_node.close().await;
}

/// As [`a_request_handed_over_again_after_the_removal_is_answered`], but a
/// check Alice makes of what Bob sent fails just as her close begins, once
/// his request arrived: the connection closes with `malformed`, and she
/// takes nothing more of it (transport.md, 3.14 Mailboxes, "Over a member
/// connection").
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_taken_in_a_close_once_a_check_failed() {
    use crate::member::hooks;

    let (alice, bob, space, ()) = removed_at_request((173, 174), async |_, _, _| {}).await;
    set(&alice, &[&hooks::FAILED_AT_CLOSE]);
    let (bob_node, alice_node) = dialed(&bob, &alice, space).await;
    until("the connection ended at both", async || {
        ended(&bob_node, &alice_node) && ended(&alice_node, &bob_node)
    })
    .await;
    assert!(
        alice
            .answers_for(&bob.device_id(), usize::MAX)
            .await
            .is_empty()
    );
    assert!(!bob.leave_acted_on(space).await);
    alice_node.close().await;
    bob_node.close().await;
}

/// As [`a_request_handed_over_again_after_the_removal_is_answered`], but
/// Alice begins to read what Bob sent only once her close's time has run
/// out, with his request received by then: she takes nothing more, and
/// keeps no answer (transport.md, 3.16 The iroh binding).
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_taken_in_a_close_once_its_time_ran_out() {
    use crate::member::hooks;

    let (alice, bob, space, ()) = removed_at_request((196, 197), async |_, _, _| {}).await;
    set(&alice, &[&hooks::READ_LATE]);
    let (bob_node, alice_node) = dialed(&bob, &alice, space).await;
    until("the connection ended at both", async || {
        ended(&bob_node, &alice_node) && ended(&alice_node, &bob_node)
    })
    .await;
    assert!(
        alice
            .answers_for(&bob.device_id(), usize::MAX)
            .await
            .is_empty()
    );
    assert!(!bob.leave_acted_on(space).await);
    alice_node.close().await;
    bob_node.close().await;
}

/// Bob hands his request over again, and then closes the connection with
/// `code`, while Alice, who detached its only attach, reads what he sent
/// only once it is closed. Whether she took his request: its answer, which
/// the closed connection cannot carry, is kept.
#[cfg(feature = "iroh")]
async fn taken_in_a_close_after_the_other_end_closed(keys: (u8, u8), bob_hooks: Hooks<'_>) -> bool {
    use crate::member::hooks;

    let (alice, bob, space, ()) = removed_at_request(keys, async |_, _, _| {}).await;
    set(&alice, &[&hooks::READ_AFTER_CLOSE]);
    set(&bob, bob_hooks);
    let (bob_node, alice_node) = dialed(&bob, &alice, space).await;
    until("the connection ended at both", async || {
        ended(&bob_node, &alice_node) && ended(&alice_node, &bob_node)
    })
    .await;
    assert!(!bob.leave_acted_on(space).await);
    let kept = alice.answers_for(&bob.device_id(), usize::MAX).await.len();
    alice_node.close().await;
    bob_node.close().await;
    kept == 1
}

/// What Bob handed over before he closed with `done` is taken in Alice's
/// close (transport.md, 3.14 Mailboxes, "Over a member connection").
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_takes_what_the_other_end_left_before_its_done() {
    use crate::member::hooks;
    assert!(
        taken_in_a_close_after_the_other_end_closed((175, 176), &[&hooks::DONE_AFTER_ITEMS]).await
    );
}

/// What Bob handed over before he closed with `malformed` is not taken in
/// Alice's close (transport.md, 3.14 Mailboxes, "Over a member
/// connection").
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_takes_nothing_the_other_end_left_before_an_error() {
    use crate::member::hooks;
    assert!(
        !taken_in_a_close_after_the_other_end_closed((177, 178), &[&hooks::FAILED_AFTER_ITEMS])
            .await
    );
}

/// Bob, a member, hands Alice his request over a live connection and then
/// closes it with `code`; Alice, whose roster check of him waits for heads
/// that never come, takes what he sent only once the connection is
/// closed. Whether she took his request.
#[cfg(feature = "iroh")]
async fn taken_live_after_the_other_end_closed(keys: (u8, u8), bob_hooks: Hooks<'_>) -> bool {
    use crate::member::hooks;

    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(keys.0, &clock).await;
    let bob = device(keys.1, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    bob.leave(space).await.unwrap();
    set(
        &alice,
        &[&hooks::TAKE_AFTER_CLOSE, &hooks::CHECK_AFTER_HEADS],
    );
    set(&bob, bob_hooks);
    let (alice_node, bob_node) = dialed(&alice, &bob, space).await;
    until("the connection ended at both", async || {
        ended(&bob_node, &alice_node) && ended(&alice_node, &bob_node)
    })
    .await;
    let waiting = alice.leave_requests_waiting(space).await;
    alice_node.close().await;
    bob_node.close().await;
    waiting == 1
}

/// What Bob handed over a live connection before he closed it with `done`
/// is taken (transport.md, 3.14 Mailboxes, "Over a member connection").
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_connection_takes_what_the_other_end_left_before_its_done() {
    use crate::member::hooks;
    assert!(taken_live_after_the_other_end_closed((179, 180), &[&hooks::DONE_AFTER_ITEMS]).await);
}

/// What Bob handed over a live connection before he closed it with
/// `malformed` is not taken (transport.md, 3.14 Mailboxes, "Over a member
/// connection").
#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_connection_takes_nothing_the_other_end_left_before_an_error() {
    use crate::member::hooks;
    assert!(
        !taken_live_after_the_other_end_closed((181, 182), &[&hooks::FAILED_AFTER_ITEMS]).await
    );
}
