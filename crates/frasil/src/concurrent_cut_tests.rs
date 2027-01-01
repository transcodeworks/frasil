//! What a device cites once it holds a checkpoint concurrent with the one
//! it follows (roster.md, 3.15.7 Clients, "Following"). An event that
//! follows such a checkpoint and is not valid, or is an anchor or of an
//! ignorable kind, changes nothing in the space: the device cites the
//! latest events of its past instead, so that its own events go on
//! declaring the checkpoint it follows alone (events.md, 3.11 Cuts). A
//! valid unit that follows one is cited as any other.
//!
//! The events passed over are signed here by hand, most by a signer that
//! is no member.

use crate::CheckpointPolicy;
use crate::advanced::{Acknowledger, AdapterRegistry, Engine, MemorySlot, MemoryStore, Platform};
use crate::device::SIGN_UNCHECKED;
use crate::replica::CITES_WHAT_IT_PASSES_OVER;
use frasil_crypto::schemes::{Scheme, Signer};
use frasil_events::{EventId, kind};
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_store::{DeviceBoundSlot, Store};
use frasil_units::stream::Opening;
use std::sync::Arc;

/// A device on a store that outlives it, so that it opens again.
struct Held {
    store: Arc<MemoryStore>,
    slot: Arc<MemorySlot>,
    sealed: Vec<u8>,
    key: u8,
}

impl Held {
    fn platform(&self) -> Platform {
        Platform::new(
            Arc::clone(&self.store) as Arc<dyn Store>,
            Arc::clone(&self.slot) as Arc<dyn DeviceBoundSlot>,
        )
    }

    async fn open(&self) -> Engine {
        let engine = Engine::open(
            self.platform(),
            &self.sealed,
            &[self.key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("opened again");
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        engine
    }
}

async fn device(key: u8) -> (Engine, Held) {
    let mut held = Held {
        store: Arc::new(MemoryStore::new()),
        slot: Arc::new(MemorySlot::new()),
        sealed: Vec::new(),
        key,
    };
    let (engine, sealed) = Engine::create(
        held.platform(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device");
    held.sealed = sealed.to_vec();
    engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    (engine, held)
}

/// Hands `to` every event `from` holds in `space`, and the objects they
/// name that `to` misses.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &object).await.unwrap();
        }
    }
}

async fn write(device: &Engine, space: EventId, doc: &Opening, text: &str) -> EventId {
    device
        .edit_document(space, doc, |doc| {
            let body = doc.get_text("body");
            body.insert(body.len_unicode(), text).unwrap();
        })
        .await
        .expect("writes")
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    device
        .document(&space, &doc.stream())
        .await
        .unwrap()
        .get_text("body")
        .to_string()
}

async fn in_effect(device: &Engine, space: EventId) -> Option<EventId> {
    let status = device.checkpoint_status(&space).await.unwrap();
    status.in_effect.map(|id| EventId(*id.as_bytes()))
}

async fn heads(at: &Engine, space: EventId) -> Vec<EventId> {
    at.read(&space, |replica| replica.log().unwrap().heads())
        .await
        .unwrap()
}

/// A unit on `parents` that declares `cuts`, by a signer that is no member
/// of any space.
fn unit_of_no_member(
    space: EventId,
    seed: u8,
    parents: Vec<EventId>,
    cuts: &[EventId],
) -> (EventId, Vec<u8>) {
    let signer = Signer::from_seeds(&[seed; 32], &[seed.wrapping_add(100); 32], None);
    let mut cuts = cuts.to_vec();
    cuts.sort_unstable();
    let signed = frasil_events::envelope::Envelope {
        kind: kind::UNIT,
        log: Some(space),
        ed: *signer.identity_key(),
        kc: *signer.kc(),
        seq: 1,
        prev: None,
        parents,
        cuts,
        body: b"no body".to_vec(),
        scheme: Scheme::Ed25519,
    }
    .sign(&signer);
    (frasil_events::decode(&signed).unwrap().id(), signed)
}

/// Alice takes in a unit of no member on her heads and on `beside`, which
/// declares `won` and `beside`; it is not valid.
async fn void_on(
    alice: &Engine,
    space: EventId,
    won: EventId,
    beside: EventId,
    seed: u8,
) -> EventId {
    let mut on = heads(alice, space).await;
    on.retain(|id| *id != beside);
    on.push(beside);
    let (void, signed) = unit_of_no_member(space, seed, on, &[won, beside]);
    alice.ingest(space, vec![signed]).await.unwrap();
    let (declared, valid) = cuts_of(alice, space, void).await;
    assert_eq!(declared.len(), 2);
    assert!(!valid);
    void
}

/// The class of `id`'s verdict at `device`, when it is void.
async fn class(device: &Engine, space: EventId, id: EventId) -> Option<&'static str> {
    device
        .read(&space, |replica| {
            replica
                .status(&id)
                .and_then(|status| status.class())
                .map(frasil_base::errors::Class::name)
        })
        .await
        .unwrap()
}

/// Whether the device's next event would cite `id`.
async fn cites(device: &Engine, space: EventId, id: EventId) -> bool {
    device
        .read(&space, |replica| replica.parents(None).contains(&id))
        .await
        .unwrap()
}

/// The cuts `id` declares at `device`, and whether it judges it valid.
async fn cuts_of(device: &Engine, space: EventId, id: EventId) -> (Vec<EventId>, bool) {
    device
        .read(&space, |replica| {
            (
                replica.log().unwrap().event(id).unwrap().cuts().to_vec(),
                replica.status(&id).is_some_and(|status| status.is_valid()),
            )
        })
        .await
        .unwrap()
}

/// Whether `id` is `of` or in its past, at `device`.
async fn in_past(device: &Engine, space: EventId, id: EventId, of: EventId) -> bool {
    device
        .read(&space, |replica| {
            id == of || replica.log().unwrap().precedes(id, of)
        })
        .await
        .unwrap()
}

/// What [`concurrent`] made.
struct Concurrent {
    alice: Engine,
    alice_held: Held,
    space: EventId,
    doc: Opening,
    /// Alice's checkpoint, in effect at her device.
    won: EventId,
    /// The others' checkpoints, concurrent with it, which Alice holds.
    others: Vec<EventId>,
}

/// Alice's space with `count` more administrators, enrolled. Alice removes
/// them; each, not holding its removal, proposes a checkpoint. Alice
/// proposes hers, which takes effect at her device, writes, and then holds
/// the others' checkpoints, each concurrent with hers.
async fn concurrent(count: u8) -> Concurrent {
    concurrent_with(count, false, None).await
}

/// [`concurrent`]; with `forget`, Alice forgets what came before her
/// checkpoint once it is in effect, and before she holds the others'. She
/// grants `reader`, when there is one, `read` before any checkpoint, so
/// that it opens each of them, and it holds hers before the others'.
async fn concurrent_with(count: u8, forget: bool, reader: Option<&Engine>) -> Concurrent {
    let (alice, alice_held) = device(1).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "a").await;
    if let Some(reader) = reader {
        alice
            .grant_device(
                space,
                reader.public_keys().clone(),
                Level::Read,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let mut administrators = Vec::new();
    for key in 0..count {
        let (other, _) = device(10 + key).await;
        alice
            .grant_administrator(
                space,
                other.public_keys().clone(),
                10,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        administrators.push(other);
    }
    for other in &administrators {
        carry(&alice, other, space).await;
        other.enrol(&space).await.unwrap();
        carry(other, &alice, space).await;
    }
    for other in &administrators {
        carry(&alice, other, space).await;
    }
    for other in &administrators {
        alice
            .remove(space, MemberRef::device(other.device_id()))
            .await
            .unwrap();
    }
    let mut others = Vec::new();
    for other in &administrators {
        others.push(other.propose_checkpoint(space).await.unwrap());
    }
    let won = alice.propose_checkpoint(space).await.unwrap();
    alice.acknowledge_checkpoint(space).await.unwrap();
    assert_eq!(in_effect(&alice, space).await, Some(won));
    write(&alice, space, &doc, "b").await;
    if let Some(reader) = reader {
        carry(&alice, reader, space).await;
        assert_eq!(in_effect(reader, space).await, Some(won));
    }
    if forget {
        alice.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(true));
        let held = alice.outbox(&space).await;
        alice
            .acknowledge(space, Acknowledger::Peer([1; 32]), &held)
            .await
            .unwrap();
        let dropped = alice.forget_before_checkpoint(space).await.unwrap();
        assert!(dropped > 0);
    }
    for other in &administrators {
        carry(other, &alice, space).await;
    }
    assert_eq!(in_effect(&alice, space).await, Some(won));
    Concurrent {
        alice,
        alice_held,
        space,
        doc,
        won,
        others,
    }
}

/// A unit of no member cites Alice's heads and a checkpoint concurrent
/// with the one in effect, and declares both. It is not valid. Alice does
/// not cite it: her next unit cites what the unit rested on, declares the
/// checkpoint in effect alone and is valid, and so after she opens again.
#[tokio::test]
async fn an_event_that_is_not_valid_and_follows_a_concurrent_checkpoint_is_not_cited() {
    let Concurrent {
        alice,
        alice_held,
        space,
        doc,
        won,
        others,
    } = concurrent(1).await;
    let beside = others[0];
    let before = write(&alice, space, &doc, "c").await;
    assert_eq!(cuts_of(&alice, space, before).await, (vec![won], true));
    assert!(heads(&alice, space).await.contains(&before));
    let void = void_on(&alice, space, won, beside, 9).await;
    assert!(in_past(&alice, space, before, void).await);

    assert!(!cites(&alice, space, void).await);
    let hers = write(&alice, space, &doc, "d").await;
    assert_eq!(cuts_of(&alice, space, hers).await, (vec![won], true));
    assert!(in_past(&alice, space, before, hers).await);
    assert!(!in_past(&alice, space, void, hers).await);

    drop(alice);
    let alice = alice_held.open().await;
    assert!(!cites(&alice, space, void).await);
    let again = write(&alice, space, &doc, "e").await;
    assert_eq!(cuts_of(&alice, space, again).await, (vec![won], true));
    assert_eq!(text(&alice, space, &doc).await, "abcde");
}

/// Two units of no member each follow another checkpoint concurrent with
/// the one in effect. Alice cites neither: her next unit declares the
/// checkpoint in effect alone.
#[tokio::test]
async fn events_that_are_not_valid_hand_no_concurrent_checkpoint_down() {
    let Concurrent {
        alice,
        space,
        doc,
        won,
        others,
        ..
    } = concurrent(2).await;
    let base: Vec<EventId> = heads(&alice, space)
        .await
        .into_iter()
        .filter(|id| !others.contains(id))
        .collect();
    for (seed, beside) in others.iter().enumerate() {
        let mut on = base.clone();
        on.push(*beside);
        let (void, signed) = unit_of_no_member(space, 20 + seed as u8, on, &[won, *beside]);
        alice.ingest(space, vec![signed]).await.unwrap();
        assert!(!cuts_of(&alice, space, void).await.1);
        assert!(!cites(&alice, space, void).await);
    }
    let hers = write(&alice, space, &doc, "c").await;
    assert_eq!(cuts_of(&alice, space, hers).await, (vec![won], true));
}

/// Dave, at `write`, follows Bob's checkpoint while it waits and writes
/// after it. Carol granted Bob `administer` concurrently with Alice's
/// checkpoint, which Carol votes for: it takes effect instead. Dave's
/// upkeep sends his unit again after hers, his `prev` the late one: the
/// new unit is valid and follows both checkpoints. Alice cites it as any
/// valid unit, and reads what Dave wrote.
#[tokio::test]
async fn a_valid_unit_that_follows_a_concurrent_checkpoint_is_cited() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (carol, _) = device(3).await;
    let (dave, _) = device(4).await;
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
    alice
        .grant_device(
            space,
            dave.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "a").await;
    for other in [&carol, &dave] {
        carry(&alice, other, space).await;
    }
    carol.enrol(&space).await.unwrap();
    carry(&carol, &alice, space).await;
    carol
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            10,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carry(&carol, &bob, space).await;
    let beside = bob.propose_checkpoint(space).await.unwrap();
    carry(&bob, &dave, space).await;
    let first = write(&dave, space, &doc, "b").await;
    assert_eq!(cuts_of(&dave, space, first).await.0, vec![beside]);

    let won = alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &carol, space).await;
    carol.maintain_checkpoints(space).await.unwrap();
    let all = [&alice, &bob, &carol, &dave];
    for from in all {
        for to in all {
            if !std::ptr::eq(from, to) {
                carry(from, to, space).await;
            }
        }
    }
    assert_eq!(in_effect(&alice, space).await, Some(won));
    assert_eq!(in_effect(&dave, space).await, Some(won));
    let work = dave.maintain_checkpoints(space).await.unwrap();
    let again = *work.resubmitted.last().expect("sent again");
    carry(&dave, &alice, space).await;
    let (declared, valid) = cuts_of(&alice, space, again).await;
    assert!(valid);
    assert!(declared.contains(&won) && declared.contains(&beside));
    assert!(cites(&alice, space, again).await);
    let hers = write(&alice, space, &doc, "c").await;
    assert!(in_past(&alice, space, again, hers).await);
    assert!(cuts_of(&alice, space, hers).await.1);
    assert_eq!(text(&alice, space, &doc).await, "abc");
}

/// Alice takes in the unit of no member and opens again before she writes:
/// she reads which checkpoints are concurrent with hers from what she
/// holds, cites neither the unit nor anything on it, and her next unit
/// declares the checkpoint in effect alone.
#[tokio::test]
async fn an_event_passed_over_is_not_cited_after_the_device_opens_again() {
    let Concurrent {
        alice,
        alice_held,
        space,
        doc,
        won,
        others,
    } = concurrent(1).await;
    let void = void_on(&alice, space, won, others[0], 9).await;
    drop(alice);
    let alice = alice_held.open().await;
    assert!(!cites(&alice, space, void).await);
    let hers = write(&alice, space, &doc, "c").await;
    assert_eq!(cuts_of(&alice, space, hers).await, (vec![won], true));
    assert!(!in_past(&alice, space, void, hers).await);
}

/// Alice forgets what came before her checkpoint once it is in effect, and
/// only then takes in the concurrent checkpoint and the unit of no member
/// on it. She does not cite the unit, and her next unit declares the
/// checkpoint in effect alone.
#[tokio::test]
async fn a_device_that_forgot_does_not_cite_an_event_it_passes_over() {
    let Concurrent {
        alice,
        space,
        doc,
        won,
        others,
        ..
    } = concurrent_with(1, true, None).await;
    let void = void_on(&alice, space, won, others[0], 9).await;
    assert!(!cites(&alice, space, void).await);
    let hers = write(&alice, space, &doc, "c").await;
    assert_eq!(cuts_of(&alice, space, hers).await, (vec![won], true));
}

/// Bob, at `read`, holds the unit of no member and signs a unit on it by
/// hand, as a client without the rule: his unit follows both checkpoints,
/// and is not valid for want of `write`, which is a reason other than a
/// body that does not open. Alice passes over it as she does the unit of
/// no member.
#[tokio::test]
async fn a_unit_without_write_that_follows_a_concurrent_checkpoint_is_not_cited() {
    let (bob, _) = device(2).await;
    let Concurrent {
        alice,
        space,
        doc,
        won,
        others,
        ..
    } = concurrent_with(1, false, Some(&bob)).await;
    let void = void_on(&alice, space, won, others[0], 9).await;
    carry(&alice, &bob, space).await;
    SIGN_UNCHECKED.with(|unchecked| unchecked.set(true));
    CITES_WHAT_IT_PASSES_OVER.with(|cites| cites.set(true));
    let his = write(&bob, space, &doc, "x").await;
    CITES_WHAT_IT_PASSES_OVER.with(|cites| cites.set(false));
    SIGN_UNCHECKED.with(|unchecked| unchecked.set(false));
    assert!(in_past(&bob, space, void, his).await);
    carry(&bob, &alice, space).await;
    let (declared, valid) = cuts_of(&alice, space, his).await;
    assert_eq!(declared.len(), 2);
    assert!(!valid);
    let refused = class(&alice, space, his).await;
    assert!(refused.is_some());
    assert_ne!(refused, class(&alice, space, void).await);
    assert!(
        alice
            .read(&space, |replica| replica.accepted(&his))
            .await
            .unwrap()
    );

    assert!(!cites(&alice, space, his).await);
    let hers = write(&alice, space, &doc, "c").await;
    assert_eq!(cuts_of(&alice, space, hers).await, (vec![won], true));
    assert!(!in_past(&alice, space, his, hers).await);
}

/// Bob, at `read`, signs an anchor over the unit of no member: the anchor
/// is valid and follows both checkpoints. An anchor changes nothing in the
/// space, so Alice passes over it as she does the unit, and her next unit
/// declares the checkpoint in effect alone.
#[tokio::test]
async fn an_anchor_that_follows_a_concurrent_checkpoint_is_not_cited() {
    let Concurrent {
        alice,
        space,
        doc,
        won,
        others,
        ..
    } = concurrent(1).await;
    let (bob, _) = device(2).await;
    alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let void = void_on(&alice, space, won, others[0], 9).await;
    let signer = bob.signer();
    let mut cuts = vec![won, others[0]];
    cuts.sort_unstable();
    let signed = frasil_events::envelope::Envelope {
        kind: kind::ANCHOR,
        log: Some(space),
        ed: *signer.identity_key(),
        kc: *signer.kc(),
        seq: 1,
        prev: None,
        parents: vec![void],
        cuts,
        body: Vec::new(),
        scheme: Scheme::Hybrid,
    }
    .sign(signer);
    let anchor = frasil_events::decode(&signed).unwrap().id();
    alice.ingest(space, vec![signed]).await.unwrap();
    let (declared, valid) = cuts_of(&alice, space, anchor).await;
    assert_eq!(declared.len(), 2);
    assert!(valid);

    assert!(!cites(&alice, space, anchor).await);
    let hers = write(&alice, space, &doc, "c").await;
    assert_eq!(cuts_of(&alice, space, hers).await, (vec![won], true));
    assert!(!in_past(&alice, space, anchor, hers).await);
}

/// Alice and Carol, both administrators, each propose a checkpoint without
/// holding the other's: both wait for votes and neither is in effect.
/// Alice follows her own. A unit of no member on her heads and Carol's
/// checkpoint declares both. Alice does not cite it, and her next unit
/// declares her own checkpoint alone.
#[tokio::test]
async fn an_event_that_follows_two_waiting_checkpoints_is_not_cited() {
    let (alice, _) = device(1).await;
    let (carol, _) = device(3).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "a").await;
    alice
        .grant_administrator(
            space,
            carol.public_keys().clone(),
            10,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carry(&alice, &carol, space).await;
    carol.enrol(&space).await.unwrap();
    carry(&carol, &alice, space).await;
    carry(&alice, &carol, space).await;
    let beside = carol.propose_checkpoint(space).await.unwrap();
    let hers = alice.propose_checkpoint(space).await.unwrap();
    carry(&carol, &alice, space).await;
    assert_eq!(in_effect(&alice, space).await, None);
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert_eq!(status.pending.len(), 2);
    let before = write(&alice, space, &doc, "b").await;
    assert_eq!(cuts_of(&alice, space, before).await.0, vec![hers]);
    let void = void_on(&alice, space, hers, beside, 9).await;
    assert!(!cites(&alice, space, void).await);
    let next = write(&alice, space, &doc, "c").await;
    assert_eq!(cuts_of(&alice, space, next).await.0, vec![hers]);
    assert!(in_past(&alice, space, before, next).await);
    assert!(!in_past(&alice, space, void, next).await);
}

/// Alice cited the unit of no member, as a client without the rule does,
/// and wrote on it: her unit declares both checkpoints. Once she follows
/// the rule and opens again, she no longer cites the unit, but her next
/// unit follows her last one as `prev`, so it declares both checkpoints
/// still.
#[tokio::test]
async fn a_device_whose_own_event_follows_a_concurrent_checkpoint_keeps_declaring_it() {
    let Concurrent {
        alice,
        alice_held,
        space,
        doc,
        won,
        others,
    } = concurrent(1).await;
    let beside = others[0];
    CITES_WHAT_IT_PASSES_OVER.with(|cites| cites.set(true));
    let void = void_on(&alice, space, won, beside, 9).await;
    assert!(cites(&alice, space, void).await);
    let cited = write(&alice, space, &doc, "c").await;
    CITES_WHAT_IT_PASSES_OVER.with(|cites| cites.set(false));
    let both = {
        let mut both = vec![won, beside];
        both.sort_unstable();
        both
    };
    assert_eq!(cuts_of(&alice, space, cited).await, (both.clone(), true));

    drop(alice);
    let alice = alice_held.open().await;
    assert!(!cites(&alice, space, void).await);
    let next = write(&alice, space, &doc, "d").await;
    assert_eq!(cuts_of(&alice, space, next).await, (both, true));
}

/// Bob, whom Alice grants `write` with history after her checkpoint took
/// effect, holds everything she holds.
async fn newcomer(alice: &Engine, space: EventId) -> Engine {
    let (bob, _) = device(2).await;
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
    carry(alice, &bob, space).await;
    bob
}

/// Whether `device` opened the space event `id`.
async fn opened(device: &Engine, space: EventId, id: EventId) -> bool {
    device
        .read(&space, |replica| !replica.unread_bodies.contains(&id))
        .await
        .unwrap()
}

/// Bob joins after Alice's checkpoint took effect and holds, unopened, the
/// checkpoint concurrent with it: it is sealed under a state no delivery
/// reaches him. He cites no event that follows it, so his unit declares
/// the checkpoint in effect alone and is valid at Alice and at his own
/// device. Once Alice hands him its body key he opens it, and writes on.
#[tokio::test]
async fn a_device_cites_no_event_that_follows_a_space_event_it_has_not_opened() {
    let Concurrent {
        alice,
        space,
        doc,
        won,
        others,
        ..
    } = concurrent(1).await;
    let beside = others[0];
    let void = void_on(&alice, space, won, beside, 9).await;
    let bob = newcomer(&alice, space).await;
    assert_eq!(in_effect(&bob, space).await, Some(won));
    assert!(!opened(&bob, space, beside).await);
    assert!(!cites(&bob, space, void).await);
    assert!(!cites(&bob, space, beside).await);

    let first = write(&bob, space, &doc, "c").await;
    assert_eq!(cuts_of(&bob, space, first).await, (vec![won], true));
    carry(&bob, &alice, space).await;
    assert_eq!(cuts_of(&alice, space, first).await, (vec![won], true));
    assert_eq!(text(&alice, space, &doc).await, "abc");
    assert_eq!(text(&bob, space, &doc).await, "abc");

    alice.publish_body_keys(space, &[beside]).await.unwrap();
    carry(&alice, &bob, space).await;
    assert!(opened(&bob, space, beside).await);
    assert!(!cites(&bob, space, void).await);
    let second = write(&bob, space, &doc, "d").await;
    assert_eq!(cuts_of(&bob, space, second).await, (vec![won], true));
    carry(&bob, &alice, space).await;
    assert_eq!(cuts_of(&alice, space, second).await, (vec![won], true));
    assert_eq!(text(&alice, space, &doc).await, "abcd");
}

/// A device that would cite such an event all the same signs nothing: the
/// cuts of its event wait for the space event it has not opened, as they
/// do where it judges the event, and the write says so.
#[tokio::test]
async fn a_device_signs_no_event_whose_cuts_wait_for_a_space_event_it_has_not_opened() {
    let Concurrent {
        alice,
        space,
        doc,
        won,
        others,
        ..
    } = concurrent(1).await;
    let void = void_on(&alice, space, won, others[0], 9).await;
    let bob = newcomer(&alice, space).await;
    CITES_WHAT_IT_PASSES_OVER.with(|cites| cites.set(true));
    assert!(cites(&bob, space, void).await);
    // He is told that his edits wait for a checkpoint, as they do.
    let waits = crate::write_state_tests::agrees(
        &bob,
        space,
        bob.edit_document(space, &doc, |doc| {
            doc.get_text("body").insert(0, "c").unwrap();
        }),
    )
    .await;
    assert_eq!(
        waits,
        crate::WriteState::Waiting(crate::WriteWait::Checkpoint)
    );
    let refused = bob
        .edit_document(space, &doc, |doc| {
            doc.get_text("body").insert(0, "c").unwrap();
        })
        .await;
    CITES_WHAT_IT_PASSES_OVER.with(|cites| cites.set(false));
    assert!(matches!(
        refused,
        Err(crate::Error::NotAllowed(
            "the device waits for a space event it has not opened"
        ))
    ));
    carry(&bob, &alice, space).await;
    assert_eq!(text(&alice, space, &doc).await, "ab");
}
