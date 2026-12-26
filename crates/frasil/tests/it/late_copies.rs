//! A re-applied late write made late or refused (ext-restricted-spaces.md,
//! "Re-applying a late write"; units.md, 2.5 and 3.11 "Re-submission"):
//! the copy is re-submitted as any other unit, with `resubmits` naming it
//! and no `copied_from`, and its author does not re-apply the late write
//! again while it holds the copy, whatever the copy's verdict. The text
//! then shows once at every member, one that syncs later and one that
//! opens again from its store included, whichever of the re-submission
//! and the re-application runs first, after two checkpoints, after a
//! removal and a re-grant, and when the removal is later voided. Each
//! scene runs in an ordinary space S and in a space S restricted under P,
//! whose units open with P's keys too.
//!
//! Names: Alice administers the space P, which holds the document, and
//! the space S it moves to. Bob edits the document in P while she moves
//! it: his late write, which he re-applies in S. Carol, a member of both,
//! takes S only afterwards.
#![cfg(all(feature = "adapter-loro", feature = "ext-restricted-spaces"))]

use frasil::CheckpointPolicy;
use frasil::advanced::outbox::Acknowledger;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;

async fn device() -> Engine {
    let (device, _) = Engine::create(
        Platform::memory(),
        &[7; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device");
    // Each test proposes when it means to, and forgets nothing.
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

async fn grant(by: &Engine, to: &Engine, space: EventId, level: Level) -> EventId {
    by.grant_device_at(
        space,
        to.public_keys().clone(),
        level,
        (level == Level::Administer).then_some(100),
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .expect("a grant")
}

/// These events of `from`'s, and the objects `to` then lacks, to `to`.
async fn take(from: &Engine, to: &Engine, space: EventId, events: Vec<Vec<u8>>) {
    to.follow(space).await;
    to.ingest(space, events).await.expect("ingested");
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &stored)
                .await
                .expect("an object");
        }
    }
}

/// Every event `from` holds, and the objects `to` lacks, to `to`.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    take(from, to, space, from.events(&space).await).await;
}

/// Every event of these spaces both ways between `a` and `b`, twice, so
/// that what a device signs on arrival travels too.
async fn sync(a: &Engine, b: &Engine, spaces: &[EventId]) {
    for _ in 0..2 {
        for space in spaces {
            carry(a, b, *space).await;
            carry(b, a, *space).await;
        }
    }
}

/// Takes every event `device` signed in the space as durable at a peer.
async fn durable(device: &Engine, space: EventId) {
    let pending = device.outbox(&space).await;
    device
        .acknowledge(space, Acknowledger::Peer([1; 32]), &pending)
        .await
        .expect("acknowledged");
}

async fn write(device: &Engine, space: EventId, doc: &Opening, words: &str) {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), words).unwrap();
        })
        .await
        .expect("an edit");
}

async fn text(at: &Engine, space: EventId, doc: &Opening) -> String {
    at.document(&space, &doc.stream())
        .await
        .expect("the document")
        .get_text("body")
        .to_string()
}

/// The class of an event at a device, `Valid` for a valid one.
async fn class(at: &Engine, space: EventId, id: EventId) -> String {
    at.read(&space, |r| match r.status(&id) {
        None => "none".to_owned(),
        Some(status) => status.class().map_or("Valid".to_owned(), |class| {
            frasil_base::errors::Class::name(class).to_owned()
        }),
    })
    .await
    .expect("a space")
}

/// Alice's checkpoint of the space, in effect at her at once: she is its
/// only administrator.
async fn checkpoint(alice: &Engine, space: EventId) -> EventId {
    let c = alice.propose_checkpoint(space).await.unwrap();
    let in_effect = alice.checkpoint_status(&space).await.unwrap().in_effect;
    assert_eq!(in_effect.map(|id| *id.as_bytes()), Some(c.0));
    c
}

/// The space a scene runs in.
#[derive(Clone, Copy)]
enum Kind {
    /// Restricted under P.
    Restricted,
    /// An ordinary space beside P.
    Ordinary,
}

/// Alice's space P with Bob and Carol, and the space S of the scene, of
/// `kind`, which grants both at `write`. Bob holds S; Carol follows it and
/// takes it only when a scene says so.
async fn spaces_with(kind: Kind, bob: &Engine) -> (Engine, Engine, EventId, EventId) {
    let alice = device().await;
    let carol = device().await;
    let p = alice.create_space().await.unwrap();
    grant(&alice, bob, p, Level::Write).await;
    grant(&alice, &carol, p, Level::Write).await;
    let s = match kind {
        Kind::Restricted => alice.create_restricted(p).await.unwrap(),
        Kind::Ordinary => alice.create_space().await.unwrap(),
    };
    grant(&alice, bob, s, Level::Write).await;
    grant(&alice, &carol, s, Level::Write).await;
    for other in [bob, &carol] {
        carry(&alice, other, p).await;
    }
    carry(&alice, bob, s).await;
    carol.follow(s).await;
    (alice, carol, p, s)
}

async fn spaces(kind: Kind) -> (Engine, Engine, Engine, EventId, EventId) {
    let bob = device().await;
    let (alice, carol, p, s) = spaces_with(kind, &bob).await;
    (alice, bob, carol, p, s)
}

/// A document of P that Alice moves into S while Bob edits it in P: his
/// edit is a late write. Both hold the move afterwards.
async fn moved(alice: &Engine, bob: &Engine, p: EventId, s: EventId) -> Opening {
    let note = alice.new_document().unwrap();
    write(alice, p, &note, "Draft").await;
    carry(alice, bob, p).await;
    write(bob, p, &note, " two").await;
    let moved = alice.move_stream(p, note.stream(), s).await.unwrap();
    sync(alice, bob, &[p, s]).await;
    assert_eq!(text(bob, s, &moved).await, "Draft");
    moved
}

/// Carol takes P and S from Alice, and every device shows `expected`.
async fn shows_everywhere(
    (alice, bob, carol): (&Engine, &Engine, &Engine),
    (p, s): (EventId, EventId),
    doc: &Opening,
    expected: &str,
) {
    carry(alice, carol, p).await;
    carry(alice, carol, s).await;
    for at in [alice, bob, carol] {
        assert_eq!(text(at, s, doc).await, expected);
    }
}

/// Bob's upkeep of S and P in one order or the other: what it re-submits
/// in S, and how many late writes of P it re-applies.
async fn upkeep(
    bob: &Engine,
    p: EventId,
    s: EventId,
    resubmit_first: bool,
) -> (Vec<EventId>, usize) {
    if resubmit_first {
        let sent = bob.resubmit_late_units(s).await.unwrap();
        (sent, bob.reapply_late_writes(p).await.unwrap().len())
    } else {
        let applied = bob.reapply_late_writes(p).await.unwrap().len();
        (bob.resubmit_late_units(s).await.unwrap(), applied)
    }
}

/// Bob re-applies his late write in S while Alice checkpoints S, so his
/// copy is late. He re-submits it once and re-applies nothing anew,
/// whichever runs first, and the text shows once at every member, Carol,
/// who syncs afterwards and types on, included.
async fn a_copy_late_once(kind: Kind, resubmit_first: bool) {
    let (alice, bob, carol, p, s) = spaces(kind).await;
    let moved = moved(&alice, &bob, p, s).await;
    checkpoint(&alice, s).await;
    let copy = bob.reapply_late_writes(p).await.unwrap();
    assert_eq!(copy.len(), 1, "Bob re-applies his late write");
    assert_eq!(text(&bob, s, &moved).await, "Draft two");
    carry(&alice, &bob, s).await;
    assert_eq!(class(&bob, s, copy[0]).await, "Late");

    let (sent, applied) = upkeep(&bob, p, s, resubmit_first).await;
    assert_eq!(sent.len(), 1, "the late copy goes again");
    assert_eq!(applied, 0, "the late write is not re-applied anew");
    let (more, again) = upkeep(&bob, p, s, resubmit_first).await;
    assert!(more.is_empty() && again == 0, "nothing goes twice");
    sync(&alice, &bob, &[p, s]).await;
    assert_eq!(class(&alice, s, sent[0]).await, "Valid");
    assert!(alice.reapply_late_writes(p).await.unwrap().is_empty());
    shows_everywhere((&alice, &bob, &carol), (p, s), &moved, "Draft two").await;
    assert_eq!(class(&carol, s, sent[0]).await, "Valid");

    write(&carol, s, &moved, "!").await;
    sync(&carol, &alice, &[s]).await;
    sync(&alice, &bob, &[s]).await;
    for at in [&alice, &bob, &carol] {
        assert_eq!(text(at, s, &moved).await, "Draft two!");
    }
}

#[tokio::test]
async fn a_copy_late_in_a_restricted_space_shows_once_when_its_resubmission_runs_first() {
    a_copy_late_once(Kind::Restricted, true).await;
}

#[tokio::test]
async fn a_copy_late_in_an_ordinary_space_shows_once_when_its_resubmission_runs_first() {
    a_copy_late_once(Kind::Ordinary, true).await;
}

#[tokio::test]
async fn a_copy_late_in_a_restricted_space_shows_once_when_the_reapplication_runs_first() {
    a_copy_late_once(Kind::Restricted, false).await;
}

#[tokio::test]
async fn a_copy_late_in_an_ordinary_space_shows_once_when_the_reapplication_runs_first() {
    a_copy_late_once(Kind::Ordinary, false).await;
}

/// Bob's copy is late under Alice's first checkpoint and its
/// re-submission under her second: each is sent again once, the late
/// write is never re-applied anew, and the text shows once.
async fn a_copy_late_twice(kind: Kind) {
    let (alice, bob, carol, p, s) = spaces(kind).await;
    let moved = moved(&alice, &bob, p, s).await;
    let other = alice.new_document().unwrap();
    write(&alice, s, &other, "a").await;
    checkpoint(&alice, s).await;
    alice.acknowledge_checkpoint(s).await.unwrap();
    let first = alice.events(&s).await;
    write(&alice, s, &other, "x").await;
    checkpoint(&alice, s).await;
    alice.acknowledge_checkpoint(s).await.unwrap();

    let copy = bob.reapply_late_writes(p).await.unwrap();
    assert_eq!(copy.len(), 1);
    take(&alice, &bob, s, first).await;
    assert_eq!(class(&bob, s, copy[0]).await, "Late");
    let once = bob.resubmit_late_units(s).await.unwrap();
    assert_eq!(once.len(), 1, "the late copy goes again");
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());

    carry(&alice, &bob, s).await;
    assert_eq!(class(&bob, s, once[0]).await, "Late");
    let twice = bob.resubmit_late_units(s).await.unwrap();
    assert_eq!(twice.len(), 1, "the later of the two goes again, alone");
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());
    assert!(bob.resubmit_late_units(s).await.unwrap().is_empty());
    sync(&alice, &bob, &[p, s]).await;
    assert_eq!(class(&alice, s, twice[0]).await, "Valid");
    shows_everywhere((&alice, &bob, &carol), (p, s), &moved, "Draft two").await;
}

#[tokio::test]
async fn a_copy_late_twice_in_a_restricted_space_shows_once() {
    a_copy_late_twice(Kind::Restricted).await;
}

#[tokio::test]
async fn a_copy_late_twice_in_an_ordinary_space_shows_once() {
    a_copy_late_twice(Kind::Ordinary).await;
}

/// Alice removes Bob from S while he re-applies his late write there, so
/// his copy is refused. Once she grants him again he re-submits it once,
/// re-applies nothing anew, and the text shows once.
async fn a_copy_refused_by_a_removal(kind: Kind) {
    let (alice, bob, carol, p, s) = spaces(kind).await;
    let moved = moved(&alice, &bob, p, s).await;
    alice
        .remove(s, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let copy = bob.reapply_late_writes(p).await.unwrap();
    assert_eq!(copy.len(), 1);
    sync(&alice, &bob, &[s]).await;
    assert_eq!(class(&alice, s, copy[0]).await, "RefusedByRemoval");
    assert!(bob.resubmit_refused_units(s).await.unwrap().is_empty());
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());

    grant(&alice, &bob, s, Level::Write).await;
    carry(&alice, &bob, s).await;
    let again = bob.resubmit_refused_units(s).await.unwrap();
    assert_eq!(again.len(), 1, "the refused copy goes again");
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());
    assert!(bob.resubmit_refused_units(s).await.unwrap().is_empty());
    sync(&alice, &bob, &[p, s]).await;
    assert_eq!(class(&alice, s, again[0]).await, "Valid");
    shows_everywhere((&alice, &bob, &carol), (p, s), &moved, "Draft two").await;
}

#[tokio::test]
async fn a_copy_refused_by_a_removal_in_a_restricted_space_returns_after_a_regrant() {
    a_copy_refused_by_a_removal(Kind::Restricted).await;
}

#[tokio::test]
async fn a_copy_refused_by_a_removal_in_an_ordinary_space_returns_after_a_regrant() {
    a_copy_refused_by_a_removal(Kind::Ordinary).await;
}

/// Dave, an administrator Alice outranks, removes Bob from S while Bob
/// re-applies his late write there and types in another document, then
/// grants him again; Alice removes Dave concurrently, which voids Dave's
/// removal. Bob, holding Dave's events first, re-submits both units. Once
/// Alice's removal arrives the refused units are valid again beside their
/// re-submissions, and each text shows once.
async fn a_copy_whose_refusal_is_voided(kind: Kind) {
    let (alice, bob, carol, p, s) = spaces(kind).await;
    let dave = device().await;
    // A restricted space's level is the lower of its own and its parent's.
    grant(&alice, &dave, p, Level::Administer).await;
    grant(&alice, &dave, s, Level::Administer).await;
    let moved = moved(&alice, &bob, p, s).await;
    let plain = alice.new_document().unwrap();
    write(&alice, s, &plain, "a").await;
    carry(&alice, &bob, s).await;
    carry(&alice, &dave, p).await;
    carry(&alice, &dave, s).await;

    let removal = dave
        .remove(s, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let copy = bob.reapply_late_writes(p).await.unwrap();
    assert_eq!(copy.len(), 1);
    write(&bob, s, &plain, "b").await;
    grant(&dave, &bob, s, Level::Write).await;
    alice
        .remove(s, MemberRef::device(dave.device_id()))
        .await
        .unwrap();

    sync(&dave, &bob, &[s]).await;
    assert_eq!(class(&bob, s, copy[0]).await, "RefusedByRemoval");
    let sent = bob.resubmit_refused_units(s).await.unwrap();
    assert_eq!(sent.len(), 2, "the copy and the edit go again");
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());
    assert_eq!(text(&bob, s, &moved).await, "Draft two");
    assert_eq!(text(&bob, s, &plain).await, "ab");

    for _ in 0..2 {
        sync(&alice, &bob, &[p, s]).await;
        sync(&alice, &dave, &[p, s]).await;
        assert!(bob.resubmit_refused_units(s).await.unwrap().is_empty());
        assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());
    }
    sync(&alice, &bob, &[p, s]).await;
    assert_eq!(class(&alice, s, removal).await, "RemovedConcurrently");
    assert_eq!(class(&alice, s, copy[0]).await, "Valid");
    shows_everywhere((&alice, &bob, &carol), (p, s), &moved, "Draft two").await;
    shows_everywhere((&alice, &bob, &carol), (p, s), &plain, "ab").await;
}

#[tokio::test]
async fn a_copy_whose_refusal_is_voided_in_a_restricted_space_shows_once() {
    a_copy_whose_refusal_is_voided(Kind::Restricted).await;
}

#[tokio::test]
async fn a_copy_whose_refusal_is_voided_in_an_ordinary_space_shows_once() {
    a_copy_whose_refusal_is_voided(Kind::Ordinary).await;
}

/// Bob's device opened again from its store.
async fn open_again(platform: &Platform, sealed: &[u8], registry: &AdapterRegistry) -> Engine {
    let bob = Engine::open(platform.clone(), sealed, &[2; 32], registry.clone())
        .await
        .expect("opened again");
    bob.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    bob
}

/// Bob holds the checkpoint that makes his copy late, then opens again
/// from his store: he re-submits it once and re-applies nothing anew, and
/// after opening again once more does neither and still shows the text
/// once.
async fn a_copy_late_after_opening_again(kind: Kind) {
    let platform = Platform::memory();
    let registry = AdapterRegistry::with_builtins();
    let (bob, sealed) = Engine::create(platform.clone(), &[2; 32], registry.clone())
        .await
        .unwrap();
    bob.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    let (alice, carol, p, s) = spaces_with(kind, &bob).await;
    let moved = moved(&alice, &bob, p, s).await;
    checkpoint(&alice, s).await;
    let copy = bob.reapply_late_writes(p).await.unwrap();
    assert_eq!(copy.len(), 1);
    carry(&alice, &bob, s).await;
    assert_eq!(class(&bob, s, copy[0]).await, "Late");
    for space in [p, s] {
        durable(&bob, space).await;
    }
    drop(bob);

    let bob = open_again(&platform, &sealed, &registry).await;
    assert_eq!(class(&bob, s, copy[0]).await, "Late");
    let (sent, applied) = upkeep(&bob, p, s, false).await;
    assert_eq!(sent.len(), 1, "the late copy goes again");
    assert_eq!(applied, 0, "the late write is not re-applied anew");
    for space in [p, s] {
        durable(&bob, space).await;
    }
    drop(bob);

    let bob = open_again(&platform, &sealed, &registry).await;
    let (more, again) = upkeep(&bob, p, s, true).await;
    assert!(more.is_empty() && again == 0, "nothing goes twice");
    assert_eq!(text(&bob, s, &moved).await, "Draft two");
    sync(&alice, &bob, &[p, s]).await;
    assert_eq!(class(&alice, s, sent[0]).await, "Valid");
    shows_everywhere((&alice, &bob, &carol), (p, s), &moved, "Draft two").await;
}

#[tokio::test]
async fn a_copy_late_in_a_restricted_space_returns_once_after_opening_again() {
    a_copy_late_after_opening_again(Kind::Restricted).await;
}

#[tokio::test]
async fn a_copy_late_in_an_ordinary_space_returns_once_after_opening_again() {
    a_copy_late_after_opening_again(Kind::Ordinary).await;
}
