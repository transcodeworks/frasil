//! A unit that re-applies a late write, covered by a snapshot whose cover
//! its author collects (ext-restricted-spaces.md, "Re-applying a late
//! write"; units.md, 3.7 Collecting): the author keeps it, since it reads
//! which late writes it re-applied from the units it holds, and neither a
//! stub nor a snapshot unit carries `copied_from`. After collecting and
//! opening again it re-applies nothing anew, and the text shows once at
//! every member: with one late write or two, after it forgot the past of
//! a checkpoint, when the copy was refused, re-submitted and then valid
//! again, and at a second device of the author's person. Each scene runs
//! in an ordinary space S and in a space S restricted under P.
//!
//! Names: Alice administers the space P, which holds the document, and
//! the space S it moves to. Bob edits the document in P while she moves
//! it: his late writes, which he re-applies in S.
#![cfg(all(feature = "adapter-loro", feature = "ext-restricted-spaces"))]

use crate::compacted_reopen::{Stored, append, carry, clock, durable, grant, read};
use frasil::advanced::Engine;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;

const DAY: u64 = 86_400;

/// The space a scene runs in.
#[derive(Clone, Copy)]
enum Kind {
    /// Restricted under P.
    Restricted,
    /// An ordinary space beside P.
    Ordinary,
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

/// Takes what the device signed in P and S as durable at a peer.
async fn durable_both(device: &Engine, p: EventId, s: EventId) {
    for space in [p, s] {
        durable(device, space).await;
    }
}

/// Alice's space P and the space S of the scene, of `kind`, both granting
/// Bob at `write`, Bob holding both.
async fn spaces(kind: Kind, alice: &Engine, bob: &Engine) -> (EventId, EventId) {
    let p = alice.create_space().await.unwrap();
    grant(alice, p, bob).await;
    carry(alice, bob, p).await;
    let s = match kind {
        Kind::Restricted => alice.create_restricted(p).await.unwrap(),
        Kind::Ordinary => alice.create_space().await.unwrap(),
    };
    grant(alice, s, bob).await;
    carry(alice, bob, s).await;
    (p, s)
}

/// A document of P that Alice moves into S while Bob writes `edits` to it
/// in P, one unit each: his late writes. Both hold the move afterwards.
async fn moved(alice: &Engine, bob: &Engine, p: EventId, s: EventId, edits: &[&str]) -> Opening {
    let note = alice.new_document().unwrap();
    append(alice, p, &note, "Draft").await;
    carry(alice, bob, p).await;
    for edit in edits {
        append(bob, p, &note, edit).await;
    }
    let moved = alice.move_stream(p, note.stream(), s).await.unwrap();
    sync(alice, bob, &[p, s]).await;
    assert_eq!(read(bob, s, &moved).await, "Draft");
    moved
}

/// Alice writes `before`, compacts the moved stream of S, then writes
/// `after`, and both hold all of it: the snapshot covers Bob's copies.
async fn compact(
    (alice, bob): (&Engine, &Engine),
    (p, s): (EventId, EventId),
    moved: &Opening,
    (before, after): (&str, &str),
) -> EventId {
    append(alice, s, moved, before).await;
    let snapshot = alice.compact(s, moved.stream()).await.unwrap();
    append(alice, s, moved, after).await;
    sync(alice, bob, &[p, s]).await;
    snapshot
}

/// Bob opened again from his store, once what he signed is durable.
async fn reopen(bob: Engine, at: &Stored, p: EventId, s: EventId) -> Engine {
    durable_both(&bob, p, s).await;
    drop(bob);
    at.open().await
}

/// Bob's late writes, re-applied, compacted under Alice's snapshot and
/// collected by Bob and by Alice once it settled; Bob is opened again
/// after each step and re-applies nothing anew, keeps his copies, and
/// every text shows each late write once.
async fn copies_collected(kind: Kind, edits: &[&str]) {
    let clock = clock();
    let (alice, _) = Stored::create(1, &clock).await;
    let (bob, at) = Stored::create(2, &clock).await;
    let (p, s) = spaces(kind, &alice, &bob).await;
    let moved = moved(&alice, &bob, p, s, edits).await;

    let copies = bob.reapply_late_writes(p).await.unwrap();
    assert_eq!(copies.len(), edits.len(), "one copy per late write");
    sync(&alice, &bob, &[p, s]).await;
    let shown = read(&bob, s, &moved).await;
    for edit in edits {
        assert_eq!(shown.matches(edit).count(), 1, "{shown:?}");
    }
    let bob = reopen(bob, &at, p, s).await;
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());

    compact((&alice, &bob), (p, s), &moved, ("!", "?")).await;
    let expected = format!("{shown}!?");
    assert_eq!(read(&bob, s, &moved).await, expected);
    let bob = reopen(bob, &at, p, s).await;
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());

    clock.advance(8 * DAY);
    let gone = bob.collect(s).await.unwrap();
    assert!(!gone.is_empty(), "the cover is collected");
    for copy in &copies {
        assert!(!gone.contains(copy), "Bob keeps his copy");
        assert_eq!(class(&bob, s, *copy).await, "Valid");
    }
    durable_both(&alice, p, s).await;
    let by_alice = alice.collect(s).await.unwrap();
    assert!(
        copies.iter().all(|copy| by_alice.contains(copy)),
        "Alice, who wrote none, collects the copies"
    );
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());

    let bob = reopen(bob, &at, p, s).await;
    assert!(
        bob.reapply_late_writes(p).await.unwrap().is_empty(),
        "nothing is re-applied anew after opening again"
    );
    assert_eq!(read(&bob, s, &moved).await, expected);
    sync(&alice, &bob, &[p, s]).await;
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());
    assert_eq!(read(&alice, s, &moved).await, expected);
    assert_eq!(read(&bob, s, &moved).await, expected);
}

#[tokio::test]
async fn an_author_keeps_its_collected_copy_in_a_restricted_space() {
    copies_collected(Kind::Restricted, &[" two"]).await;
}

#[tokio::test]
async fn an_author_keeps_its_collected_copy_in_an_ordinary_space() {
    copies_collected(Kind::Ordinary, &[" two"]).await;
}

#[tokio::test]
async fn an_author_keeps_both_collected_copies_in_a_restricted_space() {
    copies_collected(Kind::Restricted, &[" two", " three"]).await;
}

#[tokio::test]
async fn an_author_keeps_both_collected_copies_in_an_ordinary_space() {
    copies_collected(Kind::Ordinary, &[" two", " three"]).await;
}

/// Alice's checkpoint of S after her snapshot takes effect at both, and
/// Bob forgets its past, which holds his copy; then he collects and is
/// opened again: he keeps the copy and re-applies nothing anew.
async fn copy_of_a_forgotten_past(kind: Kind) {
    let clock = clock();
    let (alice, _) = Stored::create(1, &clock).await;
    let (bob, at) = Stored::create(2, &clock).await;
    let (p, s) = spaces(kind, &alice, &bob).await;
    let moved = moved(&alice, &bob, p, s, &[" two"]).await;
    let copy = bob.reapply_late_writes(p).await.unwrap();
    assert_eq!(copy.len(), 1);
    sync(&alice, &bob, &[p, s]).await;
    compact((&alice, &bob), (p, s), &moved, ("!", "?")).await;

    let c = alice.propose_checkpoint(s).await.unwrap();
    sync(&alice, &bob, &[p, s]).await;
    let at_bob = bob.checkpoint_status(&s).await.unwrap().in_effect;
    assert_eq!(at_bob.map(|id| *id.as_bytes()), Some(c.0));
    durable_both(&bob, p, s).await;
    assert!(bob.forget_before_checkpoint(s).await.unwrap() > 0);

    clock.advance(8 * DAY);
    let gone = bob.collect(s).await.unwrap();
    assert!(!gone.contains(&copy[0]), "Bob keeps his copy");
    let bob = reopen(bob, &at, p, s).await;
    assert!(
        bob.reapply_late_writes(p).await.unwrap().is_empty(),
        "nothing is re-applied anew after forgetting and opening again"
    );
    sync(&alice, &bob, &[p, s]).await;
    assert_eq!(read(&alice, s, &moved).await, "Draft two!?");
    assert_eq!(read(&bob, s, &moved).await, "Draft two!?");
}

#[tokio::test]
async fn an_author_that_forgot_a_past_keeps_its_copy_in_a_restricted_space() {
    copy_of_a_forgotten_past(Kind::Restricted).await;
}

#[tokio::test]
async fn an_author_that_forgot_a_past_keeps_its_copy_in_an_ordinary_space() {
    copy_of_a_forgotten_past(Kind::Ordinary).await;
}

/// Dave, an administrator Alice outranks, removes Bob from S while Bob
/// re-applies his late write there, then grants him again; Alice removes
/// Dave concurrently, which voids Dave's removal. Bob re-submits the copy,
/// whose re-submission carries no `copied_from`; once Alice's removal
/// arrives the copy is valid again beside it. Alice compacts, Bob collects
/// and is opened again: he keeps the copy and re-applies nothing anew.
async fn copy_resubmitted_then_valid(kind: Kind) {
    let clock = clock();
    let (alice, _) = Stored::create(1, &clock).await;
    let (bob, at) = Stored::create(2, &clock).await;
    let (dave, _) = Stored::create(4, &clock).await;
    let (p, s) = spaces(kind, &alice, &bob).await;
    // A restricted space's level is the lower of its own and its parent's.
    for space in [p, s] {
        alice
            .grant_device_at(
                space,
                dave.public_keys().clone(),
                Level::Administer,
                Some(100),
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let moved = moved(&alice, &bob, p, s, &[" two"]).await;
    carry(&alice, &dave, p).await;
    carry(&alice, &dave, s).await;

    dave.remove(s, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let copy = bob.reapply_late_writes(p).await.unwrap();
    assert_eq!(copy.len(), 1);
    grant(&dave, s, &bob).await;
    alice
        .remove(s, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    sync(&dave, &bob, &[s]).await;
    assert_eq!(class(&bob, s, copy[0]).await, "RefusedByRemoval");
    let sent = bob.resubmit_refused_units(s).await.unwrap();
    assert_eq!(sent.len(), 1, "the copy goes again");
    sync(&alice, &bob, &[p, s]).await;
    sync(&alice, &dave, &[p, s]).await;
    sync(&alice, &bob, &[p, s]).await;
    assert_eq!(class(&bob, s, copy[0]).await, "Valid");
    assert_eq!(class(&bob, s, sent[0]).await, "Valid");
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());
    assert_eq!(read(&bob, s, &moved).await, "Draft two");

    compact((&alice, &bob), (p, s), &moved, ("!", "?")).await;
    let bob = reopen(bob, &at, p, s).await;
    clock.advance(8 * DAY);
    let gone = bob.collect(s).await.unwrap();
    assert!(!gone.contains(&copy[0]), "Bob keeps his copy");
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());
    let bob = reopen(bob, &at, p, s).await;
    assert!(
        bob.reapply_late_writes(p).await.unwrap().is_empty(),
        "nothing is re-applied anew after opening again"
    );
    sync(&alice, &bob, &[p, s]).await;
    assert_eq!(read(&alice, s, &moved).await, "Draft two!?");
    assert_eq!(read(&bob, s, &moved).await, "Draft two!?");
}

#[tokio::test]
async fn an_author_keeps_its_resubmitted_copy_once_valid_in_a_restricted_space() {
    copy_resubmitted_then_valid(Kind::Restricted).await;
}

#[tokio::test]
async fn an_author_keeps_its_resubmitted_copy_once_valid_in_an_ordinary_space() {
    copy_resubmitted_then_valid(Kind::Ordinary).await;
}

/// Bob's laptop writes the late write through his person; after Alice's
/// snapshot and the laptop's collection his phone joins the person and
/// takes S from Alice, who collected the copy. The laptop, opened again,
/// keeps its copy and re-applies nothing anew; the phone, which is not the
/// late write's device, re-applies nothing either.
async fn second_device_of_the_author(kind: Kind) {
    let clock = clock();
    let (alice, _) = Stored::create(1, &clock).await;
    let (bob, at) = Stored::create(2, &clock).await;
    let (phone, _) = Stored::create(3, &clock).await;
    let made = bob.make_person(&[2; 32]).await.unwrap();
    let person = made.person;
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    let p = alice.create_space().await.unwrap();
    let s = match kind {
        Kind::Restricted => alice.create_restricted(p).await.unwrap(),
        Kind::Ordinary => alice.create_space().await.unwrap(),
    };
    for space in [p, s] {
        alice
            .grant_person(
                space,
                person,
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        alice.publish_list(space, &person).await.unwrap();
        carry(&alice, &bob, space).await;
    }
    let moved = moved(&alice, &bob, p, s, &[" two"]).await;
    let copy = bob.reapply_late_writes(p).await.unwrap();
    assert_eq!(copy.len(), 1);
    sync(&alice, &bob, &[p, s]).await;
    compact((&alice, &bob), (p, s), &moved, ("!", "?")).await;
    clock.advance(8 * DAY);
    durable_both(&bob, p, s).await;
    let gone = bob.collect(s).await.unwrap();
    assert!(!gone.contains(&copy[0]), "the laptop keeps its copy");
    durable_both(&alice, p, s).await;
    assert!(alice.collect(s).await.unwrap().contains(&copy[0]));

    let (keys, proof) = phone.list_keys(&person, &bob.device_id());
    bob.add_device(keys, proof).await.unwrap();
    phone
        .adopt_person(person, bob.list_events(&person).await, &[3; 32])
        .await
        .unwrap();
    for space in [p, s] {
        carry(&bob, &alice, space).await;
        carry(&alice, &phone, space).await;
    }
    assert_eq!(
        phone
            .read(&s, |r| r.level_of(&phone.device_id()))
            .await
            .unwrap(),
        Some(Level::Write)
    );
    assert!(
        phone.reapply_late_writes(p).await.unwrap().is_empty(),
        "only the late write's own device re-applies it"
    );

    durable_both(&bob, p, s).await;
    drop(bob);
    let bob = at.open_as(&made.sealed, person).await;
    assert!(
        bob.reapply_late_writes(p).await.unwrap().is_empty(),
        "nothing is re-applied anew after opening again"
    );
    sync(&alice, &bob, &[p, s]).await;
    for space in [p, s] {
        carry(&alice, &phone, space).await;
    }
    for at in [&alice, &bob, &phone] {
        assert_eq!(read(at, s, &moved).await, "Draft two!?");
    }
}

#[tokio::test]
async fn a_second_device_of_the_author_in_a_restricted_space_re_applies_nothing() {
    second_device_of_the_author(Kind::Restricted).await;
}

#[tokio::test]
async fn a_second_device_of_the_author_in_an_ordinary_space_re_applies_nothing() {
    second_device_of_the_author(Kind::Ordinary).await;
}
