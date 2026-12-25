//! Late and refused units in a restricted space (ext-restricted-spaces.md;
//! units.md, 3.11 "Re-submission"; roster.md, 3.14 and 3.15.7 Clients):
//! its units open with its parent's keys too, so its writers send them
//! again there as in any space, and the text returns at every member, one
//! that syncs later and one that opens again from its store included, and
//! after two checkpoints. Each scene runs in an ordinary space too.
#![cfg(all(feature = "adapter-loro", feature = "ext-restricted-spaces"))]

use frasil::CheckpointPolicy;
use frasil::advanced::outbox::Acknowledger;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::{EventId, kind};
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
        (level == Level::Administer).then_some(255),
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .expect("a grant")
}

/// Every event `from` holds, and the objects `to` lacks, to `to`.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await)
        .await
        .expect("ingested");
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &stored)
                .await
                .expect("an object");
        }
    }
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

/// The last unit `device` signed in the space.
async fn last_unit(device: &Engine, space: EventId) -> EventId {
    device
        .events(&space)
        .await
        .into_iter()
        .filter_map(|signed| frasil_events::decode(&signed).ok())
        .filter(|event| event.kind() == kind::UNIT && event.author() == &device.device_id())
        .map(|event| event.id())
        .next_back()
        .expect("a unit")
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
    /// Restricted under the parent.
    Restricted,
    /// An ordinary space beside it.
    Ordinary,
}

/// Alice's space P with Bob and Carol, and the space S of the scene, of
/// `kind`, which grants both at `write`. Bob holds S; Carol follows it and
/// takes it only when a scene says so.
async fn spaces(kind: Kind) -> (Engine, Engine, Engine, EventId, EventId) {
    let alice = device().await;
    let bob = device().await;
    let carol = device().await;
    let p = alice.create_space().await.unwrap();
    grant(&alice, &bob, p, Level::Write).await;
    grant(&alice, &carol, p, Level::Write).await;
    let s = match kind {
        Kind::Restricted => alice.create_restricted(p).await.unwrap(),
        Kind::Ordinary => alice.create_space().await.unwrap(),
    };
    grant(&alice, &bob, s, Level::Write).await;
    grant(&alice, &carol, s, Level::Write).await;
    for other in [&bob, &carol] {
        carry(&alice, other, p).await;
    }
    carry(&alice, &bob, s).await;
    carol.follow(s).await;
    (alice, bob, carol, p, s)
}

/// Bob types while Alice checkpoints S: his unit is late. His upkeep
/// sends it again once, and the text returns at Alice, at Bob, and at
/// Carol, who syncs only afterwards and then types on.
async fn an_edit_late_once(kind: Kind) {
    let (alice, bob, carol, p, s) = spaces(kind).await;
    let doc = alice.new_document().unwrap();
    write(&alice, s, &doc, "a").await;
    carry(&alice, &bob, s).await;
    write(&bob, s, &doc, "b").await;
    let late = last_unit(&bob, s).await;
    checkpoint(&alice, s).await;
    carry(&alice, &bob, s).await;
    assert_eq!(class(&bob, s, late).await, "Late");
    assert_eq!(text(&bob, s, &doc).await, "a");

    let work = bob.maintain_checkpoints(s).await.unwrap();
    assert_eq!(work.resubmitted.len(), 1, "the late edit goes again");
    let again = work.resubmitted[0];
    assert!(
        bob.maintain_checkpoints(s)
            .await
            .unwrap()
            .resubmitted
            .is_empty()
    );
    sync(&alice, &bob, &[p, s]).await;
    assert_eq!(class(&alice, s, again).await, "Valid");
    for at in [&alice, &bob] {
        assert_eq!(text(at, s, &doc).await, "ab");
    }

    carry(&alice, &carol, p).await;
    carry(&alice, &carol, s).await;
    assert_eq!(class(&carol, s, again).await, "Valid");
    assert_eq!(text(&carol, s, &doc).await, "ab");
    write(&carol, s, &doc, "c").await;
    sync(&carol, &alice, &[s]).await;
    sync(&alice, &bob, &[s]).await;
    for at in [&alice, &bob, &carol] {
        assert_eq!(text(at, s, &doc).await, "abc");
    }
}

#[tokio::test]
async fn an_edit_late_in_a_restricted_space_returns_at_every_member() {
    an_edit_late_once(Kind::Restricted).await;
}

#[tokio::test]
async fn an_edit_late_in_an_ordinary_space_returns_at_every_member() {
    an_edit_late_once(Kind::Ordinary).await;
}

/// Bob types while Alice removes him from S: his unit is refused. Once
/// she grants him again he sends it again, once, and the text returns.
async fn an_edit_refused_by_a_removal(kind: Kind) {
    let (alice, bob, carol, p, s) = spaces(kind).await;
    let doc = alice.new_document().unwrap();
    write(&alice, s, &doc, "a").await;
    carry(&alice, &bob, s).await;
    write(&bob, s, &doc, "b").await;
    let refused = last_unit(&bob, s).await;
    alice
        .remove(s, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    sync(&alice, &bob, &[s]).await;
    assert_eq!(class(&alice, s, refused).await, "RefusedByRemoval");
    assert!(bob.resubmit_refused_units(s).await.unwrap().is_empty());

    grant(&alice, &bob, s, Level::Write).await;
    carry(&alice, &bob, s).await;
    let again = bob.resubmit_refused_units(s).await.unwrap();
    assert_eq!(again.len(), 1, "the refused edit goes again");
    assert!(bob.resubmit_refused_units(s).await.unwrap().is_empty());
    sync(&alice, &bob, &[p, s]).await;
    assert_eq!(class(&alice, s, again[0]).await, "Valid");
    carry(&alice, &carol, p).await;
    carry(&alice, &carol, s).await;
    for at in [&alice, &bob, &carol] {
        assert_eq!(text(at, s, &doc).await, "ab");
    }
}

#[tokio::test]
async fn an_edit_refused_by_a_removal_in_a_restricted_space_returns_after_a_regrant() {
    an_edit_refused_by_a_removal(Kind::Restricted).await;
}

#[tokio::test]
async fn an_edit_refused_by_a_removal_in_an_ordinary_space_returns_after_a_regrant() {
    an_edit_refused_by_a_removal(Kind::Ordinary).await;
}

/// Bob types while Alice makes two checkpoints of S, which he takes one
/// after the other: his unit is late under the first and its
/// re-submission under the second. Each time he sends it again once, and
/// his text shows once at every member.
async fn an_edit_late_twice(kind: Kind) {
    let (alice, bob, carol, p, s) = spaces(kind).await;
    let doc = alice.new_document().unwrap();
    write(&alice, s, &doc, "a").await;
    carry(&alice, &bob, s).await;
    write(&bob, s, &doc, "b").await;
    checkpoint(&alice, s).await;
    alice.acknowledge_checkpoint(s).await.unwrap();
    let first = alice.events(&s).await;
    write(&alice, s, &doc, "x").await;
    checkpoint(&alice, s).await;
    alice.acknowledge_checkpoint(s).await.unwrap();

    bob.ingest(s, first).await.unwrap();
    for locator in bob.missing_objects(&s).await {
        if let Some(stored) = alice.stored_object(&s, &locator).await {
            bob.receive_object(s, &locator, &stored).await.unwrap();
        }
    }
    let once = bob.maintain_checkpoints(s).await.unwrap().resubmitted;
    assert_eq!(once.len(), 1, "the late edit goes again");
    carry(&alice, &bob, s).await;
    assert_eq!(class(&bob, s, once[0]).await, "Late");
    let twice = bob.maintain_checkpoints(s).await.unwrap().resubmitted;
    assert_eq!(twice.len(), 1, "the later of the two goes again, alone");
    assert!(
        bob.maintain_checkpoints(s)
            .await
            .unwrap()
            .resubmitted
            .is_empty()
    );
    sync(&alice, &bob, &[p, s]).await;
    assert_eq!(class(&alice, s, twice[0]).await, "Valid");
    carry(&alice, &carol, p).await;
    carry(&alice, &carol, s).await;
    let shown = text(&alice, s, &doc).await;
    assert_eq!(shown.len(), 3, "{shown:?}");
    for letter in ["a", "b", "x"] {
        assert_eq!(shown.matches(letter).count(), 1, "{shown:?}");
    }
    for at in [&bob, &carol] {
        assert_eq!(text(at, s, &doc).await, shown);
    }
}

#[tokio::test]
async fn an_edit_late_twice_in_a_restricted_space_returns_once_at_every_member() {
    an_edit_late_twice(Kind::Restricted).await;
}

#[tokio::test]
async fn an_edit_late_twice_in_an_ordinary_space_returns_once_at_every_member() {
    an_edit_late_twice(Kind::Ordinary).await;
}

/// Bob's device opened again from its store.
async fn open_again(platform: &Platform, sealed: &[u8], registry: &AdapterRegistry) -> Engine {
    let bob = Engine::open(platform.clone(), sealed, &[2; 32], registry.clone())
        .await
        .expect("opened again");
    bob.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    bob
}

/// Bob holds the checkpoint that makes his edit in the restricted space
/// late, then opens again from his store: he sends it again once, and
/// after opening again once more sends nothing and still shows the text.
#[tokio::test]
async fn an_edit_late_in_a_restricted_space_returns_after_opening_again() {
    let platform = Platform::memory();
    let registry = AdapterRegistry::with_builtins();
    let alice = device().await;
    let (bob, sealed) = Engine::create(platform.clone(), &[2; 32], registry.clone())
        .await
        .unwrap();
    bob.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    let p = alice.create_space().await.unwrap();
    grant(&alice, &bob, p, Level::Write).await;
    carry(&alice, &bob, p).await;
    let f = alice.create_restricted(p).await.unwrap();
    grant(&alice, &bob, f, Level::Write).await;
    let doc = alice.new_document().unwrap();
    write(&alice, f, &doc, "a").await;
    carry(&alice, &bob, f).await;
    write(&bob, f, &doc, "b").await;
    let late = last_unit(&bob, f).await;
    checkpoint(&alice, f).await;
    carry(&alice, &bob, f).await;
    assert_eq!(class(&bob, f, late).await, "Late");
    for space in [p, f] {
        durable(&bob, space).await;
    }
    drop(bob);

    let bob = open_again(&platform, &sealed, &registry).await;
    assert_eq!(class(&bob, f, late).await, "Late");
    let again = bob.resubmit_late_units(f).await.unwrap();
    assert_eq!(again.len(), 1, "the late edit goes again");
    for space in [p, f] {
        durable(&bob, space).await;
    }
    drop(bob);

    let bob = open_again(&platform, &sealed, &registry).await;
    assert!(bob.resubmit_late_units(f).await.unwrap().is_empty());
    assert_eq!(text(&bob, f, &doc).await, "ab");
    sync(&alice, &bob, &[p, f]).await;
    assert_eq!(class(&alice, f, again[0]).await, "Valid");
    assert_eq!(text(&alice, f, &doc).await, "ab");
}

/// Bob re-applies his late write in the restricted space while Alice
/// checkpoints it, so his copy is late. It is not sent again: he
/// re-applies the late write anew, whichever of the two his upkeep tries
/// first, and the text shows once at every member.
#[tokio::test]
async fn a_copy_late_in_a_restricted_space_is_reapplied_anew_and_shows_once() {
    let (alice, bob, carol, p, s) = spaces(Kind::Restricted).await;
    let note = alice.new_document().unwrap();
    write(&alice, p, &note, "Draft").await;
    carry(&alice, &bob, p).await;
    write(&bob, p, &note, " two").await;
    let moved = alice.move_stream(p, note.stream(), s).await.unwrap();
    sync(&alice, &bob, &[p, s]).await;
    checkpoint(&alice, s).await;
    let copy = bob.reapply_late_writes(p).await.unwrap();
    assert_eq!(copy.len(), 1, "Bob re-applies his late write");
    carry(&alice, &bob, s).await;
    assert_eq!(class(&bob, s, copy[0]).await, "Late");

    assert!(
        bob.resubmit_late_units(s).await.unwrap().is_empty(),
        "the late copy is not sent again"
    );
    assert_eq!(bob.reapply_late_writes(p).await.unwrap().len(), 1);
    assert!(bob.resubmit_late_units(s).await.unwrap().is_empty());
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());
    sync(&alice, &bob, &[p, s]).await;
    carry(&alice, &carol, p).await;
    carry(&alice, &carol, s).await;
    for at in [&alice, &bob, &carol] {
        assert_eq!(text(at, s, &moved).await, "Draft two");
    }
}
