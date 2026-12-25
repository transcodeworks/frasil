//! A copy beside another copy of the same late write (units.md, 3.11
//! "Re-submission"): a unit that carries `copied_from`, refused or late,
//! is not re-submitted while its author holds a later unit of its own
//! whose `copied_from` names the same late write. That unit applied the
//! late write anew, under an incarnation of its own, and the two would
//! show the text twice. The last of them is re-submitted as any unit, so
//! the text returns when it is refused or late in its turn. Such a pair
//! is what a client that re-applied a late write while it held only a
//! refused or late copy of it left.
//!
//! Names: Alice administers the space P, which holds the document, and
//! the space S it moves to. Bob edits the document in P while she moves
//! it, and re-applies that late write in S. Carol takes S afterwards.

use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::restricted::REAPPLY_BESIDE_COPIES;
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
    device.set_checkpoint_policy(crate::CheckpointPolicy::MANUAL.forgetting(false));
    device
}

async fn grant(by: &Engine, to: &Engine, space: EventId) {
    by.grant_device_at(
        space,
        to.public_keys().clone(),
        Level::Write,
        None,
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .expect("a grant");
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

async fn sync(a: &Engine, b: &Engine, spaces: &[EventId]) {
    for _ in 0..2 {
        for space in spaces {
            carry(a, b, *space).await;
            carry(b, a, *space).await;
        }
    }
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

/// Alice's P and S with Bob and Carol, and the document Alice moves from
/// P into S while Bob edits it in P.
async fn scene() -> (Engine, Engine, Engine, EventId, EventId, Opening) {
    let alice = device().await;
    let bob = device().await;
    let carol = device().await;
    let p = alice.create_space().await.unwrap();
    let s = alice.create_space().await.unwrap();
    for space in [p, s] {
        grant(&alice, &bob, space).await;
        grant(&alice, &carol, space).await;
        carry(&alice, &bob, space).await;
    }
    carry(&alice, &carol, p).await;
    carol.follow(s).await;
    let note = alice.new_document().unwrap();
    write(&alice, p, &note, "Draft").await;
    carry(&alice, &bob, p).await;
    write(&bob, p, &note, " two").await;
    let moved = alice.move_stream(p, note.stream(), s).await.unwrap();
    sync(&alice, &bob, &[p, s]).await;
    (alice, bob, carol, p, s, moved)
}

/// Bob re-applies the late write anew beside the copy he holds, as such a
/// client did.
async fn reapply_beside(bob: &Engine, p: EventId) -> Vec<EventId> {
    REAPPLY_BESIDE_COPIES.with(|beside| beside.set(true));
    let again = bob.reapply_late_writes(p).await;
    REAPPLY_BESIDE_COPIES.with(|beside| beside.set(false));
    again.unwrap()
}

async fn shows_once(alice: &Engine, bob: &Engine, carol: &Engine, s: EventId, moved: &Opening) {
    sync(alice, bob, &[s]).await;
    carry(alice, carol, s).await;
    for at in [alice, bob, carol] {
        assert_eq!(text(at, s, moved).await, "Draft two");
    }
}

#[tokio::test]
async fn a_refused_copy_beside_another_copy_of_its_late_write_is_not_resubmitted() {
    let (alice, bob, carol, p, s, moved) = scene().await;
    alice
        .remove(s, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let copy = bob.reapply_late_writes(p).await.unwrap();
    assert_eq!(copy.len(), 1);
    sync(&alice, &bob, &[s]).await;
    assert_eq!(class(&bob, s, copy[0]).await, "RefusedByRemoval");
    grant(&alice, &bob, s).await;
    carry(&alice, &bob, s).await;
    assert_eq!(reapply_beside(&bob, p).await.len(), 1);

    assert!(bob.resubmit_refused_units(s).await.unwrap().is_empty());
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());
    shows_once(&alice, &bob, &carol, s, &moved).await;
}

#[tokio::test]
async fn a_late_copy_beside_another_copy_of_its_late_write_is_not_resubmitted() {
    let (alice, bob, carol, p, s, moved) = scene().await;
    alice.propose_checkpoint(s).await.unwrap();
    let copy = bob.reapply_late_writes(p).await.unwrap();
    assert_eq!(copy.len(), 1);
    carry(&alice, &bob, s).await;
    assert_eq!(class(&bob, s, copy[0]).await, "Late");
    assert_eq!(reapply_beside(&bob, p).await.len(), 1);

    assert!(bob.resubmit_late_units(s).await.unwrap().is_empty());
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());
    shows_once(&alice, &bob, &carol, s, &moved).await;
}

#[tokio::test]
async fn the_last_copy_of_a_late_write_is_resubmitted_when_it_is_late_in_its_turn() {
    let (alice, bob, carol, p, s, moved) = scene().await;
    alice
        .remove(s, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let copy = bob.reapply_late_writes(p).await.unwrap();
    assert_eq!(copy.len(), 1);
    sync(&alice, &bob, &[s]).await;
    grant(&alice, &bob, s).await;
    carry(&alice, &bob, s).await;
    alice.propose_checkpoint(s).await.unwrap();
    let second = reapply_beside(&bob, p).await;
    assert_eq!(second.len(), 1);
    carry(&alice, &bob, s).await;
    assert_eq!(class(&bob, s, copy[0]).await, "RefusedByRemoval");
    assert_eq!(class(&bob, s, second[0]).await, "Late");

    let sent = bob.resubmit_late_units(s).await.unwrap();
    assert_eq!(sent.len(), 1, "the last copy goes again");
    assert!(bob.resubmit_refused_units(s).await.unwrap().is_empty());
    assert!(bob.reapply_late_writes(p).await.unwrap().is_empty());
    assert!(bob.resubmit_late_units(s).await.unwrap().is_empty());
    shows_once(&alice, &bob, &carol, s, &moved).await;
    assert_eq!(class(&alice, s, sent[0]).await, "Valid");
}
