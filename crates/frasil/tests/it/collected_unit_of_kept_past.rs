//! A device that forgot the past of the checkpoint it keeps and collects
//! units (roster.md, 3.15.6, "What a replica forgot"; units.md, 3.7
//! Collecting, "A checkpoint's past"): a unit of that past it no longer
//! holds is decided, so a copy that reaches it again is not judged late,
//! and a unit of that past is collected only under a snapshot unit of that
//! past, which cannot turn void. A copy it holds late, taken in by a client
//! without these rules or while the checkpoint it keeps waited for an
//! event, is dropped once that checkpoint's record places it. Opened again
//! it reads every document as a member that holds everything does.
#![cfg(feature = "adapter-loro")]

use crate::compacted_reopen::{Stored, append, carry, clock, durable, grant, read};
use crate::compacted_with_checkpoints::carry_new;
use frasil::advanced::{Engine, ManualClock, Replica};
use frasil_events::{EventId, kind};
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::stream::Opening;
use std::sync::Arc;

const DAY: u64 = 86_400;

/// The units the device holds late.
async fn late(device: &Engine, space: EventId) -> Vec<EventId> {
    device
        .read(&space, |r| {
            let log = r.log().unwrap();
            log.canonical()
                .into_iter()
                .filter(|id| {
                    log.event(*id).is_some_and(|e| e.kind() == kind::UNIT)
                        && format!("{:?}", r.status(id)).contains("Late")
                })
                .collect()
        })
        .await
        .unwrap()
}

/// Alice and Bob administer a space, write "0 b a" to a document, and the
/// first checkpoint, over all of it, takes effect at both.
async fn first_checkpoint(clock: &Arc<ManualClock>) -> (Engine, Stored, Engine, EventId, Opening) {
    let (alice, at) = Stored::create(1, clock).await;
    let (bob, _) = Stored::create(2, clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    carry(&alice, &bob, space).await;
    bob.enrol(&space).await.unwrap();
    carry(&bob, &alice, space).await;
    carry(&alice, &bob, space).await;
    append(&bob, space, &doc, " b").await;
    carry(&bob, &alice, space).await;
    append(&alice, space, &doc, " a").await;
    carry(&alice, &bob, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    for _ in 0..2 {
        carry(&alice, &bob, space).await;
        carry(&bob, &alice, space).await;
        let _ = alice.acknowledge_checkpoint(space).await;
        let _ = bob.acknowledge_checkpoint(space).await;
    }
    carry(&alice, &bob, space).await;
    carry(&bob, &alice, space).await;
    assert_eq!(alice.checkpoint_status(&space).await.unwrap().epoch, 1);
    (alice, at, bob, space, doc)
}

/// Alice forgets the first checkpoint's past. Bob compacts the document
/// after it and writes on; Alice collects, opens again, and Bob sends
/// every event he holds, the units of that past included. They keep the
/// verdicts they were frozen with: none is late, and she reads the
/// document whole, also once she opened again.
#[tokio::test]
async fn a_unit_of_the_kept_past_is_not_late_when_it_arrives_after_collecting() {
    let clock = clock();
    let (alice, at, bob, space, doc) = first_checkpoint(&clock).await;
    durable(&alice, space).await;
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    bob.compact(space, doc.stream()).await.unwrap();
    append(&bob, space, &doc, " c").await;
    carry(&bob, &alice, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    alice.collect(space).await.unwrap();
    assert_eq!(read(&alice, space, &doc).await, "0 b a c");
    drop(alice);
    let mut alice = at.open().await;
    carry(&bob, &alice, space).await;
    assert_eq!(late(&alice, space).await, []);
    assert_eq!(read(&alice, space, &doc).await, "0 b a c");
    for _ in 0..2 {
        drop(alice);
        alice = at.open().await;
        assert_eq!(read(&alice, space, &doc).await, "0 b a c");
        carry(&bob, &alice, space).await;
        assert_eq!(late(&alice, space).await, []);
        assert_eq!(read(&alice, space, &doc).await, "0 b a c");
        assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    }
}

/// Alice collects units while they are still after the checkpoint in
/// effect and opens again, so that she holds them only as stubs. A second
/// checkpoint takes them into its past and she forgets that past. Bob,
/// who writes on, then sends every event he holds: the units she
/// collected are of the past she forgot, and are not taken in to be
/// judged late.
#[tokio::test]
async fn a_unit_collected_before_its_past_was_forgotten_is_not_late_when_it_arrives_again() {
    let clock = clock();
    let (alice, at, bob, space, doc) = first_checkpoint(&clock).await;
    append(&bob, space, &doc, " c").await;
    bob.compact(space, doc.stream()).await.unwrap();
    carry(&bob, &alice, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    bob.propose_checkpoint(space).await.unwrap();
    for _ in 0..3 {
        carry(&bob, &alice, space).await;
        carry(&alice, &bob, space).await;
        let _ = alice.acknowledge_checkpoint(space).await;
        let _ = bob.acknowledge_checkpoint(space).await;
    }
    carry(&bob, &alice, space).await;
    carry(&alice, &bob, space).await;
    durable(&alice, space).await;
    assert_eq!(alice.checkpoint_status(&space).await.unwrap().epoch, 2);
    drop(alice);
    let mut alice = at.open().await;
    let held = alice
        .read(&space, |r| gone.iter().any(|id| r.holds(*id)))
        .await
        .unwrap();
    assert!(!held);
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    assert_eq!(read(&alice, space, &doc).await, "0 b a c");
    append(&bob, space, &doc, " d").await;
    carry(&bob, &alice, space).await;
    assert_eq!(late(&alice, space).await, []);
    let held = alice
        .read(&space, |r| gone.iter().any(|id| r.holds(*id)))
        .await
        .unwrap();
    assert!(!held);
    assert_eq!(read(&alice, space, &doc).await, "0 b a c d");
    for _ in 0..2 {
        drop(alice);
        alice = at.open().await;
        assert_eq!(read(&alice, space, &doc).await, "0 b a c d");
        carry(&bob, &alice, space).await;
        assert_eq!(late(&alice, space).await, []);
        assert_eq!(read(&alice, space, &doc).await, "0 b a c d");
        assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    }
}

/// Alice forgets the first checkpoint's past while Bob is away. Carol
/// compacts the document after that checkpoint and writes on, and Alice
/// collects and opens again. Bob, who never saw Carol's snapshot unit,
/// proposes the second checkpoint; it takes effect and makes the snapshot
/// unit late. Alice kept the units of the past she forgot, which a
/// snapshot unit after the kept checkpoint does not stand for, so she
/// reads the document as Carol does, also once she opened again, and asks
/// for nothing.
#[tokio::test]
async fn a_unit_of_the_kept_past_is_not_collected_under_a_snapshot_that_may_turn_void() {
    let clock = clock();
    let (alice, at, bob, space, doc) = first_checkpoint(&clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    grant(&alice, space, &carol).await;
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    durable(&alice, space).await;
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    carol.compact(space, doc.stream()).await.unwrap();
    append(&carol, space, &doc, " d").await;
    carry(&carol, &alice, space).await;
    carry(&alice, &carol, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, "0 b a d");
    bob.propose_checkpoint(space).await.unwrap();
    for _ in 0..3 {
        carry_new(&bob, &alice, space, &gone).await;
        let _ = alice.acknowledge_checkpoint(space).await;
        carry(&alice, &bob, space).await;
        let _ = bob.acknowledge_checkpoint(space).await;
    }
    carry_new(&bob, &alice, space, &gone).await;
    assert_eq!(alice.checkpoint_status(&space).await.unwrap().epoch, 2);
    carry(&alice, &carol, space).await;
    carry(&bob, &carol, space).await;
    for _ in 0..2 {
        carry_new(&carol, &alice, space, &gone).await;
    }
    let whole = read(&carol, space, &doc).await;
    assert!(whole.starts_with("0 b a"), "{whole:?}");
    assert_eq!(read(&alice, space, &doc).await, whole);
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, whole);
    carry_new(&carol, &alice, space, &gone).await;
    assert_eq!(read(&alice, space, &doc).await, whole);
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
}

/// Every message `a` and `b` send each other in one member session, carried
/// until neither side sends more (transport.md; units.md, 3.14 Sync): the
/// IDs `a` asks `b` for.
async fn session(a: &Engine, b: &Engine, space: EventId) -> Vec<EventId> {
    use frasil::advanced::Acknowledger;
    use frasil::advanced::sync::SyncSession;
    use frasil_units::messages::Message;
    let (mut sa, mut sb) = (SyncSession::new(space), SyncSession::new(space));
    let mut to_b = a.sync_start(&mut sa).await.unwrap();
    let mut to_a = b.sync_start(&mut sb).await.unwrap();
    let mut asked = Vec::new();
    for _ in 0..256 {
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
        for message in std::mem::take(&mut to_b) {
            if let Message::Want { ids, .. } = &message.message {
                asked.extend(ids.iter().copied());
            }
            let by = Acknowledger::Member(a.device_id().0);
            to_a.extend(b.sync_receive(&mut sb, by, message).await.unwrap());
        }
        for message in std::mem::take(&mut to_a) {
            let by = Acknowledger::Member(b.device_id().0);
            to_b.extend(a.sync_receive(&mut sa, by, message).await.unwrap());
        }
    }
    asked
}

/// Carol writes " c" and nothing after it, Bob writes " d" over it and
/// compacts the document, and Alice collects both while they are still
/// after the checkpoint in effect, then opens again. A second checkpoint
/// takes them into its past and Alice forgets that past: nothing she keeps
/// names Carol's unit. Carol's next edit names it as `prev`, so in a
/// member session with Carol, Alice asks for it and Carol serves it. It is
/// of the past Alice forgot: she keeps it as a dropped parent, places the
/// edit on it, and reads the document as Carol does, also once she opened
/// again.
#[tokio::test]
async fn a_unit_served_in_a_session_for_a_writers_next_edit_is_not_taken_in() {
    let clock = clock();
    let (alice, at, bob, space, doc) = first_checkpoint(&clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    grant(&alice, space, &carol).await;
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    append(&carol, space, &doc, " c").await;
    let c = carol.events(&space).await;
    let c = frasil_events::decode(c.last().unwrap()).unwrap().id();
    carry(&carol, &bob, space).await;
    append(&bob, space, &doc, " d").await;
    bob.compact(space, doc.stream()).await.unwrap();
    carry(&bob, &alice, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(gone.contains(&c));
    bob.propose_checkpoint(space).await.unwrap();
    for _ in 0..3 {
        carry(&bob, &alice, space).await;
        carry(&alice, &bob, space).await;
        let _ = alice.acknowledge_checkpoint(space).await;
        let _ = bob.acknowledge_checkpoint(space).await;
    }
    carry(&bob, &alice, space).await;
    carry(&alice, &bob, space).await;
    durable(&alice, space).await;
    assert_eq!(alice.checkpoint_status(&space).await.unwrap().epoch, 2);
    carry(&bob, &carol, space).await;
    drop(alice);
    let mut alice = at.open().await;
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    carry_new(&bob, &alice, space, &gone).await;
    let known = |alice: &Engine| {
        let alice = alice.clone();
        async move {
            alice
                .read(&space, move |r| {
                    let log = r.log().unwrap();
                    (r.holds(c), log.is_dropped(c), log.stub(c).is_some())
                })
                .await
                .unwrap()
        }
    };
    assert_eq!(known(&alice).await, (false, false, false));
    append(&carol, space, &doc, " e").await;
    let asked = session(&alice, &carol, space).await;
    assert!(asked.contains(&c), "{asked:?}");
    assert_eq!(late(&alice, space).await, []);
    assert_eq!(known(&alice).await, (false, true, false));
    let whole = read(&carol, space, &doc).await;
    assert!(whole.ends_with(" e"), "{whole:?}");
    assert_eq!(read(&alice, space, &doc).await, whole);
    for _ in 0..2 {
        drop(alice);
        alice = at.open().await;
        assert_eq!(read(&alice, space, &doc).await, whole);
        session(&alice, &carol, space).await;
        session(&alice, &bob, space).await;
        assert_eq!(late(&alice, space).await, []);
        assert_eq!(read(&alice, space, &doc).await, whole);
        assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    }
}

/// Alice forgets the first checkpoint's past and then takes in and collects
/// units of it as a client without the rules for them does: she collects
/// them under Bob's snapshot after the checkpoint, opens again, and takes
/// in the copies Bob sends, which she judges late. Opened again, she drops
/// those copies as she would have when they arrived, and reads the
/// document whole at once and at every later opening, with no late unit
/// and nothing wanted; the copies are kept as dropped events.
#[tokio::test]
async fn copies_of_the_kept_past_taken_in_before_are_dropped_as_the_device_opens() {
    let clock = clock();
    let (alice, at, bob, space, doc) = first_checkpoint(&clock).await;
    alice.take_in_forgotten_units(true);
    durable(&alice, space).await;
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    bob.compact(space, doc.stream()).await.unwrap();
    append(&bob, space, &doc, " c").await;
    carry(&bob, &alice, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    drop(alice);
    let alice = at.open().await;
    alice.take_in_forgotten_units(true);
    carry(&bob, &alice, space).await;
    let copies = late(&alice, space).await;
    assert!(!copies.is_empty());
    drop(alice);
    // The opening that drops the copies first refreshes over them, and that
    // refresh is not checked against one from scratch: the check does not
    // hold for a late copy of a past the device forgot.
    Replica::pause_refresh_checks(true);
    let mut alice = at.open().await;
    Replica::pause_refresh_checks(false);
    assert_eq!(read(&alice, space, &doc).await, "0 b a c");
    assert_eq!(late(&alice, space).await, []);
    let dropped = |alice: &Engine| {
        let (alice, copies) = (alice.clone(), copies.clone());
        async move {
            alice
                .read(&space, move |r| {
                    let log = r.log().unwrap();
                    copies
                        .iter()
                        .all(|id| !log.contains(*id) && log.is_dropped(*id))
                })
                .await
                .unwrap()
        }
    };
    assert!(dropped(&alice).await);
    for _ in 0..2 {
        drop(alice);
        alice = at.open().await;
        assert!(dropped(&alice).await);
        assert_eq!(read(&alice, space, &doc).await, "0 b a c");
        carry(&bob, &alice, space).await;
        assert_eq!(late(&alice, space).await, []);
        assert!(dropped(&alice).await);
        assert_eq!(read(&alice, space, &doc).await, "0 b a c");
        assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    }
}

/// Alice forgets the second checkpoint's past. Carol, who has not received
/// that checkpoint, writes on: her units are above her tip in its record,
/// so they are not of the past Alice forgot. Alice takes them in and holds
/// them late, as Bob does, also once she opened again and took in more,
/// and once Carol re-submits them all three read the same document.
#[tokio::test]
async fn a_unit_written_without_the_kept_checkpoint_is_taken_in_and_held_late() {
    let clock = clock();
    let (alice, at, bob, space, doc) = first_checkpoint(&clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    grant(&alice, space, &carol).await;
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    append(&carol, space, &doc, " c").await;
    carry(&carol, &alice, space).await;
    carry(&carol, &bob, space).await;
    checkpoint_by(&bob, &alice, space, &[], 2).await;
    durable(&alice, space).await;
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    append(&carol, space, &doc, " x").await;
    append(&carol, space, &doc, " y").await;
    carry(&carol, &alice, space).await;
    carry(&carol, &bob, space).await;
    let refused = late(&bob, space).await;
    assert_eq!(refused.len(), 2);
    assert_eq!(late(&alice, space).await, refused);
    drop(alice);
    let alice = at.open().await;
    assert_eq!(late(&alice, space).await, refused);
    append(&bob, space, &doc, " d").await;
    carry(&bob, &alice, space).await;
    assert_eq!(late(&alice, space).await, refused);
    let held = alice
        .read(&space, move |r| {
            let log = r.log().unwrap();
            refused
                .iter()
                .all(|id| log.contains(*id) && !log.is_dropped(*id))
        })
        .await
        .unwrap();
    assert!(held);
    carry(&bob, &carol, space).await;
    assert_eq!(carol.resubmit_late_units(space).await.unwrap().len(), 2);
    carry(&carol, &alice, space).await;
    carry(&carol, &bob, space).await;
    let whole = read(&carol, space, &doc).await;
    assert!(whole.contains(" x") && whole.contains(" y"), "{whole:?}");
    assert_eq!(read(&bob, space, &doc).await, whole);
    assert_eq!(read(&alice, space, &doc).await, whole);
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, whole);
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
}

/// Bob takes a checkpoint into effect with Alice, carrying to her only
/// what she has not collected.
async fn checkpoint_by(bob: &Engine, alice: &Engine, space: EventId, gone: &[EventId], epoch: u64) {
    bob.propose_checkpoint(space).await.unwrap();
    for _ in 0..3 {
        carry_new(bob, alice, space, gone).await;
        let _ = alice.acknowledge_checkpoint(space).await;
        carry(alice, bob, space).await;
        let _ = bob.acknowledge_checkpoint(space).await;
    }
    carry_new(bob, alice, space, gone).await;
    carry(alice, bob, space).await;
    assert_eq!(alice.checkpoint_status(&space).await.unwrap().epoch, epoch);
}

/// Alice forgets the first checkpoint's past and takes in two snapshot
/// units Carol made after it, writing " d" and " e" after them; she
/// collects none of the units of that past under them. A second
/// checkpoint takes " d" into its past and leaves Carol's later units out;
/// Alice forgets that past and collects under Carol's first snapshot unit,
/// now of it. She opens again while the second checkpoint waits for an
/// event, asks Carol in a member session for what she lacks, and takes in
/// units she collected before the record of that checkpoint can place
/// them. Once it places them she drops them: she reads the document as
/// Carol does in that session and at every later opening, and holds late
/// only what Carol holds late.
#[tokio::test]
async fn a_unit_taken_in_while_the_kept_checkpoint_waits_is_dropped_once_it_places() {
    let clock = clock();
    let (alice, at, bob, space, doc) = first_checkpoint(&clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    grant(&alice, space, &carol).await;
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    durable(&alice, space).await;
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    carol.compact(space, doc.stream()).await.unwrap();
    append(&carol, space, &doc, " d").await;
    carry(&carol, &bob, space).await;
    carol.compact(space, doc.stream()).await.unwrap();
    append(&carol, space, &doc, " e").await;
    carry(&carol, &alice, space).await;
    carry(&alice, &carol, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let mut gone = alice.collect(space).await.unwrap();
    assert_eq!(gone, []);
    assert_eq!(read(&alice, space, &doc).await, "0 b a d e");
    checkpoint_by(&bob, &alice, space, &gone, 2).await;
    carry(&alice, &carol, space).await;
    carry(&bob, &carol, space).await;
    for _ in 0..2 {
        carry_new(&carol, &alice, space, &gone).await;
    }
    let whole = read(&carol, space, &doc).await;
    assert_eq!(whole, "0 b a d");
    assert_eq!(read(&alice, space, &doc).await, whole);
    durable(&alice, space).await;
    // The rest of this session is left out of the comparison with a
    // refresh from scratch: after the second forget, from scratch, a unit
    // Alice keeps from the first past reads as pending, with or without
    // the rules of this file.
    Replica::pause_refresh_checks(true);
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    clock.advance(8 * DAY);
    let more = alice.collect(space).await.unwrap();
    assert!(!more.is_empty());
    gone.extend(more);
    carry_new(&bob, &alice, space, &gone).await;
    assert_eq!(read(&alice, space, &doc).await, whole);
    let carol_late = late(&carol, space).await;
    let mut alice = alice;
    for round in 0..2 {
        drop(alice);
        Replica::pause_refresh_checks(false);
        alice = at.open().await;
        let asked: Vec<EventId> = session(&alice, &carol, space)
            .await
            .into_iter()
            .filter(|id| gone.contains(id))
            .collect();
        assert!(round > 0 || !asked.is_empty());
        let kept = alice
            .read(&space, move |r| {
                let log = r.log().unwrap();
                asked
                    .iter()
                    .all(|id| !log.contains(*id) && log.is_dropped(*id))
            })
            .await
            .unwrap();
        assert!(kept);
        assert_eq!(read(&alice, space, &doc).await, whole);
        assert!(
            late(&alice, space)
                .await
                .iter()
                .all(|id| carol_late.contains(id))
        );
        assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    }
}
