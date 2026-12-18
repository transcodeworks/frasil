//! An administrator that removed a member beside the first checkpoint,
//! which waits for its vote, and cannot sign that removal again after it.
//! Its vote is its first event after the checkpoint, of any kind, so it
//! signs nothing there until it can: the checkpoint waits rather than take
//! effect with the removal late (roster.md, 3.15.7, "Work concurrent with a
//! checkpoint").

use crate::CheckpointPolicy;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::checkpoints::BESIDE_FAILS;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;

async fn device(key: u8) -> Engine {
    let (device, _) = Engine::create(
        Platform::memory(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &object).await.unwrap();
        }
    }
}

async fn write(device: &Engine, space: EventId, doc: &Opening, line: &str) -> crate::Result<()> {
    device
        .edit_document(space, doc, |doc| {
            doc.get_text("body").insert(0, line).unwrap();
        })
        .await
        .map(|_| ())
}

async fn level(at: &Engine, space: EventId, who: &Engine) -> Option<Level> {
    let id = who.device_id();
    at.read(&space, |replica| replica.level_of(&id))
        .await
        .unwrap()
}

/// Whether `at` holds the first checkpoint waiting for `who`'s vote.
async fn waits_for(at: &Engine, space: EventId, who: &Engine) -> bool {
    let status = at.checkpoint_status(&space).await.unwrap();
    status.in_effect.is_none()
        && status.pending.iter().any(|pending| {
            pending
                .waiting_for
                .iter()
                .any(|w| *w.as_bytes() == who.device_id().0)
        })
}

#[tokio::test]
async fn an_administrator_that_cannot_sign_its_removal_again_does_not_vote() {
    let alice = device(31).await;
    let bob = device(32).await;
    let carol = device(33).await;
    let erin = device(35).await;
    let space = alice.create_space().await.unwrap();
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
    for admin in [&carol, &erin] {
        alice
            .grant_administrator(
                space,
                admin.public_keys().clone(),
                10,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "before ").await.unwrap();
    for other in [&bob, &carol, &erin] {
        carry(&alice, other, space).await;
    }
    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &erin, space).await;
    erin.acknowledge_checkpoint(space).await.unwrap();
    carry(&erin, &alice, space).await;
    carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, space).await;
    BESIDE_FAILS.lock().unwrap().insert(carol.device_id());
    let upkeep = carol.maintain_checkpoints(space).await;
    let edit = write(&carol, space, &doc, "edit ").await;
    let vote = carol.acknowledge_checkpoint(space).await;
    BESIDE_FAILS.lock().unwrap().remove(&carol.device_id());
    assert!(upkeep.is_err(), "{upkeep:?}");
    assert!(edit.is_err(), "{edit:?}");
    assert!(vote.is_err(), "{vote:?}");
    carry(&carol, &alice, space).await;
    assert!(waits_for(&alice, space, &carol).await);
    // Once it can, the removal goes first and then the vote.
    let work = carol.maintain_checkpoints(space).await.unwrap();
    assert_eq!(work.resigned.len(), 1, "{work:?}");
    carry(&carol, &alice, space).await;
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert!(status.in_effect.is_some(), "{status:?}");
    assert_eq!(level(&alice, space, &bob).await, None);
}

/// Alice and Carol relabel Bob at the same time, again and again, after
/// the checkpoint in effect: thirty crossed pairs. Alice then lowers Bob.
/// Whether a change after the checkpoint lets Bob in again reads his level
/// at the place of each change once, so the work grows with the changes,
/// not with the ways they cross (roster.md, 3.15.7, "Work concurrent with
/// a checkpoint").
#[tokio::test]
async fn crossed_label_changes_are_read_once_each() {
    use crate::checkpoints::LEVELS_WORKED;
    use frasil_space::{Change, Op};
    let alice = device(41).await;
    let bob = device(42).await;
    let carol = device(43).await;
    let space = alice.create_space().await.unwrap();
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
    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &carol, space).await;
    carol.acknowledge_checkpoint(space).await.unwrap();
    carry(&carol, &alice, space).await;
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert!(status.in_effect.is_some(), "{status:?}");
    let bob_member = MemberRef::device(bob.device_id());
    for rung in 0..30 {
        for (by, name) in [(&alice, "a"), (&carol, "c")] {
            let mut change = Change::new(Op::Change, Some(bob_member));
            change.label = Some(format!("{name}{rung}"));
            by.sign_roster(space, vec![change]).await.unwrap();
        }
        carry(&alice, &carol, space).await;
        carry(&carol, &alice, space).await;
    }
    LEVELS_WORKED.with(|worked| worked.set((0, 100_000)));
    let lowered = alice.set_level(space, bob_member, Level::Read).await;
    let (worked, _) = LEVELS_WORKED.with(std::cell::Cell::get);
    LEVELS_WORKED.with(|worked| worked.set((0, u64::MAX)));
    lowered.unwrap();
    assert!(worked > 0 && worked <= 5_000, "{worked} levels worked out");
}

/// Carol removes Bob and Dave beside the first checkpoint, which then waits
/// for her vote alone, and the roster event that would remove Dave again is
/// too large even alone. That can never clear by itself, so it does not
/// hold her back: her edit signs Bob's removal again and votes, Dave's
/// removal turns late, and her upkeep lists it for her to make again
/// rather than sign it.
#[tokio::test]
async fn a_removal_too_large_to_sign_again_holds_nothing_back() {
    use crate::checkpoints::TOO_LARGE;
    let alice = device(51).await;
    let bob = device(52).await;
    let carol = device(53).await;
    let dave = device(54).await;
    let erin = device(55).await;
    let space = alice.create_space().await.unwrap();
    for writer in [&bob, &dave] {
        alice
            .grant_device(
                space,
                writer.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    for admin in [&carol, &erin] {
        alice
            .grant_administrator(
                space,
                admin.public_keys().clone(),
                10,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "before ").await.unwrap();
    for other in [&carol, &erin] {
        carry(&alice, other, space).await;
    }
    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &erin, space).await;
    erin.acknowledge_checkpoint(space).await.unwrap();
    carry(&erin, &alice, space).await;
    for out in [&bob, &dave] {
        carol
            .remove(space, MemberRef::device(out.device_id()))
            .await
            .unwrap();
    }
    carry(&alice, &carol, space).await;
    let dave_member = MemberRef::device(dave.device_id());
    TOO_LARGE
        .lock()
        .unwrap()
        .insert(carol.device_id(), [dave_member].into());
    let edit = write(&carol, space, &doc, "edit ").await;
    let work = carol.maintain_checkpoints(space).await;
    let listed = carol.late_changes(&space).await;
    TOO_LARGE.lock().unwrap().remove(&carol.device_id());
    edit.unwrap();
    work.unwrap();
    carry(&carol, &alice, space).await;
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert!(status.in_effect.is_some(), "{status:?}");
    assert_eq!(level(&alice, space, &bob).await, None);
    assert_eq!(level(&alice, space, &dave).await, Some(Level::Write));
    let listed = listed.unwrap();
    assert!(
        listed
            .iter()
            .any(|late| late.member == Some(crate::client::MemberId::device(dave.device_id()))),
        "{listed:?}"
    );
}

/// Each kind of event a device signs other than a unit or a roster event,
/// made as Carol's first act after the first checkpoint while she cannot
/// sign her removal of Bob beside it again: a release, a restore, a
/// heartbeat, a snapshot's restore, a key delivery, a delivery of an
/// earlier state, a recovery agent's relay, and a proposal, which a device
/// makes only while no checkpoint waits. Each fails and signs nothing, so
/// none is her vote (roster.md, 3.15.7, "Work concurrent with a
/// checkpoint").
#[tokio::test]
async fn every_kind_of_event_waits_for_the_removal_beside_the_checkpoint() {
    let mut rows = vec![
        "release",
        "restore",
        "snapshot restore",
        "delivery",
        "state delivery",
        "proposal",
    ];
    if cfg!(feature = "ext-guests") {
        rows.push("heartbeat");
    }
    if cfg!(feature = "ext-recovery-agent") {
        rows.push("relay");
    }
    let mut signed = Vec::new();
    for row in rows {
        if let Some(wrong) = beside_row(row).await {
            signed.push(format!("{row}: {wrong}"));
        }
    }
    assert!(signed.is_empty(), "{signed:#?}");
}

/// One row of the table above: what went wrong, if anything.
async fn beside_row(row: &str) -> Option<String> {
    use crate::advanced::platform::ManualClock;
    use std::sync::Arc;
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let on = |key: u8| {
        let platform = Platform::memory().with_clock(clock.clone());
        async move {
            let (device, _) =
                Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
                    .await
                    .unwrap();
            device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
            device
        }
    };
    let (alice, bob, carol, dave, erin) = (
        on(61).await,
        on(62).await,
        on(63).await,
        on(64).await,
        on(65).await,
    );
    let space = if row == "heartbeat" {
        let policy = frasil_space::Policy {
            bounded_window: Some(3_600),
            ..frasil_space::Policy::default()
        };
        alice.create_space_with(policy).await.unwrap()
    } else {
        alice.create_space().await.unwrap()
    };
    for writer in [&bob, &dave] {
        alice
            .grant_device(
                space,
                writer.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    for admin in [&carol, &erin] {
        alice
            .grant_administrator(
                space,
                admin.public_keys().clone(),
                10,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "before ").await.unwrap();
    for other in [&bob, &carol, &dave, &erin] {
        carry(&alice, other, space).await;
    }
    match row {
        "restore" => carol.release_stream(space, doc.stream()).await.unwrap(),
        "snapshot restore" => {
            // Dave compacts after Alice removed him: a snapshot Carol
            // refuses, which she answers with a restore.
            alice
                .remove(space, MemberRef::device(dave.device_id()))
                .await
                .unwrap();
            write(&dave, space, &doc, "dave ").await.unwrap();
            dave.compact(space, doc.stream()).await.unwrap();
            carry(&alice, &carol, space).await;
            carry(&dave, &carol, space).await;
            carry(&alice, &erin, space).await;
        }
        _ => {}
    }
    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &erin, space).await;
    erin.acknowledge_checkpoint(space).await.unwrap();
    carry(&erin, &alice, space).await;
    carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, space).await;
    #[cfg(feature = "ext-recovery-agent")]
    if row == "relay" {
        carol
            .lock()
            .await
            .agents
            .relays
            .entry(space)
            .or_default()
            .insert([9; 32]);
    }
    if row == "heartbeat" {
        clock.advance(1_900);
    }
    let held = carol.events(&space).await.len();
    BESIDE_FAILS.lock().unwrap().insert(carol.device_id());
    let done: crate::Result<()> = match row {
        "release" => carol.release_stream(space, doc.stream()).await,
        "restore" => carol.restore_stream(space, doc.stream()).await,
        #[cfg(feature = "ext-guests")]
        "heartbeat" => carol.heartbeat(space).await.map(|_| ()),
        "snapshot restore" => carol.restore_compactions(space).await.map(|_| ()),
        "delivery" => carol
            .deliver(
                space,
                vec![crate::writer::Recipient {
                    keys: erin.public_keys().clone(),
                    writes: true,
                    propagates: true,
                }],
            )
            .await
            .map(|_| ()),
        "state delivery" => carol
            .deliver_state(
                space,
                frasil_keys::RotationSet::single(space),
                vec![crate::writer::Recipient {
                    keys: erin.public_keys().clone(),
                    writes: true,
                    propagates: true,
                }],
            )
            .await
            .map(|_| ()),
        "proposal" => carol.propose_checkpoint(space).await.map(|_| ()),
        #[cfg(feature = "ext-recovery-agent")]
        "relay" => carol.relay_agent_adds(space).await,
        _ => unreachable!("{row}"),
    };
    BESIDE_FAILS.lock().unwrap().remove(&carol.device_id());
    let more = carol.events(&space).await.len() - held;
    if done.is_ok() || more > 0 {
        return Some(format!("{done:?}, {more} events signed"));
    }
    None
}
