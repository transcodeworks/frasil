//! A space that needs a later version than this build (roster.md, "The
//! space descriptor", 2.8 The checkpoint record, step 3): the application
//! is told, by an event and a query, and the device signs nothing in the
//! space.

use crate::checkpoints::LATER_RECORD_KEY;
use crate::{CheckpointPolicy, Device, Error, Event, Events, Options, Storage};
use frasil_events::EventId;
use frasil_space::{Descriptor, DescriptorKind, HistoryMode, Level, Policy, Status, Via};
use std::time::Duration;

/// The options of every device here: its upkeep proposes and forgets by
/// itself.
fn options() -> Options {
    Options::new()
        .never_restored()
        .checkpoint_policy(CheckpointPolicy::AUTOMATIC)
}

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], options())
        .await
        .expect("a device")
}

/// Waits for the report that `space` needs a later version.
async fn told(events: &mut Events, space: EventId) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match events.next().await {
                Some(Event::NeedsLaterVersion { space: at }) if at.event() == space => return,
                Some(_) => {}
                None => panic!("the device is gone"),
            }
        }
    })
    .await
    .expect("the application is told");
}

/// Grants `to` write in the space, which must sign nothing: refused, and
/// the space holds as many events as before.
async fn signs_nothing(by: &Device, to: &Device, space: EventId) {
    let engine = by.engine();
    let held = engine.events(&space).await.len();
    let refused = engine
        .grant_device_at(
            space,
            to.engine().public_keys().clone(),
            Level::Write,
            None,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await;
    assert_eq!(refused.err(), Some(Error::NeedsLaterVersion));
    assert_eq!(engine.events(&space).await.len(), held, "nothing is signed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_of_a_later_documents_descriptor_is_reported_and_signs_nothing() {
    let alice = device(61).await;
    let bob = device(62).await;
    let mut events = alice.events();
    // A descriptor of kind 3, as a device of a later version makes it.
    let later = Descriptor {
        kind: DescriptorKind::Reserved(3),
        parent: None,
        application: None,
    };
    let space = alice
        .engine()
        .create_space_as(Policy::default(), later)
        .await
        .unwrap();
    assert!(alice.engine().needs_later_version(&space).await.unwrap());
    signs_nothing(&alice, &bob, space).await;
    told(&mut events, space).await;
    // An ordinary space of the same device needs nothing more.
    let ordinary = alice.engine().create_space().await.unwrap();
    assert!(!alice.engine().needs_later_version(&ordinary).await.unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checkpoint_of_a_later_documents_record_is_reported_and_signs_nothing() {
    let alice = device(63).await;
    let bob = device(64).await;
    let mut events = alice.events();
    let engine = alice.engine();
    let space = engine.create_space().await.unwrap();
    assert!(!engine.needs_later_version(&space).await.unwrap());
    // Alice proposes a checkpoint whose record carries record key 9, as a
    // device of a later version would.
    let me = engine.device_id();
    LATER_RECORD_KEY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(me);
    let proposed = engine.propose_checkpoint(space).await;
    LATER_RECORD_KEY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&me);
    let c = proposed.unwrap();
    let class = engine
        .read(&space, |r| r.status(&c).and_then(Status::class))
        .await
        .unwrap();
    assert_eq!(
        class,
        Some(frasil_space::RosterClass::from(
            frasil_base::ErrorClass::ExtensionRequired
        ))
    );
    let status = engine.checkpoint_status(&space).await.unwrap();
    assert_eq!(status.in_effect, None, "it never takes effect");
    assert!(status.pending.is_empty(), "nor waits for votes");
    assert!(engine.needs_later_version(&space).await.unwrap());
    signs_nothing(&alice, &bob, space).await;
    told(&mut events, space).await;
}

/// A device on a directory of its own, so that it opens again.
async fn device_at(dir: &std::path::Path, key: u8) -> Device {
    Device::open_with(Storage::directory(dir), &[key; 32], options())
        .await
        .expect("a device")
}

/// A fresh directory for a test's device.
fn fresh_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("frasil-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Hands `to` every event `from` holds in `space`, as a sync does: the
/// events first, and with `objects`, then the objects they name that `to`
/// misses, a checkpoint's record object among them.
async fn carry(from: &Device, to: &Device, space: EventId, objects: bool) {
    let (from, to) = (from.engine(), to.engine());
    to.ingest(space, from.events(&space).await).await.unwrap();
    if !objects {
        return;
    }
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &stored).await.unwrap();
        }
    }
}

/// How many times `events` reports that `space` needs a later version,
/// until it has given nothing for a second.
async fn reports(events: &mut Events, space: EventId) -> usize {
    let mut told = 0;
    let end = tokio::time::Instant::now() + Duration::from_secs(20);
    while tokio::time::Instant::now() < end {
        match tokio::time::timeout(Duration::from_secs(1), events.next()).await {
            Ok(Some(Event::NeedsLaterVersion { space: at })) if at.event() == space => told += 1,
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    told
}

/// Alice's space, with Bob granted `write` and holding all of it.
async fn shared_space(alice: &Device, bob: &Device) -> EventId {
    let space = alice.engine().create_space().await.unwrap();
    alice
        .engine()
        .grant_device(
            space,
            bob.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.engine().follow(space).await;
    carry(alice, bob, space, true).await;
    let me = bob.engine().device_id();
    let level = bob
        .engine()
        .read(&space, |replica| replica.level_of(&me))
        .await
        .unwrap();
    assert_eq!(level, Some(Level::Write), "bob is a member");
    space
}

/// Alice proposes a checkpoint whose record carries record key 9, as a
/// device of a later version would.
async fn later_checkpoint(alice: &Device, space: EventId) {
    let engine = alice.engine();
    let me = engine.device_id();
    LATER_RECORD_KEY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(me);
    let proposed = engine.propose_checkpoint(space).await;
    LATER_RECORD_KEY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&me);
    proposed.unwrap();
}

/// Bob is closed while Alice's space moves to a checkpoint of a later
/// version. Opened again, he receives the checkpoint, and its record
/// object a moment later: only the record shows that a later version is
/// needed, and nothing new is placed as it arrives. He is told once, and
/// once more after a restart while the space still needs one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_offline_across_a_later_checkpoint_is_told_once_and_again_after_a_restart() {
    let dir = fresh_dir("later-offline");
    let alice = device(65).await;
    let bob = device_at(&dir, 66).await;
    let space = shared_space(&alice, &bob).await;
    bob.close().await.unwrap();
    drop(bob);

    later_checkpoint(&alice, space).await;

    let bob = device_at(&dir, 66).await;
    let mut events = bob.events();
    carry(&alice, &bob, space, false).await;
    assert!(
        !bob.engine().needs_later_version(&space).await.unwrap(),
        "the checkpoint alone does not show it"
    );
    assert_eq!(reports(&mut events, space).await, 0, "not yet");
    carry(&alice, &bob, space, true).await;
    assert!(bob.engine().needs_later_version(&space).await.unwrap());
    assert_eq!(reports(&mut events, space).await, 1, "told once");
    // More of the space arrives: no second report.
    carry(&alice, &bob, space, true).await;
    assert_eq!(reports(&mut events, space).await, 0, "told only once");
    // An edit is refused, and nothing is signed: the device is told so,
    // and no wait ends it.
    let held = bob.engine().events(&space).await.len();
    let doc = bob.engine().new_document().unwrap();
    let state = crate::write_state_tests::agrees(
        bob.engine(),
        space,
        bob.engine().edit_document(space, &doc, |d| {
            let _ = d.get_text("body").insert(0, "b");
        }),
    )
    .await;
    assert_eq!(
        state,
        crate::WriteState::Refused(crate::WriteRefusal::UpdateRequired)
    );
    let refused = bob
        .engine()
        .edit_document(space, &doc, |d| {
            let _ = d.get_text("body").insert(0, "b");
        })
        .await;
    assert_eq!(refused.err(), Some(Error::NeedsLaterVersion));
    assert_eq!(bob.engine().events(&space).await.len(), held);
    bob.close().await.unwrap();
    drop(events);
    drop(bob);

    // Opened again, still stopped: told once more.
    let bob = device_at(&dir, 66).await;
    assert!(bob.engine().needs_later_version(&space).await.unwrap());
    let mut events = bob.events();
    assert_eq!(
        reports(&mut events, space).await,
        1,
        "told again after a restart"
    );
    bob.close().await.unwrap();
    drop(events);
    drop(bob);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The device that holds the record object as its checkpoint is placed,
/// here the one that made it, is told once, and not again as more of the
/// space arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_holding_the_record_as_the_checkpoint_is_placed_is_told_once() {
    let alice = device(71).await;
    let bob = device(72).await;
    let space = shared_space(&alice, &bob).await;
    let mut events = alice.events();
    later_checkpoint(&alice, space).await;
    assert!(alice.engine().needs_later_version(&space).await.unwrap());
    assert_eq!(reports(&mut events, space).await, 1, "told once");
    carry(&bob, &alice, space, true).await;
    assert_eq!(reports(&mut events, space).await, 0, "told only once");
}

/// Bob is open as the later checkpoint is made, and receives it, then its
/// record object once his events were read: he is told once, as the
/// record arrives, and not again as more of the space arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_arriving_after_its_checkpoint_tells_the_device_once() {
    let alice = device(67).await;
    let bob = device(68).await;
    let space = shared_space(&alice, &bob).await;
    let mut events = bob.events();
    later_checkpoint(&alice, space).await;
    carry(&alice, &bob, space, false).await;
    assert_eq!(reports(&mut events, space).await, 0, "not yet");
    carry(&alice, &bob, space, true).await;
    assert!(bob.engine().needs_later_version(&space).await.unwrap());
    assert_eq!(reports(&mut events, space).await, 1, "told once");
    carry(&alice, &bob, space, true).await;
    assert_eq!(reports(&mut events, space).await, 0, "told only once");
}

/// An ordinary checkpoint needs no later version: nobody is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ordinary_checkpoint_tells_nobody_of_a_later_version() {
    let alice = device(69).await;
    let bob = device(70).await;
    let mut alices = alice.events();
    let space = shared_space(&alice, &bob).await;
    let mut bobs = bob.events();
    alice.engine().propose_checkpoint(space).await.unwrap();
    carry(&alice, &bob, space, false).await;
    assert_eq!(reports(&mut bobs, space).await, 0);
    carry(&alice, &bob, space, true).await;
    carry(&bob, &alice, space, true).await;
    assert!(!bob.engine().needs_later_version(&space).await.unwrap());
    assert_eq!(reports(&mut bobs, space).await, 0);
    assert_eq!(reports(&mut alices, space).await, 0);
}

/// A checkpoint held for a later version is no event the device waits to
/// judge: it signs nothing in that space, and a project the space is
/// granted to is not held back by it (roster.md, 3.18 Handing out keys
/// while an event waits, "What does not count").
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checkpoint_held_for_a_later_version_holds_no_other_space_back() {
    let alice = device(73).await;
    let bob = device(74).await;
    let team = shared_space(&alice, &bob).await;
    let project = alice.engine().create_space().await.unwrap();
    alice
        .engine()
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    bob.engine().follow(project).await;
    carry(&alice, &bob, project, true).await;
    assert!(bob.engine().may_sign(&project).await);
    later_checkpoint(&alice, team).await;
    carry(&alice, &bob, team, true).await;
    assert!(bob.engine().needs_later_version(&team).await.unwrap());
    assert!(bob.engine().may_sign(&project).await);
}
