//! Checkpoints with a peer on loopback (roster.md, 3.15 Checkpoints;
//! identity.md, 3.16 List checkpoints; peers.md, "Skeleton cuts" and
//! "Truncation"): a checkpoint that takes effect once every administrator
//! wrote after it; a device that forgets what came before it and keeps
//! syncing; a peer that truncates after `cut_retention` and then serves a
//! newcomer from the checkpoint; late work re-sent, re-signed or reported;
//! two concurrent checkpoints that settle on the smaller ID; a person's
//! list checkpoint that drops a removed device from every space; the text
//! of a member admitted between two checkpoints, which stays at every
//! device once the second takes effect; and that of a writer from before
//! the first, whose device and the administrator's forgot under it, which
//! stays through two more checkpoints, an opening again and a second
//! forgetting. Every wait has a
//! deadline, and nothing leaves the host.
//!
//! Each device proposes and forgets only when the scenario says so: its
//! policy is manual and keeps everything, and its upkeep still votes,
//! re-sends late edits and re-signs late removals by itself.

use frasil::advanced::platform::ManualClock;
use frasil::{
    CheckpointId, CheckpointPolicy, Device, Event, Events, LateChangeKind, Level, Options, Space,
    Storage,
};
use frasil_conformance::spawn_loopback;
use frasil_events::{EventId, kind};
use frasil_space::{HistoryMode, MemberRef, Via};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The longest one wait polls its condition.
const DEADLINE: Duration = Duration::from_secs(90);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

/// Waits until `check` holds, polling.
async fn until<F, Fut>(mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    within(async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
}

/// A device in memory whose checkpoint policy is manual and keeps
/// everything.
async fn device(key: u8) -> Device {
    let device = Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
        .await
        .expect("a device");
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

/// [`device`], on a clock moved by hand: a device and a peer whose
/// timelines are moved on together agree on what has expired.
async fn device_at(key: u8, clock: &Arc<ManualClock>) -> Device {
    let device = Device::open_with(
        Storage::Memory,
        &[key; 32],
        Options::new().loopback().clock(clock.clone()),
    )
    .await
    .expect("a device");
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

/// The system's wall clock, in seconds.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

/// A space's ID as the engine names it.
fn event_of(space: &Space) -> EventId {
    EventId(*space.id().as_bytes())
}

/// `by` grants `to` a level "with history", and hands `to` every event it
/// holds of the space, so that `to` holds the space before it connects.
/// Returns the grant.
async fn share(by: &Device, space: &Space, to: &Device, level: Level) -> EventId {
    let id = event_of(space);
    let grant = by
        .engine()
        .grant_device_at(
            id,
            to.engine().public_keys().clone(),
            level,
            (level == Level::Administer).then_some(255),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .expect("a grant");
    to.engine().follow(id).await;
    to.engine()
        .ingest(id, by.engine().events(&id).await)
        .await
        .expect("ingested");
    grant
}

/// Hands every event `from` holds of the space, and the objects `to`
/// lacks, to `to`, as a member connection would.
async fn hand(from: &Device, to: &Device, space: &EventId) {
    to.engine()
        .ingest(*space, from.engine().events(space).await)
        .await
        .expect("ingested");
    for locator in to.engine().missing_objects(space).await {
        if let Some(stored) = from.engine().stored_object(space, &locator).await {
            to.engine()
                .receive_object(*space, &locator, &stored)
                .await
                .expect("an object");
        }
    }
}

/// The checkpoint in effect at a device's replica of the space.
async fn in_effect(space: &Space) -> Option<CheckpointId> {
    space.checkpoints().await.ok()?.in_effect
}

/// The next event the stream gives that `wanted` accepts.
async fn next_matching(events: &mut Events, wanted: impl Fn(&Event) -> bool) -> Event {
    within(async {
        loop {
            let event = events.next().await.expect("the device is open");
            if wanted(&event) {
                return event;
            }
        }
    })
    .await
}

/// Writes `words` at the end of a document's body.
async fn append(document: &frasil::Document, words: &str) {
    document
        .edit(|doc| {
            let body = doc.get_text("body");
            body.insert(body.len_unicode(), words)
        })
        .await
        .expect("an edit");
}

/// Waits until the device's copy of a document reads `expected`.
async fn reads(space: &Space, document: &frasil::Document, expected: &str) {
    let id = document.id();
    until(|| async {
        match space.document(id).await {
            Ok(found) => found.text("body").await.is_ok_and(|text| text == expected),
            Err(_) => false,
        }
    })
    .await;
}

/// The last unit `device` signed in the space.
async fn last_unit(device: &Device, space: &EventId) -> EventId {
    let me = device.engine().device_id();
    device
        .engine()
        .events(space)
        .await
        .iter()
        .filter_map(|signed| frasil_events::decode(signed).ok())
        .filter(|event| event.kind() == kind::UNIT && *event.author() == me)
        .map(|event| event.id())
        .next_back()
        .expect("a unit of the device")
}

/// The name of an event's class at a device, `None` while valid or not
/// held.
async fn class_of(device: &Device, space: &EventId, event: &EventId) -> Option<&'static str> {
    device
        .engine()
        .read(space, |replica| replica.status(event).copied())
        .await
        .ok()
        .flatten()
        .and_then(|status| status.class())
        .map(|class| frasil_base::errors::Class::name(class))
}

/// Whether a member is in the space's roster at a device.
async fn is_in(device: &Device, space: &EventId, member: &Device) -> bool {
    let member = MemberRef::device(member.engine().device_id());
    device
        .engine()
        .read(space, |replica| replica.roster().is_in(&member))
        .await
        .unwrap_or(false)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_takes_effect_once_every_administrator_wrote_after_it() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let bob = device(2).await;
    let space = alice.create_space().await.unwrap();
    share(&alice, &space, &bob, Level::Administer).await;
    alice.connect(&peer.origin).await.unwrap();
    let mut events = alice.events();

    let c = within(space.propose_checkpoint()).await.unwrap();
    let status = space.checkpoints().await.unwrap();
    assert_eq!(status.in_effect, None);
    assert_eq!(status.pending.len(), 1);
    assert_eq!(status.pending[0].id, c);
    assert_eq!(
        status.pending[0].waiting_for,
        vec![bob.id()],
        "it waits for Bob alone: Alice voted by the checkpoint itself"
    );
    next_matching(&mut events, |event| {
        matches!(event, Event::CheckpointPending { checkpoint, waiting_for, .. }
            if *checkpoint == c && *waiting_for == vec![bob.id()])
    })
    .await;

    // Bob connects; his device writes after the checkpoint, by an anchor
    // if it has nothing else, and the checkpoint takes effect at both.
    bob.connect(&peer.origin).await.unwrap();
    let bobs_space = bob.space(space.id()).await.unwrap();
    until(|| async { in_effect(&bobs_space).await == Some(c) }).await;
    until(|| async { in_effect(&space).await == Some(c) }).await;
    next_matching(
        &mut events,
        |event| matches!(event, Event::CheckpointInEffect { checkpoint, .. } if *checkpoint == c),
    )
    .await;
    let status = space.checkpoints().await.unwrap();
    assert!(status.pending.is_empty());
    assert_eq!(status.epoch, 1);

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_text_of_a_member_admitted_between_two_checkpoints_stays_at_every_device() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let carol = device(3).await;
    let space = alice.create_space().await.unwrap();
    let note = space.create_document().unwrap();
    append(&note, "before").await;
    share(&alice, &space, &carol, Level::Write).await;
    alice.connect(&peer.origin).await.unwrap();
    carol.connect(&peer.origin).await.unwrap();
    let carols = carol.space(space.id()).await.unwrap();
    reads(&carols, &note, "before").await;
    until(|| async { space.is_durable().await && carols.is_durable().await }).await;
    let c1 = within(space.propose_checkpoint()).await.unwrap();
    until(|| async { in_effect(&carols).await == Some(c1) }).await;
    let carols_note = carols.document(note.id()).await.unwrap();
    append(&carols_note, ", after").await;
    reads(&space, &note, "before, after").await;

    // Dave joins with history after the first checkpoint, and writes.
    let dave = device(4).await;
    let joining = within(dave.join_via_peer(&peer.origin, "Dave", |_, _| async { true }))
        .await
        .unwrap();
    within(space.admit_with(
        joining.text(),
        Level::Write,
        HistoryMode::WithHistory,
        "Alice",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    let daves = within(joining.joined()).await.unwrap();
    reads(&daves, &note, "before, after").await;
    let daves_note = daves.document(note.id()).await.unwrap();
    append(&daves_note, ", Dave").await;
    reads(&space, &note, "before, after, Dave").await;
    reads(&carols, &note, "before, after, Dave").await;
    until(|| async { daves.is_durable().await }).await;

    // The second checkpoint, Alice's pseudonym's vote for the first's cut
    // cast first. Dave's text stays at every device, his own included.
    let id = event_of(&space);
    alice.engine().acknowledge_checkpoint(id).await.unwrap();
    until(|| async { space.is_durable().await }).await;
    let c2 = within(space.propose_checkpoint()).await.unwrap();
    for at in [&space, &carols, &daves] {
        until(|| async { in_effect(at).await == Some(c2) }).await;
    }
    append(&note, ", z").await;
    for at in [&space, &carols, &daves] {
        reads(at, &note, "before, after, Dave, z").await;
    }

    alice.close().await.unwrap();
    carol.close().await.unwrap();
    dave.close().await.unwrap();
    peer.shutdown().await;
}

/// [`device`], kept in the directory `dir`, from which it opens again. Its
/// policy is given at open: the upkeep that starts there would otherwise
/// forget under the default policy before the test sets its own.
async fn device_in(dir: &std::path::Path, key: u8) -> Device {
    Device::open_with(
        Storage::Directory(dir.to_owned()),
        &[key; 32],
        Options::new()
            .loopback()
            .never_restored()
            .checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false)),
    )
    .await
    .expect("a device")
}

/// Has `device` forget what came before the checkpoint in effect, once a
/// peer holds what it signed, then keep everything again. Returns how many
/// events it dropped.
async fn forget(device: &Device, space: &Space) -> usize {
    until(|| async { space.is_durable().await }).await;
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL);
    let work = device
        .engine()
        .maintain_checkpoints(event_of(space))
        .await
        .unwrap();
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    work.forgotten
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_writer_from_before_the_first_checkpoint_keeps_their_text_where_devices_forgot_under_it()
{
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "conformance-checkpoints-forgot-under-the-first-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let carol = device_in(&dir, 3).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    let note = space.create_document().unwrap();
    append(&note, "0").await;
    share(&alice, &space, &carol, Level::Write).await;
    alice.connect(&peer.origin).await.unwrap();
    carol.connect(&peer.origin).await.unwrap();
    let carols = carol.space(space.id()).await.unwrap();
    reads(&carols, &note, "0").await;
    let carols_note = carols.document(note.id()).await.unwrap();
    append(&carols_note, " c0").await;
    reads(&space, &note, "0 c0").await;
    until(|| async { space.is_durable().await && carols.is_durable().await }).await;

    // The first checkpoint. Alice and Carol, a writer since before it,
    // forget what came before it, and Carol writes on.
    let c1 = within(space.propose_checkpoint()).await.unwrap();
    until(|| async { in_effect(&carols).await == Some(c1) }).await;
    alice.engine().acknowledge_checkpoint(id).await.unwrap();
    for (device, at) in [(&alice, &space), (&carol, &carols)] {
        assert!(forget(device, at).await > 0);
        assert!(at.checkpoints().await.unwrap().forgot);
        reads(at, &note, "0 c0").await;
    }
    append(&carols_note, " c1").await;
    reads(&space, &note, "0 c0 c1").await;

    // Two more checkpoints, Alice's vote for the last one's cut cast first.
    let mut expected = "0 c0 c1".to_owned();
    for _ in 0..2 {
        alice.engine().acknowledge_checkpoint(id).await.unwrap();
        until(|| async { space.is_durable().await }).await;
        let c = within(space.propose_checkpoint()).await.unwrap();
        until(|| async { in_effect(&carols).await == Some(c) }).await;
        append(&note, " z").await;
        expected.push_str(" z");
        reads(&space, &note, &expected).await;
        reads(&carols, &note, &expected).await;
    }

    // Carol's device, opened again, writes on, then forgets again.
    carol.close().await.unwrap();
    drop((carols_note, carols, carol));
    let carol = device_in(&dir, 3).await;
    let carols = carol.space(space.id()).await.unwrap();
    reads(&carols, &note, &expected).await;
    carol.connect(&peer.origin).await.unwrap();
    let carols_note = carols.document(note.id()).await.unwrap();
    append(&carols_note, " c2").await;
    expected.push_str(" c2");
    reads(&space, &note, &expected).await;
    assert!(forget(&carol, &carols).await > 0);
    reads(&carols, &note, &expected).await;
    append(&note, " a").await;
    expected.push_str(" a");
    reads(&carols, &note, &expected).await;

    alice.close().await.unwrap();
    carol.close().await.unwrap();
    peer.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// How many checkpoint envelopes `device` keeps of the space: one per
/// checkpoint before the one it last forgot under, after the first.
async fn envelopes(device: &Device, id: EventId) -> usize {
    device
        .engine()
        .read(&id, |replica| {
            replica.log().map_or(0, |log| log.kept_envelopes().count())
        })
        .await
        .unwrap()
}

/// A space with three checkpoints in effect, Carol's device having
/// forgotten under the first, kept in `dir` and closed. Returns the peer,
/// Alice's device and space, and the last checkpoint.
async fn three_checkpoints_then_closed(
    dir: &std::path::Path,
) -> (frasil_relay::testing::TestPeer, Device, Space, CheckpointId) {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let carol = device_in(dir, 3).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    let note = space.create_document().unwrap();
    append(&note, "0").await;
    share(&alice, &space, &carol, Level::Write).await;
    alice.connect(&peer.origin).await.unwrap();
    carol.connect(&peer.origin).await.unwrap();
    let carols = carol.space(space.id()).await.unwrap();
    reads(&carols, &note, "0").await;
    until(|| async { space.is_durable().await && carols.is_durable().await }).await;
    let mut last = within(space.propose_checkpoint()).await.unwrap();
    until(|| async { in_effect(&carols).await == Some(last) }).await;
    assert!(forget(&carol, &carols).await > 0);
    for _ in 0..2 {
        alice.engine().acknowledge_checkpoint(id).await.unwrap();
        until(|| async { space.is_durable().await }).await;
        last = within(space.propose_checkpoint()).await.unwrap();
        until(|| async { in_effect(&carols).await == Some(last) }).await;
    }
    carol.close().await.unwrap();
    (peer, alice, space, last)
}

/// A device opened again runs its upkeep at once. Under the policy given
/// at open it keeps everything through that upkeep, and forgets only when
/// told to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_opened_to_keep_everything_forgets_nothing_by_itself() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "conformance-checkpoints-opened-to-keep-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (peer, alice, space, last) = three_checkpoints_then_closed(&dir).await;
    let id = event_of(&space);

    let carol = device_in(&dir, 3).await;
    assert_eq!(
        carol.engine().checkpoint_policy(),
        CheckpointPolicy::MANUAL.forgetting(false)
    );
    let carols = carol.space(space.id()).await.unwrap();
    assert_eq!(in_effect(&carols).await, Some(last));
    let held = carol.engine().events(&id).await.len();
    // Its own upkeep, as the device runs it.
    carol.engine().maintain_all().await.unwrap();
    assert_eq!(carol.engine().events(&id).await.len(), held);
    assert_eq!(envelopes(&carol, id).await, 0);
    carol.connect(&peer.origin).await.unwrap();
    assert!(forget(&carol, &carols).await > 0);
    assert_eq!(envelopes(&carol, id).await, 2);

    alice.close().await.unwrap();
    carol.close().await.unwrap();
    peer.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Opened with no policy, the device runs its upkeep under the default
/// one, which forgets nothing: it still holds every event it held, and
/// forgets nothing under the checkpoints after the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_opened_under_the_default_policy_forgets_nothing_by_itself() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "conformance-checkpoints-opened-by-default-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (peer, alice, space, last) = three_checkpoints_then_closed(&dir).await;
    let id = event_of(&space);

    let carol = Device::open_with(
        Storage::Directory(dir.clone()),
        &[3; 32],
        Options::new().loopback().never_restored(),
    )
    .await
    .expect("a device");
    assert_eq!(
        carol.engine().checkpoint_policy(),
        CheckpointPolicy::default()
    );
    assert!(!carol.engine().checkpoint_policy().forget);
    let carols = carol.space(space.id()).await.unwrap();
    assert_eq!(in_effect(&carols).await, Some(last));
    let held = carol.engine().events(&id).await;
    // Its own upkeep, as the device runs it.
    carol.engine().maintain_all().await.unwrap();
    let after = carol.engine().events(&id).await;
    assert!(held.iter().all(|event| after.contains(event)));
    assert_eq!(envelopes(&carol, id).await, 0);

    alice.close().await.unwrap();
    carol.close().await.unwrap();
    peer.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Opened with a policy that forgets and no call, the device forgets by
/// itself: from what it kept, with no peer connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_opened_under_a_forgetting_policy_forgets_by_itself() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "conformance-checkpoints-opened-forgetting-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (peer, alice, space, last) = three_checkpoints_then_closed(&dir).await;
    let id = event_of(&space);

    let carol = Device::open_with(
        Storage::Directory(dir.clone()),
        &[3; 32],
        Options::new()
            .loopback()
            .never_restored()
            .checkpoint_policy(CheckpointPolicy::AUTOMATIC),
    )
    .await
    .expect("a device");
    let carols = carol.space(space.id()).await.unwrap();
    until(|| async { envelopes(&carol, id).await == 2 }).await;
    assert_eq!(in_effect(&carols).await, Some(last));
    assert!(carols.checkpoints().await.unwrap().forgot);

    alice.close().await.unwrap();
    carol.close().await.unwrap();
    peer.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Has `by`, an administrator, propose a checkpoint once the cut of the
/// last one in effect has its pseudonyms' votes, which each device's
/// upkeep casts by itself. Returns it once it is in effect at `by`.
async fn checkpoint_by(by: &Space) -> CheckpointId {
    let c = within(async {
        loop {
            if let Ok(c) = by.propose_checkpoint().await {
                return c;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    until(|| async { in_effect(by).await == Some(c) }).await;
    c
}

/// Carol proposes the second checkpoint and signs nothing more before she
/// votes for Alice's third, so her vote's `prev` is her own checkpoint.
/// She forgets under the third, which drops her checkpoint and keeps its
/// envelope: she still judges her vote (roster.md, 3.15.6, "Dropped
/// parents"), and proposes the fourth, which takes effect at both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_whose_vote_follows_its_own_checkpoint_forgets_and_proposes() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let carol = device(3).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    let note = space.create_document().unwrap();
    append(&note, "0").await;
    share(&alice, &space, &carol, Level::Administer).await;
    alice.connect(&peer.origin).await.unwrap();
    carol.connect(&peer.origin).await.unwrap();
    let carols = carol.space(space.id()).await.unwrap();
    reads(&carols, &note, "0").await;
    until(|| async { space.is_durable().await && carols.is_durable().await }).await;

    let c1 = checkpoint_by(&space).await;
    until(|| async { in_effect(&carols).await == Some(c1) }).await;
    let c2 = checkpoint_by(&carols).await;
    until(|| async { in_effect(&space).await == Some(c2) }).await;
    let c3 = checkpoint_by(&space).await;
    until(|| async { in_effect(&carols).await == Some(c3) }).await;

    // Carol's vote for the third follows her second checkpoint directly.
    let me = carol.engine().device_id();
    let votes = carol
        .engine()
        .events(&id)
        .await
        .iter()
        .filter_map(|signed| frasil_events::decode(signed).ok())
        .filter(|event| *event.author() == me && event.prev() == Some(EventId(*c2.as_bytes())))
        .count();
    assert_eq!(votes, 1, "Carol's next event after her checkpoint");

    assert!(forget(&carol, &carols).await > 0);
    assert!(carols.checkpoints().await.unwrap().forgot);
    let held = carol
        .engine()
        .read(&id, |replica| {
            let log = replica.log().expect("a log");
            log.canonical()
                .into_iter()
                .filter(|event| !replica.accepted(event))
                .count()
        })
        .await
        .unwrap();
    assert_eq!(held, 0, "Carol judges every event she keeps");

    let c4 = checkpoint_by(&carols).await;
    until(|| async { in_effect(&space).await == Some(c4) }).await;
    append(&note, " z").await;
    reads(&carols, &note, "0 z").await;

    alice.close().await.unwrap();
    carol.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_forgot_keeps_syncing() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let carol = device(3).await;
    let space = alice.create_space().await.unwrap();
    let note = space.create_document().unwrap();
    append(&note, "one").await;
    share(&alice, &space, &carol, Level::Write).await;
    alice.connect(&peer.origin).await.unwrap();
    carol.connect(&peer.origin).await.unwrap();
    let carols_space = carol.space(space.id()).await.unwrap();
    reads(&carols_space, &note, "one").await;
    // Carol, a writer granted before the checkpoint, edits before it.
    let carols_note = carols_space.document(note.id()).await.unwrap();
    append(&carols_note, ", zero").await;
    reads(&space, &note, "one, zero").await;
    // Dave reads and keeps everything.
    let dave = device(4).await;
    share(&alice, &space, &dave, Level::Read).await;
    dave.connect(&peer.origin).await.unwrap();
    let daves_space = dave.space(space.id()).await.unwrap();

    // Alice administers alone: her checkpoint is in effect at once. She
    // forgets what came before it.
    let c = within(space.propose_checkpoint()).await.unwrap();
    assert_eq!(in_effect(&space).await, Some(c));
    // Her pseudonym votes for the checkpoint's cut, which the upkeep below
    // would otherwise sign beside forgetting. A device forgets nothing its
    // outbox still holds.
    let id = event_of(&space);
    alice.engine().acknowledge_checkpoint(id).await.unwrap();
    until(|| async { space.is_durable().await }).await;
    let held = alice.engine().events(&id).await.len();
    alice.set_checkpoint_policy(CheckpointPolicy::MANUAL);
    let work = alice.engine().maintain_checkpoints(id).await.unwrap();
    assert!(work.forgotten > 0, "the history before the checkpoint");
    assert!(alice.engine().events(&id).await.len() < held);
    let status = space.checkpoints().await.unwrap();
    assert!(status.forgot);
    assert_eq!(status.in_effect, Some(c));

    // Her document keeps Carol's edit from before the checkpoint.
    reads(&space, &note, "one, zero").await;
    // Both keep writing through the peer.
    append(&note, " two").await;
    reads(&carols_space, &note, "one, zero two").await;
    until(|| async { in_effect(&carols_space).await == Some(c) }).await;
    append(&carols_note, " three").await;
    reads(&space, &note, "one, zero two three").await;
    assert_eq!(carols_space.level().await, Some(Level::Write));
    // Alice shows what Dave, who kept everything, shows: the text and each
    // unit's verdict.
    reads(&daves_space, &note, "one, zero two three").await;
    let units: Vec<EventId> = alice
        .engine()
        .events(&id)
        .await
        .into_iter()
        .filter_map(|signed| frasil_events::decode(&signed).ok())
        .filter(|event| event.kind() == kind::UNIT)
        .map(|event| event.id())
        .collect();
    for unit in &units {
        let verdict = |device: &Device| {
            let unit = *unit;
            let device = device.clone();
            async move {
                device
                    .engine()
                    .read(&id, |replica| replica.status(&unit).copied())
                    .await
                    .unwrap()
            }
        };
        assert_eq!(verdict(&alice).await, verdict(&dave).await, "{unit:?}");
    }

    alice.close().await.unwrap();
    carol.close().await.unwrap();
    dave.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_truncates_after_cut_retention_and_admits_a_newcomer_from_the_checkpoint() {
    let peer = spawn_loopback().await.unwrap();
    // Alice's clock moves on with the peer's, so that what one dates the
    // other reads alike.
    let alices_clock = Arc::new(ManualClock::new(1_000, Some(now())));
    let alice = device_at(1, &alices_clock).await;
    let dave = device(4).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let note = space.create_document().unwrap();
    append(&note, "before").await;
    // A roster event before the checkpoint, which the peer may delete.
    let id = event_of(&space);
    let grant = alice
        .engine()
        .grant_device(
            id,
            dave.engine().public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    until(|| async { space.is_durable().await }).await;

    // Alice administers alone: her checkpoint is in effect at once, and its
    // cut at the peer once her pseudonym acknowledged it, which her
    // administration connection does when the peer reports it awaited.
    let c = within(space.propose_checkpoint()).await.unwrap();
    let checkpoint = *c.as_bytes();
    until(|| async { space.is_durable().await }).await;
    assert!(peer.peer.keeps(&id.0, &grant.0));

    // The peer truncates once the cut has been in effect for
    // cut_retention on its timeline. Each poll moves its clock on by that
    // much and sweeps.
    let advanced = std::sync::atomic::AtomicU64::new(0);
    until(|| async {
        peer.advance(frasil_peers::limits::CUT_RETENTION).await;
        alices_clock.advance(frasil_peers::limits::CUT_RETENTION);
        advanced.fetch_add(
            frasil_peers::limits::CUT_RETENTION,
            std::sync::atomic::Ordering::SeqCst,
        );
        !peer.peer.keeps(&id.0, &grant.0)
    })
    .await;
    // It keeps the genesis and the checkpoint, and serves its envelope.
    assert!(peer.peer.holds(&id.0, &id.0));
    assert!(peer.peer.holds(&id.0, &checkpoint));

    // A newcomer admitted from now on starts from the checkpoint: the peer
    // answers `Missing` for what it deleted. This relies on the client
    // taking a peer's `Missing` as a dropped parent when it starts from a
    // checkpoint, and keeping what it started from.
    let bobs_clock = Arc::new(ManualClock::new(
        1_000,
        Some(now() + advanced.load(std::sync::atomic::Ordering::SeqCst)),
    ));
    let bob = device_at(2, &bobs_clock).await;
    let joining = within(bob.join_via_peer(&peer.origin, "Bob's browser", |_, _| async { true }))
        .await
        .unwrap();
    within(space.admit_with(
        joining.text(),
        Level::Write,
        frasil::HistoryMode::FromNowOn,
        "Alice's laptop",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    let bobs_space = within(joining.joined()).await.unwrap();
    assert_eq!(bobs_space.id(), space.id());
    reads(&bobs_space, &note, "before").await;
    until(|| async { in_effect(&bobs_space).await == Some(c) }).await;
    let bobs_note = bobs_space.document(note.id()).await.unwrap();
    append(&bobs_note, ", after").await;
    reads(&space, &note, "before, after").await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_checkpoint_twice_apart_from_their_peer_and_it_truncates_once_they_return() {
    // Alice and Bob administer, and their peer holds the space. Apart from
    // it, syncing only with each other, they checkpoint twice: each
    // checkpoint takes effect once both vote, and its skeleton cut once
    // both pseudonyms vote for it, which their acknowledgements carry from
    // one to the other (peers.md, "Skeleton cuts"). Back at the peer, it
    // stores what they did apart, takes the second cut into effect after
    // the first, and truncates under it after cut_retention.
    let peer = spawn_loopback().await.unwrap();
    let clock = Arc::new(ManualClock::new(1_000, Some(now())));
    let alice = device_at(1, &clock).await;
    let bob = device_at(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    share(&alice, &space, &bob, Level::Administer).await;
    bob.engine().enrol(&id).await.unwrap();
    hand(&bob, &alice, &id).await;
    let note = space.create_document().unwrap();
    append(&note, "before").await;
    let grant = alice
        .engine()
        .grant_device(
            id,
            device(4).await.engine().public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    hand(&alice, &bob, &id).await;
    let bobs_space = bob.space(space.id()).await.unwrap();
    let alices_link = alice.connect(&peer.origin).await.unwrap();
    let bobs_link = bob.connect(&peer.origin).await.unwrap();
    until(|| async { space.is_durable().await && bobs_space.is_durable().await }).await;
    alices_link.close();
    bobs_link.close();
    // A close is a command to the connection: it is apart only once both
    // connections have ended, or what follows may still reach the peer.
    until(|| async { !alices_link.status().connected && !bobs_link.status().connected }).await;

    // Apart: two checkpoints in a row.
    let mut chain = Vec::new();
    for epoch in 1..=2u64 {
        let c = within(space.propose_checkpoint()).await.unwrap();
        hand(&alice, &bob, &id).await;
        bob.engine().acknowledge_checkpoint(id).await.unwrap();
        hand(&bob, &alice, &id).await;
        alice.engine().acknowledge_checkpoint(id).await.unwrap();
        hand(&alice, &bob, &id).await;
        for at in [&space, &bobs_space] {
            let status = at.checkpoints().await.unwrap();
            assert_eq!(status.in_effect, Some(c));
            assert_eq!(status.epoch, epoch);
        }
        chain.push(c);
    }
    assert!(peer.peer.keeps(&id.0, &grant.0));
    // The peer saw none of it.
    assert!(!peer.peer.keeps(&id.0, chain[0].as_bytes()));

    // Back at the peer: it catches up, and truncates under the second cut
    // once it has been in effect for cut_retention.
    let _alices_link = alice.connect(&peer.origin).await.unwrap();
    let _bobs_link = bob.connect(&peer.origin).await.unwrap();
    until(|| async { space.is_durable().await && bobs_space.is_durable().await }).await;
    until(|| async {
        peer.advance(frasil_peers::limits::CUT_RETENTION).await;
        clock.advance(frasil_peers::limits::CUT_RETENTION);
        !peer.peer.keeps(&id.0, &grant.0)
    })
    .await;
    assert!(peer.peer.holds(&id.0, &id.0));
    assert!(peer.peer.holds(&id.0, chain[1].as_bytes()));
    reads(
        &bobs_space,
        &bobs_space.document(note.id()).await.unwrap(),
        "before",
    )
    .await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_edit_is_sent_again() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let carol = device(3).await;
    let space = alice.create_space().await.unwrap();
    let note = space.create_document().unwrap();
    append(&note, "a").await;
    share(&alice, &space, &carol, Level::Write).await;
    alice.connect(&peer.origin).await.unwrap();

    // Carol edits offline while Alice checkpoints: her unit is concurrent
    // with the checkpoint.
    let id = event_of(&space);
    let carols_space = carol.space(space.id()).await.unwrap();
    let carols_note = carols_space.document(note.id()).await.unwrap();
    append(&carols_note, "b").await;
    let late = last_unit(&carol, &id).await;
    let c = within(space.propose_checkpoint()).await.unwrap();
    assert_eq!(in_effect(&space).await, Some(c));

    // Once connected, Carol holds the checkpoint, finds her unit late, and
    // sends the edit again after it, as a unit Alice holds valid. Its Loro
    // content repeats the late unit's, which step 6 of adapter-loro.md 3.2
    // does not count against it, so the edit is in the text at both.
    carol.connect(&peer.origin).await.unwrap();
    until(|| async { in_effect(&carols_space).await == Some(c) }).await;
    until(|| async { class_of(&alice, &id, &late).await == Some("Late") }).await;
    until(|| async {
        let again = last_unit(&carol, &id).await;
        again != late
            && alice
                .engine()
                .read(&id, |replica| {
                    replica
                        .status(&again)
                        .is_some_and(frasil_space::Status::is_valid)
                })
                .await
                .unwrap_or(false)
    })
    .await;
    reads(&space, &note, "ab").await;
    reads(&carols_space, &carols_note, "ab").await;

    alice.close().await.unwrap();
    carol.close().await.unwrap();
    peer.shutdown().await;
}

/// Alice and Bob administer, with Dave writing. Alice connects; Bob, still
/// offline, makes `change` while Alice checkpoints, then connects and votes
/// for her checkpoint, which makes his change late. With Bob's events from
/// before he connected.
async fn concurrent_with_a_checkpoint<F, Fut>(
    peer: &frasil_relay::testing::TestPeer,
    change: F,
) -> (Device, Device, Device, Space, Events)
where
    F: FnOnce(Device, Space, Device) -> Fut,
    Fut: Future<Output = ()>,
{
    concurrent_with_a_checkpoint_enrolled(peer, false, change).await
}

/// As [`concurrent_with_a_checkpoint`]. With `enrolled_first`, Bob enrols
/// his administrator pseudonym and Alice holds the enrolment before she
/// checkpoints, so her cut names it. Without it, Bob's enrolment is
/// concurrent with the checkpoint and its cut leaves it out.
async fn concurrent_with_a_checkpoint_enrolled<F, Fut>(
    peer: &frasil_relay::testing::TestPeer,
    enrolled_first: bool,
    change: F,
) -> (Device, Device, Device, Space, Events)
where
    F: FnOnce(Device, Space, Device) -> Fut,
    Fut: Future<Output = ()>,
{
    let alice = device(1).await;
    let bob = device(2).await;
    let dave = device(4).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    alice
        .engine()
        .grant_device(
            id,
            dave.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    share(&alice, &space, &bob, Level::Administer).await;
    if enrolled_first {
        bob.engine().enrol(&id).await.unwrap();
        hand(&bob, &alice, &id).await;
    }
    alice.connect(&peer.origin).await.unwrap();
    let bobs_space = bob.space(space.id()).await.unwrap();
    change(bob.clone(), bobs_space.clone(), dave.clone()).await;
    let c = within(space.propose_checkpoint()).await.unwrap();
    let events = bob.events();
    bob.connect(&peer.origin).await.unwrap();
    until(|| async { in_effect(&bobs_space).await == Some(c) }).await;
    until(|| async { in_effect(&space).await == Some(c) }).await;
    (alice, bob, dave, space, events)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_removal_is_signed_again() {
    let peer = spawn_loopback().await.unwrap();
    let (alice, bob, dave, space, _) =
        concurrent_with_a_checkpoint(&peer, |_bob, bobs_space, dave| async move {
            bobs_space.remove(dave.id()).await.unwrap();
        })
        .await;
    // Bob's removal is late; his upkeep signs it again after the
    // checkpoint, and Dave is out at Alice too. Nothing is left listed.
    let id = event_of(&space);
    until(|| async { !is_in(&alice, &id, &dave).await }).await;
    until(|| async { !is_in(&bob, &id, &dave).await }).await;
    let bobs_space = bob.space(space.id()).await.unwrap();
    assert!(bobs_space.late_changes().await.unwrap().is_empty());

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    dave.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_grant_is_reported_to_its_administrator() {
    let peer = spawn_loopback().await.unwrap();
    let erin = device(5).await;
    let erin_keys = erin.engine().public_keys().clone();
    let (alice, bob, dave, space, mut events) =
        concurrent_with_a_checkpoint(&peer, |bob, bobs_space, _dave| async move {
            bob.engine()
                .grant_device(
                    event_of(&bobs_space),
                    erin_keys,
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
        })
        .await;
    // A grant is not made again by itself: it is reported, as an event and
    // by `late_changes`, and Erin is not a member at Alice.
    let late = next_matching(
        &mut events,
        |event| matches!(event, Event::Late { changes, .. } if !changes.is_empty()),
    )
    .await;
    let Event::Late { changes, .. } = late else {
        unreachable!()
    };
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].kind, LateChangeKind::Grant);
    assert_eq!(changes[0].member, Some(erin.id()));
    let bobs_space = bob.space(space.id()).await.unwrap();
    assert_eq!(bobs_space.late_changes().await.unwrap(), changes);
    let id = event_of(&space);
    assert!(!is_in(&alice, &id, &erin).await);

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    dave.close().await.unwrap();
    erin.close().await.unwrap();
    peer.shutdown().await;
}

/// An administration connection stores only the skeleton events of the
/// pseudonym it presents (peers.md, "Administration connections"), and a
/// device whose enrolment a checkpoint made late enrols its slot again
/// with a new pseudonym once it votes ("A late enrolment"). What the
/// first pseudonym signed and no peer holds yet goes on a connection that
/// presents that pseudonym, so that the peer stores it and places what
/// cites it, the device's vote among it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_enrolled_again_stores_what_its_first_pseudonym_signed() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let bob = device(2).await;
    let erin = device(5).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    share(&alice, &space, &bob, Level::Administer).await;
    alice.connect(&peer.origin).await.unwrap();
    until(|| async { space.is_durable().await }).await;

    // Apart from the peer, Bob grants Erin, which enrols his pseudonym,
    // while Alice checkpoints. He takes her checkpoint from her device
    // and votes: his enrolment is late, and his device enrols again.
    let bobs_space = bob.space(space.id()).await.unwrap();
    bob.engine()
        .grant_device(
            id,
            erin.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let c = within(space.propose_checkpoint()).await.unwrap();
    hand(&alice, &bob, &id).await;
    bob.engine().acknowledge_checkpoint(id).await.unwrap();
    assert_eq!(in_effect(&bobs_space).await, Some(c));

    // At the peer, both pseudonyms' events are stored, each on its own
    // connection: Bob's vote is placed there and reaches Alice.
    bob.connect(&peer.origin).await.unwrap();
    until(|| async { in_effect(&space).await == Some(c) }).await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    erin.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enrolment_concurrent_with_a_cut_does_not_hold_back_what_follows_it() {
    // Bob enrols his administrator pseudonym apart, concurrently with
    // Alice's checkpoint, whose cut leaves the enrolment out, and grants
    // Erin after it. Alice's checkpoint takes effect at the peer first: the
    // enrolment is late there, stored without effect and acknowledged, so
    // Bob's grant and his vote, which follow it, are placed, and the
    // checkpoint takes effect at Alice (peers.md, "Skeleton cuts", "Late
    // skeleton events"). Bob then enrols his slot again after the
    // checkpoint, under its secret, and signs a twin with the new
    // pseudonym: his grant of administer to Dave is valid at Alice.
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let bob = device(2).await;
    let dave = device(4).await;
    let erin = device(5).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    share(&alice, &space, &bob, Level::Administer).await;
    bob.engine().enrol(&id).await.unwrap();
    bob.engine()
        .grant_device(
            id,
            erin.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let c = within(space.propose_checkpoint()).await.unwrap();
    // The peer takes Alice's checkpoint, cut and all, before Bob arrives.
    alice.connect(&peer.origin).await.unwrap();
    until(|| async { space.is_durable().await }).await;
    let bobs_space = bob.space(space.id()).await.unwrap();
    bob.connect(&peer.origin).await.unwrap();
    until(|| async { in_effect(&bobs_space).await == Some(c) }).await;
    until(|| async { bobs_space.is_durable().await }).await;
    until(|| async { in_effect(&space).await == Some(c) }).await;

    // Once the cut is in effect, Bob's upkeep enrols again; his twin then
    // signs with the new pseudonym.
    let grant = within(async {
        loop {
            let _ = bob.engine().maintain_checkpoints(id).await;
            match bob
                .engine()
                .grant_administrator(
                    id,
                    dave.engine().public_keys().clone(),
                    100,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
            {
                Ok(grant) => break grant,
                Err(frasil::Error::NotAllowed(_)) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => panic!("{error}"),
            }
        }
    })
    .await;
    until(|| async { bobs_space.is_durable().await }).await;
    until(|| async {
        alice
            .engine()
            .read(&id, |replica| replica.status(&grant).copied())
            .await
            .ok()
            .flatten()
            .is_some_and(|status| status.is_valid())
    })
    .await;
    assert!(is_in(&alice, &id, &dave).await);

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    dave.close().await.unwrap();
    erin.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edit_after_a_checkpoint_whose_cut_no_peer_acknowledged_is_read_by_every_member() {
    // Bob administers and enrols his pseudonym apart. Alice, connected to a
    // peer that withholds its acknowledgements and its listings of its
    // heads, checkpoints before she holds the enrolment: her cut leaves it
    // out, and the peer holds the cut without her knowing. Handed the
    // enrolment, she edits. Her edit follows her checkpoint and cites
    // nothing concurrent with it (roster.md, 3.15.7, "Following"), so that
    // once Bob connects and votes, the checkpoint takes effect and both
    // read the edit.
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let bob = device(2).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    let note = space.create_document().unwrap();
    append(&note, "a").await;
    let first = last_unit(&alice, &id).await;
    share(&alice, &space, &bob, Level::Administer).await;
    let _ = bob.engine().enrol(&id).await.unwrap();
    let alices: Vec<EventId> = alice
        .engine()
        .events(&id)
        .await
        .iter()
        .filter_map(|signed| frasil_events::decode(signed).ok())
        .map(|event| event.id())
        .collect();
    let enrolment = bob
        .engine()
        .events(&id)
        .await
        .iter()
        .filter_map(|signed| frasil_events::decode(signed).ok())
        .find(|event| event.kind() == kind::STORAGE && !alices.contains(&event.id()))
        .expect("Bob's enrolment")
        .id();
    // The peer acknowledges Alice's edit: she reaches it.
    alice.connect(&peer.origin).await.unwrap();
    until(|| async { !alice.engine().outbox(&id).await.contains(&first) }).await;

    let withholding = frasil_relay::testing::withhold_acknowledgements(id.0);
    withholding.withhold_listings();
    let c = within(space.propose_checkpoint()).await.unwrap();
    let c = EventId(*c.as_bytes());
    let cut = alice
        .engine()
        .read(&id, |replica| {
            replica
                .event(c)
                .and_then(frasil_peers::skeleton::named_twin)
        })
        .await
        .unwrap()
        .expect("a cut");
    // The peer holds the cut and withheld its acknowledgement: the window
    // is open, and nothing closes it until the withholding stops.
    until(|| async { withholding.withheld_event(cut.0) }).await;
    hand(&bob, &alice, &id).await;
    append(&note, "b").await;
    let edit = last_unit(&alice, &id).await;
    assert_ne!(edit, first);
    assert!(withholding.withheld_event(cut.0));
    let (follows, parents, holds_enrolment, unacknowledged) = alice
        .engine()
        .read(&id, |replica| {
            let log = replica.log().unwrap();
            (
                log.follows(edit, c) == Ok(true),
                replica.event(edit).unwrap().parents().to_vec(),
                log.contains(enrolment),
                replica.unacknowledged_checkpoints(),
            )
        })
        .await
        .unwrap();
    // Alice holds the checkpoint as one whose cut the peer she reaches has
    // not acknowledged, and wrote after it all the same.
    assert_eq!(unacknowledged, vec![c]);
    assert!(follows, "the edit follows the checkpoint");
    assert!(holds_enrolment);
    assert!(!parents.contains(&enrolment));
    frasil_relay::testing::stop_withholding(id.0);

    let bobs_space = bob.space(space.id()).await.unwrap();
    bob.connect(&peer.origin).await.unwrap();
    let c = CheckpointId::from_bytes(c.0);
    until(|| async { in_effect(&bobs_space).await == Some(c) }).await;
    until(|| async { in_effect(&space).await == Some(c) }).await;
    until(|| async {
        bob.engine()
            .read(&id, |replica| replica.status(&edit).is_some())
            .await
            .unwrap_or(false)
    })
    .await;
    assert_eq!(class_of(&alice, &id, &edit).await, None);
    assert_eq!(class_of(&bob, &id, &edit).await, None);
    reads(&bobs_space, &note, "ab").await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_stable_checkpoints_settle_on_the_smaller_id() {
    // Alice founds the space at the top rank, Bob administers at rank 100,
    // and Rex is its recovery member. Apart, Alice demotes Bob, whom she
    // outranks, and checkpoints alone; Bob checkpoints, and Rex excuses
    // Alice from his checkpoint by marking her dormant after it. Two
    // concurrent checkpoints with the same predecessor (none) both take
    // effect (roster.md, 3.15.4, "Concurrent checkpoints that are both
    // stable"); once they meet at the peer, every replica keeps the one
    // with the smaller ID.
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let bob = device(2).await;
    let rex = device(3).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    alice
        .engine()
        .grant_administrator(
            id,
            bob.engine().public_keys().clone(),
            100,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    share(&alice, &space, &rex, Level::Write).await;
    space.make_recovery_member(rex.id()).await.unwrap();
    assert_eq!(space.recovery_members().await.unwrap(), vec![rex.id()]);
    for to in [&bob, &rex] {
        to.engine().follow(id).await;
        to.engine()
            .ingest(id, alice.engine().events(&id).await)
            .await
            .unwrap();
    }
    let bobs_space = bob.space(space.id()).await.unwrap();
    let rexs_space = rex.space(space.id()).await.unwrap();
    assert_eq!(bobs_space.my_rank().await.unwrap(), Some(100));

    space.set_level(bob.id(), Level::Write).await.unwrap();
    let a = within(space.propose_checkpoint()).await.unwrap();
    assert_eq!(in_effect(&space).await, Some(a));
    let b = within(bobs_space.propose_checkpoint()).await.unwrap();
    hand(&bob, &rex, &id).await;
    rexs_space.set_dormant(alice.id(), true).await.unwrap();
    hand(&rex, &bob, &id).await;
    until(|| async { in_effect(&bobs_space).await == Some(b) }).await;
    assert_ne!(a, b);
    let smaller = if a.as_bytes() < b.as_bytes() { a } else { b };

    bob.connect(&peer.origin).await.unwrap();
    rex.connect(&peer.origin).await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    until(|| async { in_effect(&space).await == Some(smaller) }).await;
    until(|| async { in_effect(&bobs_space).await == Some(smaller) }).await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    rex.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_checkpoint_that_drops_a_device_ends_its_access_in_every_space() {
    // The person's laptop and phone; the phone writes in a space of the
    // laptop's. The laptop takes the phone off the person's list, then
    // checkpoints the list: the record lists only the laptop, so the phone
    // has no path through the person in any space, for its units before
    // the checkpoint as after it (identity.md, 3.16, "Spaces").
    let peer = spawn_loopback().await.unwrap();
    let laptop = device(1).await;
    let person = laptop.make_person(&[1; 32]).await.unwrap();
    let space = laptop.create_space().await.unwrap();
    laptop.connect(&peer.origin).await.unwrap();
    let note = space.create_document().unwrap();
    append(&note, "Hello").await;
    until(|| async { space.is_durable().await }).await;

    let phone = device(2).await;
    let joining =
        within(
            phone.join_person_via_peer(&peer.origin, person, "Phone", &[2; 32], |_, _| async {
                true
            }),
        )
        .await
        .unwrap();
    within(laptop.admit_device(joining.text(), "Laptop", |_, _| async { true }))
        .await
        .unwrap();
    within(joining.joined()).await.unwrap();
    let phones_space = phone.space(space.id()).await.unwrap();
    reads(&phones_space, &note, "Hello").await;
    let phones_note = phones_space.document(note.id()).await.unwrap();
    append(&phones_note, ", phone").await;
    reads(&space, &note, "Hello, phone").await;
    let id = event_of(&space);
    let unit = last_unit(&phone, &id).await;

    within(laptop.remove_device(phone.id())).await.unwrap();
    let c = within(laptop.propose_list_checkpoint()).await.unwrap();
    // The phone is revoked, so the checkpoint waits for no one.
    until(|| async { laptop.list_checkpoints_waiting().await.is_empty() }).await;
    let _ = c;

    // In every space of the laptop, the phone is no member, and its unit
    // from before the checkpoint has no path through the person. This
    // relies on the space reading the person's list checkpoint.
    let phone_id = phone.engine().device_id();
    for held in laptop.spaces().await {
        let held = event_of(&held);
        let level = laptop
            .engine()
            .read(&held, |replica| replica.level_of(&phone_id))
            .await
            .unwrap();
        assert_eq!(level, None);
    }
    until(|| async { class_of(&laptop, &id, &unit).await == Some("Dropped") }).await;

    laptop.close().await.unwrap();
    phone.close().await.unwrap();
    peer.shutdown().await;
}

/// A wide cut includes offline recovery administrators. Their slots stay
/// in the record and cut while the founder supplies the electorate's vote.
/// A new administrator then enrols after the peer discarded those grants.
async fn wide_checkpoint_truncates_and_enrols(slots: usize) {
    let started = std::time::Instant::now();
    let peer = spawn_loopback().await.unwrap();
    let clock = Arc::new(ManualClock::new(1_000, Some(now())));
    let alice = device_at(1, &clock).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    let mut first_grant = None;
    for start in (1..slots).step_by(32) {
        let changes = (start..slots.min(start + 32))
            .map(|index| {
                let mut seed = [0x91; 32];
                seed[..8].copy_from_slice(&(index as u64).to_le_bytes());
                let keys = frasil_crypto::fixtures::FixtureKeys::from_identity_seed(&seed);
                let mut change = frasil_space::Change::grant_administrator(
                    keys.device_keys(),
                    255,
                    HistoryMode::WithHistory,
                    Via::Code,
                );
                change.capabilities = Some(vec![frasil_space::Capability {
                    name: frasil_space::checkpoint::DORMANT.to_owned(),
                    mode: frasil_space::CapabilityMode::Extends,
                }]);
                change
            })
            .collect();
        let grant = alice.engine().sign_roster(id, changes).await.unwrap();
        first_grant.get_or_insert(grant);
    }
    alice.connect(&peer.origin).await.unwrap();
    until(|| async { space.is_durable().await }).await;
    let checkpoint = within(space.propose_checkpoint()).await.unwrap();
    alice.engine().acknowledge_checkpoint(id).await.unwrap();
    until(|| async { space.is_durable().await }).await;
    let cut = alice
        .engine()
        .events(&id)
        .await
        .into_iter()
        .filter_map(|signed| frasil_events::decode(&signed).ok())
        .find_map(
            |event| match frasil_peers::body::StorageBody::read(event.unverified_body()) {
                Ok(frasil_peers::body::StorageBody::Cut(cut)) => Some(cut),
                _ => None,
            },
        )
        .expect("a stored cut");
    assert_eq!(cut.slots.len(), slots);
    assert_eq!(cut.standing.len(), slots);
    assert_eq!(
        cut.standing
            .iter()
            .filter(|entry| entry.dormant == 0)
            .count(),
        1
    );
    let first_grant = first_grant.unwrap();
    until(|| async {
        peer.advance(frasil_peers::limits::CUT_RETENTION).await;
        clock.advance(frasil_peers::limits::CUT_RETENTION);
        !peer.peer.keeps(&id.0, &first_grant.0)
    })
    .await;
    assert!(peer.peer.holds(&id.0, checkpoint.as_bytes()));

    let bob = device_at(2, &clock).await;
    let joining = within(bob.join_via_peer(&peer.origin, "New device", |_, _| async { true }))
        .await
        .unwrap();
    within(space.admit_administrator(
        joining.text(),
        254,
        HistoryMode::FromNowOn,
        "Founder",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    let joined = within(joining.joined()).await.unwrap();
    until(|| async { in_effect(&joined).await == Some(checkpoint) }).await;
    bob.engine().enrol(&id).await.unwrap();
    until(|| async { joined.is_durable().await }).await;
    let enrolment = bob
        .engine()
        .events(&id)
        .await
        .into_iter()
        .filter_map(|signed| frasil_events::decode(&signed).ok())
        .find(|event| {
            matches!(
                frasil_peers::body::StorageBody::read(event.unverified_body()),
                Ok(frasil_peers::body::StorageBody::Enrol { .. })
            )
        });
    assert!(enrolment.is_some_and(|event| peer.peer.holds(&id.0, &event.id().0)));
    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
    eprintln!(
        "{slots}-slot checkpoint, truncation and enrolment: {:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_256_slot_space_checkpoints_truncates_and_enrols() {
    tokio::time::timeout(
        Duration::from_secs(60),
        wide_checkpoint_truncates_and_enrols(256),
    )
    .await
    .expect("a wide space completes within one minute");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "maximum-size checkpoint and enrolment exercise"]
async fn a_512_slot_space_checkpoints_truncates_and_enrols() {
    wide_checkpoint_truncates_and_enrols(512).await;
}

/// A device whose upload key a peer grants before its read credential
/// offers its own events while the peer lacks the events they rest on.
/// Another member stores those, the peer places the device's events and
/// answers nothing for them; the device's read credential is granted
/// only then. Its events become durable all the same (units.md, 3.13
/// "Durable": offered again until a peer acknowledges them).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edit_a_peer_held_pending_before_it_granted_reading_becomes_durable() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let carol = device(3).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    alice.connect(&peer.origin).await.unwrap();
    until(|| async { space.is_durable().await }).await;

    // Alice writes and grants Carol away from the peer, and hands Carol
    // the space herself.
    space.pause_sync();
    let note = space.create_document().unwrap();
    append(&note, "0").await;
    share(&alice, &space, &carol, Level::Write).await;

    // The peer answers Carol's upload key and not yet her read credential.
    let refusals = frasil_relay::testing::refuse_read_presents(id.0, "busy", usize::MAX);
    carol.connect(&peer.origin).await.unwrap();
    let carols = carol.space(space.id()).await.unwrap();
    reads(&carols, &note, "0").await;
    let carols_note = carols.document(note.id()).await.unwrap();
    append(&carols_note, " c").await;
    let edit = last_unit(&carol, &id).await;
    // The peer holds her edit pending: it lacks what the edit rests on.
    until(|| async { peer.peer.keeps(&id.0, &edit.0) }).await;
    assert!(!peer.peer.holds(&id.0, &edit.0), "pending at the peer");
    assert!(!carols.is_durable().await);

    // Alice's events reach the peer, which places Carol's edit.
    space.resume_sync();
    until(|| async { peer.peer.holds(&id.0, &edit.0) }).await;
    reads(&space, &note, "0 c").await;

    // Carol's read credential is granted.
    refusals.set_remaining(0);
    until(|| async { carols.is_durable().await }).await;

    alice.close().await.unwrap();
    carol.close().await.unwrap();
    peer.shutdown().await;
}
