//! A checkpoint's record object at a peer that stored the checkpoint's cut
//! without it (roster.md, "The record object"; peers.md, 3.8 Objects): the
//! author uploads the record of each of its own checkpoints that waits for
//! votes to each peer not seen to hold it, whether or not the cut was
//! acknowledged; a member that held the checkpoint sealed fetches the
//! record from the peer, votes, and the checkpoint takes effect. A record
//! goes at once on a new connection, and again on the same one only after
//! a wait that doubles with each upload, on the author's timeline. Every
//! wait has a deadline, and nothing leaves the host.
//!
//! The author starts with [`Engine::store_cuts_without_records`] on, which
//! stores its cut at the peer before, and without, the record.
//!
//! [`Engine::store_cuts_without_records`]: frasil::advanced::Engine::store_cuts_without_records

use frasil::advanced::platform::ManualClock;
use frasil::{CheckpointId, CheckpointPolicy, Device, Level, Options, Space, Storage};
use frasil_conformance::options;
use frasil_events::{EventId, kind};
use frasil_relay::blobs::{BlobError, Blobs, MemoryBlobs};
use frasil_relay::testing::{TestPeer, spawn_with};
use frasil_space::{HistoryMode, Via};
use futures_util::future::BoxFuture;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The longest one wait polls its condition.
const DEADLINE: Duration = Duration::from_secs(90);

/// Long enough for two passes of a device's upkeep, which runs every
/// `rotation_step` (2 seconds).
const PASSES: Duration = Duration::from_secs(5);

/// Runs `future` within the deadline; `what` names it when it does not.
async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("{what}: not within the deadline"))
}

/// Waits until `check` holds, polling; `what` names the condition.
async fn until<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    within(what, async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
}

/// The peer's object pieces in memory, counting each store of a piece by
/// the object's locator, and refusing those of the locators it is told to
/// refuse, as a busy object store does.
#[derive(Default)]
struct Pieces {
    held: MemoryBlobs,
    puts: Mutex<BTreeMap<String, usize>>,
    refused: Mutex<BTreeSet<String>>,
}

impl Pieces {
    /// The locator part of a piece's key: `space/locator/index`, in hex.
    fn locator_of(key: &str) -> String {
        key.split('/').nth(1).unwrap_or_default().to_owned()
    }

    /// How many times a piece of the object was stored or refused.
    fn puts(&self, locator: &[u8; 64]) -> usize {
        self.puts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&hex(locator))
            .copied()
            .unwrap_or(0)
    }

    /// Refuses the object's pieces, or stops refusing them.
    fn refuse(&self, locator: &[u8; 64], refuse: bool) {
        let mut refused = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
        if refuse {
            refused.insert(hex(locator));
        } else {
            refused.remove(&hex(locator));
        }
    }
}

impl Blobs for Pieces {
    fn put<'a>(&'a self, key: &'a str, bytes: Vec<u8>) -> BoxFuture<'a, Result<(), BlobError>> {
        let locator = Self::locator_of(key);
        *self
            .puts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(locator.clone())
            .or_default() += 1;
        if self
            .refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&locator)
        {
            return Box::pin(async { Err(BlobError("refused for the test".into())) });
        }
        self.held.put(key, bytes)
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, BlobError>> {
        self.held.get(key)
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), BlobError>> {
        self.held.delete(key)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A test peer whose object pieces are `pieces`.
async fn peer_with(pieces: &Arc<Pieces>) -> TestPeer {
    spawn_with(frasil_relay::testing::Options {
        blobs: Some(pieces.clone()),
        ..options()
    })
    .await
    .expect("a peer")
}

/// A device whose checkpoint policy is manual and keeps everything, given
/// at open so that a device opened again does not forget under the default
/// policy first; its upkeep still votes.
async fn open(key: u8, storage: Storage) -> Device {
    Device::open_with(
        storage,
        &[key; 32],
        Options::new()
            .loopback()
            .checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false)),
    )
    .await
    .expect("a device")
}

/// [`open`], on a clock moved by hand: its timeline moves only by
/// [`move_on`].
async fn open_at(key: u8, clock: &Arc<ManualClock>) -> Device {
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

/// A clock for [`open_at`]: its wall clock is the system's.
fn manual_clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_000, Some(now())))
}

/// Moves the timeline of a device on `clock` on by `seconds`; its wall
/// clock stays the system's.
fn move_on(clock: &ManualClock, seconds: u64) {
    clock.advance(seconds);
    clock.set_wall(Some(now()));
}

/// Waits through passes of Alice's upkeep, her timeline still, and checks
/// that the peer was asked to store the record `count` times all along.
async fn uploads_stay(pieces: &Pieces, record: &[u8; 64], count: usize, what: &str) {
    tokio::time::sleep(PASSES).await;
    assert_eq!(pieces.puts(record), count, "{what}");
}

/// The one connection of Alice's to the peer, which has not connected
/// again.
fn one_connection(alice: &Device) {
    let peers = alice.peers();
    assert_eq!(peers.len(), 1);
    let status = peers[0].status();
    assert!(status.closed.is_none(), "{status:?}");
    assert_eq!(status.reconnects, 0, "{status:?}");
}

/// A fresh directory for a device's store.
fn temp_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "conformance-checkpoint-records-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A space's ID as the engine names it.
fn event_of(space: &Space) -> EventId {
    EventId(*space.id().as_bytes())
}

/// `by` grants `to` administer "with history" and hands `to` every event
/// it holds of the space, so that `to` holds the space before it connects.
async fn share(by: &Device, space: &Space, to: &Device) {
    let id = event_of(space);
    by.engine()
        .grant_device_at(
            id,
            to.engine().public_keys().clone(),
            Level::Administer,
            Some(255),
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
}

/// The record object the device's skeleton cut of the space names.
async fn record_of(device: &Device, space: &EventId) -> [u8; 64] {
    device
        .engine()
        .events(space)
        .await
        .iter()
        .filter_map(|signed| frasil_events::decode(signed).ok())
        .filter(|event| event.kind() == kind::STORAGE)
        .find_map(|event| {
            frasil_peers::body::StorageBody::read(event.unverified_body())
                .ok()?
                .cut()
                .map(|cut| cut.record)
        })
        .expect("a cut")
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

/// The checkpoint in effect at a device's replica of the space.
async fn in_effect(space: &Space) -> Option<CheckpointId> {
    space.checkpoints().await.ok()?.in_effect
}

/// Alice, administering with Bob, who enrolled, proposes a checkpoint and
/// stores its cut at the peer without its record: the peer acknowledges the cut, holds no
/// piece of the record, and Bob, connected to the peer alone, holds the
/// checkpoint sealed. Returns the checkpoint and its record's locator.
async fn stuck(
    peer: &TestPeer,
    pieces: &Pieces,
    alice: &Device,
    space: &Space,
    bob: &Device,
) -> (CheckpointId, [u8; 64]) {
    let id = event_of(space);
    share(alice, space, bob).await;
    // Bob enrols his pseudonym, and Alice holds the enrolment, before the
    // checkpoint: it is in the checkpoint's past, not concurrent with it.
    bob.engine().enrol(&id).await.expect("an enrolment");
    alice
        .engine()
        .ingest(id, bob.engine().events(&id).await)
        .await
        .expect("ingested");
    alice.engine().store_cuts_without_records(true);
    alice.connect(&peer.origin).await.unwrap();
    bob.connect(&peer.origin).await.unwrap();
    let c = within("the proposal", space.propose_checkpoint())
        .await
        .unwrap();
    let record = record_of(alice, &id).await;
    // The cut is acknowledged, and the record never went.
    until("the cut acknowledged", || async {
        space.is_durable().await
    })
    .await;
    let event = EventId(*c.as_bytes());
    until("Bob holds the checkpoint sealed", || async {
        class_of(bob, &id, &event).await == Some("Sealed")
    })
    .await;
    assert_eq!(pieces.puts(&record), 0, "no piece of the record was stored");
    let status = space.checkpoints().await.unwrap();
    assert_eq!(status.in_effect, None);
    assert_eq!(status.pending.len(), 1, "it waits for Bob");
    (c, record)
}

/// Waits until Bob holds the checkpoint valid and it is in effect at both:
/// Bob fetches the record from the peer once the peer holds it, at a sync
/// step, which Alice's next edits bring, and votes by his upkeep.
async fn follows(alice: &Space, bob: &Device, c: CheckpointId) {
    let note = alice.create_document().unwrap();
    let bobs_space = bob.space(alice.id()).await.unwrap();
    let mut edits = 0u32;
    within("the checkpoint in effect at both", async {
        loop {
            edits += 1;
            note.edit(|doc| {
                let body = doc.get_text("body");
                body.insert(body.len_unicode(), ".")
            })
            .await
            .expect("an edit");
            tokio::time::sleep(Duration::from_millis(500)).await;
            if in_effect(&bobs_space).await == Some(c) && in_effect(alice).await == Some(c) {
                return;
            }
        }
    })
    .await;
    // Alice's edits after the checkpoint reach Bob now.
    let text = ".".repeat(edits as usize);
    until("Bob reads Alice's edits", || async {
        match bobs_space.document(note.id()).await {
            Ok(found) => found.text("body").await.is_ok_and(|body| body == text),
            Err(_) => false,
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_the_peer_lacks_after_its_cut_is_acknowledged_reaches_it_and_the_checkpoint_takes_effect()
 {
    let pieces = Arc::new(Pieces::default());
    let peer = peer_with(&pieces).await;
    let alice = open(1, Storage::Memory).await;
    let bob = open(2, Storage::Memory).await;
    let space = alice.create_space().await.unwrap();
    let (c, record) = stuck(&peer, &pieces, &alice, &space, &bob).await;

    // Alice's device uploads records again: the record reaches the peer,
    // though no skeleton event of hers waits.
    alice.engine().store_cuts_without_records(false);
    follows(&space, &bob, c).await;
    assert!(pieces.puts(&record) > 0);
    let status = space.checkpoints().await.unwrap();
    assert!(status.pending.is_empty());
    assert_eq!(status.epoch, 1);

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_the_peer_lacks_reaches_it_after_its_author_opens_again() {
    let pieces = Arc::new(Pieces::default());
    let peer = peer_with(&pieces).await;
    let dir = temp_dir("reopened");
    let alice = open(1, Storage::Directory(dir.clone())).await;
    let bob = open(2, Storage::Memory).await;
    let space = alice.create_space().await.unwrap();
    let space_id = space.id();
    let (c, record) = stuck(&peer, &pieces, &alice, &space, &bob).await;
    alice.close().await.unwrap();
    drop(space);
    drop(alice);

    // Opened again from its store, Alice's device uploads the record of
    // the checkpoint of hers that waits.
    let alice = open(1, Storage::Directory(dir.clone())).await;
    alice.connect(&peer.origin).await.unwrap();
    let space = alice.space(space_id).await.unwrap();
    follows(&space, &bob, c).await;
    assert!(pieces.puts(&record) > 0);

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_record_goes_again_on_its_connection_after_a_wait_that_doubles() {
    let pieces = Arc::new(Pieces::default());
    let peer = peer_with(&pieces).await;
    let clock = manual_clock();
    let alice = open_at(1, &clock).await;
    let bob = open(2, Storage::Memory).await;
    let space = alice.create_space().await.unwrap();
    let (_, record) = stuck(&peer, &pieces, &alice, &space, &bob).await;

    // The peer refuses the record. Alice's device uploads it at once, and
    // not again at its next upkeep passes while her timeline stands
    // still.
    pieces.refuse(&record, true);
    alice.engine().store_cuts_without_records(false);
    until("an upload of the record", || async {
        pieces.puts(&record) > 0
    })
    .await;
    uploads_stay(&pieces, &record, 1, "one upload while the timeline stands").await;

    // Then again a minute after on the same connection, two minutes after
    // that, then four: never before.
    let mut count = 1;
    for wait in [60, 120, 240] {
        move_on(&clock, wait - 1);
        uploads_stay(&pieces, &record, count, "no upload before the wait ends").await;
        move_on(&clock, 1);
        count += 1;
        until("the upload after the wait", || async {
            pieces.puts(&record) >= count
        })
        .await;
        uploads_stay(&pieces, &record, count, "one upload once the wait ends").await;
    }
    one_connection(&alice);
    let status = space.checkpoints().await.unwrap();
    assert_eq!(status.in_effect, None, "Bob still lacks the record");

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_refused_once_reaches_the_peer_on_the_same_connection_and_the_checkpoint_takes_effect()
 {
    let pieces = Arc::new(Pieces::default());
    let peer = peer_with(&pieces).await;
    let clock = manual_clock();
    let alice = open_at(1, &clock).await;
    let bob = open(2, Storage::Memory).await;
    let space = alice.create_space().await.unwrap();
    let (c, record) = stuck(&peer, &pieces, &alice, &space, &bob).await;

    // The peer refuses the record's first upload, as a busy store does,
    // then takes it again.
    pieces.refuse(&record, true);
    alice.engine().store_cuts_without_records(false);
    until("an upload of the record", || async {
        pieces.puts(&record) > 0
    })
    .await;
    pieces.refuse(&record, false);

    // A minute later, on the same connection, the record goes again and
    // the peer takes it.
    move_on(&clock, 60);
    follows(&space, &bob, c).await;
    assert_eq!(pieces.puts(&record), 2);
    one_connection(&alice);

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_connection_uploads_a_refused_record_at_once() {
    let pieces = Arc::new(Pieces::default());
    let peer = peer_with(&pieces).await;
    let clock = manual_clock();
    let alice = open_at(1, &clock).await;
    let bob = open(2, Storage::Memory).await;
    let space = alice.create_space().await.unwrap();
    let (c, record) = stuck(&peer, &pieces, &alice, &space, &bob).await;

    pieces.refuse(&record, true);
    alice.engine().store_cuts_without_records(false);
    until("an upload of the record", || async {
        pieces.puts(&record) > 0
    })
    .await;
    uploads_stay(&pieces, &record, 1, "one upload while the timeline stands").await;

    // On its next connection the device uploads it at once, Alice's
    // timeline still, and the peer takes it.
    pieces.refuse(&record, false);
    for connected in alice.peers() {
        connected.close();
    }
    alice.connect(&peer.origin).await.unwrap();
    follows(&space, &bob, c).await;
    assert_eq!(pieces.puts(&record), 2);

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}
