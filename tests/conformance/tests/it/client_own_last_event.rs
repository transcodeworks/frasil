//! A device whose store no longer holds its own last unit, as a client
//! that collected it before keeping it left the store (units.md, 3.7
//! Collecting, "A device's own last event"): opened again, it asks the
//! peer for that unit by ID while the peer still holds it, holds it again,
//! and writes on, and its edit shows at once. Every wait has a deadline,
//! and nothing leaves the host.

use frasil::advanced::Engine;
use frasil::advanced::platform::ManualClock;
use frasil::{CheckpointPolicy, Device, Error, Options, Storage};
use frasil_conformance::spawn_loopback;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::stream::Opening;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const DAY: u64 = 86_400;

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), future)
        .await
        .expect("within the deadline")
}

async fn until<F, Fut>(mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    within(async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
}

fn directory(name: &str) -> PathBuf {
    let at = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("own-last-event")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).unwrap();
    at
}

fn wall() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn open(storage: Storage, key: u8, clock: &Arc<ManualClock>) -> Device {
    Device::open_with(
        storage,
        &[key; 32],
        Options::new()
            .loopback()
            .clock(clock.clone())
            .checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false)),
    )
    .await
    .unwrap()
}

async fn text(engine: &Engine, space: EventId, doc: &Opening) -> String {
    engine
        .document(&space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_default()
}

async fn append(
    engine: &Engine,
    space: EventId,
    doc: &Opening,
    word: &str,
) -> frasil::Result<EventId> {
    engine
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), word).unwrap();
        })
        .await
}

async fn holds(engine: &Engine, space: EventId, id: EventId) -> bool {
    engine
        .read(&space, |r| r.log().is_some_and(|log| log.contains(id)))
        .await
        .unwrap()
}

async fn wanted(engine: &Engine, space: EventId) -> Vec<EventId> {
    engine.read(&space, |r| r.wanted()).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_lost_its_last_unit_heals_from_the_peer() {
    let peer = spawn_loopback().await.unwrap();
    let clock = Arc::new(ManualClock::new(1_000, Some(wall())));
    let at_bob = directory("bob");
    let alice = open(Storage::Memory, 1, &clock).await;
    let bob = open(Storage::Directory(at_bob.clone()), 2, &clock).await;
    let (a, b) = (alice.engine(), bob.engine());
    let space = a.create_space().await.unwrap();
    a.grant_device(
        space,
        b.public_keys().clone(),
        Level::Write,
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .unwrap();
    // Carol, a member who stays away, acknowledges nothing: the snapshot
    // is not stable at the peer, which keeps its cover until its own
    // timeout whenever it sweeps (peers.md, "Collection").
    let carol = open(Storage::Memory, 3, &clock).await;
    a.grant_device(
        space,
        carol.engine().public_keys().clone(),
        Level::Write,
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .unwrap();
    carol.close().await.unwrap();
    b.follow(space).await;
    b.ingest(space, a.events(&space).await).await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    bob.connect(&peer.origin).await.unwrap();

    // Bob writes one unit, which only Alice's next names; her snapshot
    // covers both, so no stub stands for it.
    let doc = a.new_document().unwrap();
    append(a, space, &doc, "Draft").await.unwrap();
    until(|| async { text(b, space, &doc).await == "Draft" }).await;
    let last = append(b, space, &doc, " two").await.unwrap();
    until(|| async { text(a, space, &doc).await == "Draft two" }).await;

    append(a, space, &doc, "!").await.unwrap();
    a.compact(space, doc.stream()).await.unwrap();
    append(a, space, &doc, "?").await.unwrap();
    until(|| async { text(b, space, &doc).await == "Draft two!?" }).await;

    for engine in [a, b] {
        until(|| async { engine.outbox(&space).await.is_empty() }).await;
    }

    // Bob collects his last unit as a client without the rule that keeps
    // it did, once he holds the snapshot's object, and is opened again
    // from that store, with Alice away.
    until(|| async { b.missing_objects(&space).await.is_empty() }).await;
    b.collect_own_last_event(true);
    clock.advance(8 * DAY);
    let gone = b.collect(space).await.unwrap();
    assert!(gone.contains(&last), "Bob collected his last unit");

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    drop(bob);
    let bob = open(Storage::Directory(at_bob.clone()), 2, &clock).await;
    let b = bob.engine();
    assert!(!holds(b, space, last).await);
    assert!(wanted(b, space).await.contains(&last), "Bob asks for it");
    assert!(peer.peer.holds(&space.0, &last.0), "the peer holds it");

    // The peer serves it, and Bob writes on once he synced, as a device
    // whose store lacks the mark of its last commit does (at-rest.md,
    // "After a restore").
    bob.connect(&peer.origin).await.unwrap();
    until(|| async { holds(b, space, last).await }).await;
    assert!(!wanted(b, space).await.contains(&last), "asked no more");
    let written = within(async {
        loop {
            match append(b, space, &doc, "#").await {
                Err(Error::SyncBeforeWriting) => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                written => break written,
            }
        }
    })
    .await;
    assert!(written.is_ok(), "Bob writes: {written:?}");
    assert_eq!(text(b, space, &doc).await, "Draft two!?#");
    bob.close().await.unwrap();
    peer.shutdown().await;
}
