//! A removal that follows a checkpoint, over a live peer that keeps the
//! checkpoint's record object back (roster.md, 3.18 Handing out keys while
//! an event waits): the administrator that receives them hands out no keys
//! until it can judge the removal, and writes meanwhile.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use frasil::{CheckpointPolicy, Device, Document, Error, Level, Options, Space, Storage, StreamId};
use frasil_conformance::options;
use frasil_events::{EventId, kind};
use frasil_relay::blobs::{BlobError, Blobs, MemoryBlobs};
use frasil_relay::testing::{TestPeer, spawn_with};
use frasil_space::{HistoryMode, MemberRef, Via};
use futures_util::future::BoxFuture;

/// A blob store that can keep objects back, as a peer that answers without
/// them would.
#[derive(Default)]
struct Withholding {
    held: MemoryBlobs,
    back: Mutex<BTreeSet<String>>,
}

impl Blobs for Withholding {
    fn put<'a>(&'a self, key: &'a str, bytes: Vec<u8>) -> BoxFuture<'a, Result<(), BlobError>> {
        self.held.put(key, bytes)
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, BlobError>> {
        let back = self.back.lock().unwrap();
        if back.iter().any(|locator| key.contains(locator.as_str())) {
            return Box::pin(async { Ok(None) });
        }
        drop(back);
        self.held.get(key)
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), BlobError>> {
        self.held.delete(key)
    }
}

async fn peer(blobs: &Arc<Withholding>) -> TestPeer {
    spawn_with(frasil_relay::testing::Options {
        blobs: Some(blobs.clone()),
        ..options()
    })
    .await
    .unwrap()
}

async fn open(key: u8) -> Device {
    let device = Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
        .await
        .unwrap();
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

fn event(space: &Space) -> EventId {
    EventId(*space.id().as_bytes())
}

async fn share(by: &Device, space: &Space, to: &Device, level: Level) {
    let id = event(space);
    let rank = (level == Level::Administer).then_some(255);
    let keys = to.engine().public_keys().clone();
    by.engine()
        .grant_device_at(id, keys, level, rank, HistoryMode::WithHistory, Via::Code)
        .await
        .unwrap();
    to.engine().follow(id).await;
    let events = by.engine().events(&id).await;
    to.engine().ingest(id, events).await.unwrap();
}

async fn add(document: &Document, text: &str) {
    document
        .edit(|doc| {
            let body = doc.get_text("body");
            body.insert(body.len_unicode(), text)
        })
        .await
        .unwrap();
}

async fn text(device: &Device, space: &Space, document: StreamId) -> String {
    let Ok(space) = device.space(space.id()).await else {
        return String::new();
    };
    match space.document(document).await {
        Ok(document) => document.text("body").await.unwrap_or_default(),
        Err(_) => String::new(),
    }
}

async fn until(what: &str, mut holds: impl AsyncFnMut() -> bool) {
    let begin = Instant::now();
    while !holds().await {
        assert!(begin.elapsed() < Duration::from_secs(60), "{what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The record object a checkpoint's cut names, as the store names it.
async fn record(device: &Device, space: &EventId) -> String {
    let events = device.engine().events(space).await;
    let record = events
        .iter()
        .map(|signed| frasil_events::decode(signed).unwrap())
        .filter(|event| event.kind() == kind::STORAGE)
        .find_map(|event| {
            let body = frasil_peers::body::StorageBody::read(event.unverified_body()).ok()?;
            body.cut().map(|cut| cut.record)
        })
        .unwrap();
    record.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn valid(device: &Device, space: &EventId, event: EventId) -> bool {
    device
        .engine()
        .read(space, |replica| {
            replica
                .status(&event)
                .is_some_and(|status| status.is_valid())
        })
        .await
        .unwrap()
}

/// A peer serves a checkpoint and a removal after it, and not the
/// checkpoint's record. The administrator that receives them admits no
/// one and demotes no one meanwhile, and its edits go through. Once the
/// record arrives, a demotion asked for meanwhile goes through at once,
/// and the removed member gets no key and reads nothing written after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_the_peer_keeps_back_holds_back_what_hands_out_keys() {
    let blobs = Arc::new(Withholding::default());
    let peer = peer(&blobs).await;
    let (alice, bob, carol) = (open(1).await, open(2).await, open(3).await);
    let (dave, erin) = (open(4).await, open(5).await);
    let space = alice.create_space().await.unwrap();
    let id = event(&space);
    share(&alice, &space, &bob, Level::Write).await;
    share(&alice, &space, &erin, Level::Write).await;
    share(&alice, &space, &carol, Level::Administer).await;
    for device in [&alice, &bob] {
        device.connect(&peer.origin).await.unwrap();
    }
    let document = space.create_document().unwrap();
    add(&document, "start ").await;
    space.propose_checkpoint().await.unwrap();
    let member = MemberRef::device(bob.engine().device_id());
    let removal = alice.engine().remove(id, member).await.unwrap();
    space.flush().await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let name = record(&alice, &id).await;
    blobs.back.lock().unwrap().insert(name);

    carol.connect(&peer.origin).await.unwrap();
    until("Carol holds the removal", async || {
        carol
            .engine()
            .read(&id, |replica| replica.status(&removal).is_some())
            .await
            .unwrap()
    })
    .await;
    assert!(!valid(&carol, &id, removal).await);
    let at_carol = carol.space(space.id()).await.unwrap();
    let keys = dave.engine().public_keys().clone();
    let admit = async || {
        let history = HistoryMode::FromNowOn;
        let keys = keys.clone();
        carol
            .engine()
            .grant_device(id, keys, Level::Write, history, Via::Code)
            .await
    };
    assert!(matches!(admit().await, Err(Error::SyncBeforeWriting)));
    // Through the space, a change waits a few seconds for the record, then
    // is refused.
    let asked = Instant::now();
    let refused = at_carol.set_level(erin.id(), Level::Read).await;
    assert!(
        matches!(refused, Err(Error::SyncBeforeWriting)),
        "{refused:?}"
    );
    assert!(asked.elapsed() >= Duration::from_secs(4));
    assert!(at_carol.is_write_ready().await);
    let written = at_carol.document(document.id()).await.unwrap();
    add(&written, "meanwhile ").await;
    assert!(!valid(&carol, &id, removal).await);

    // The record arrives, here from a member, while a change waits for it:
    // the change goes through without being asked again, and without
    // waiting out its few seconds.
    let asked = Instant::now();
    let demoting = {
        let at_carol = at_carol.clone();
        let erin = erin.id();
        tokio::spawn(async move { at_carol.set_level(erin, Level::Read).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    for locator in carol.engine().missing_objects(&id).await {
        if let Some(object) = alice.engine().stored_object(&id, &locator).await {
            carol
                .engine()
                .receive_object(id, &locator, &object)
                .await
                .unwrap();
        }
    }
    demoting.await.unwrap().unwrap();
    assert!(asked.elapsed() < Duration::from_secs(4));
    assert!(valid(&carol, &id, removal).await);
    blobs.back.lock().unwrap().clear();
    let admission = admit().await.unwrap();
    add(&written, "SECRET ").await;
    at_carol.flush().await.unwrap();
    let events = carol.engine().events(&id).await;
    bob.engine().ingest(id, events).await.unwrap();
    let holds = bob
        .engine()
        .read(&id, |replica| replica.secrets_held(&admission))
        .await
        .unwrap();
    assert!(!holds);
    assert!(!text(&bob, &space, document.id()).await.contains("SECRET"));
    until("Alice reads both lines", async || {
        let read = text(&alice, &space, document.id()).await;
        read.contains("meanwhile") && read.contains("SECRET")
    })
    .await;

    // With everything held, a change goes through at once.
    let asked = Instant::now();
    at_carol.set_level(erin.id(), Level::Write).await.unwrap();
    assert!(asked.elapsed() < Duration::from_secs(2));
    peer.shutdown().await;
}

/// In a space without a checkpoint, and in one whose checkpoint's record
/// every device holds, a change of members waits for nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_changes_of_members_wait_for_nothing() {
    let peer = peer(&Arc::default()).await;
    let (alice, bob, carol) = (open(1).await, open(2).await, open(3).await);
    let space = alice.create_space().await.unwrap();
    let id = event(&space);
    share(&alice, &space, &bob, Level::Write).await;
    share(&alice, &space, &carol, Level::Administer).await;
    for device in [&alice, &bob, &carol] {
        device.connect(&peer.origin).await.unwrap();
    }
    let at_carol = carol.space(space.id()).await.unwrap();
    for level in [Level::Read, Level::Write] {
        let asked = Instant::now();
        at_carol.set_level(bob.id(), level).await.unwrap();
        assert!(asked.elapsed() < Duration::from_secs(2));
        at_carol.flush().await.unwrap();
    }

    let checkpoint = space.propose_checkpoint().await.unwrap();
    space.flush().await.unwrap();
    until("Carol holds the checkpoint and its record", async || {
        carol
            .engine()
            .read(&id, |replica| {
                replica
                    .status(&EventId(*checkpoint.as_bytes()))
                    .is_some_and(|status| status.is_valid())
            })
            .await
            .unwrap()
    })
    .await;
    for level in [Level::Read, Level::Write] {
        let asked = Instant::now();
        at_carol.set_level(bob.id(), level).await.unwrap();
        assert!(asked.elapsed() < Duration::from_secs(2));
        at_carol.flush().await.unwrap();
    }
    peer.shutdown().await;
}

/// A member's signing keys, as a device that asks for a welcome holds them.
fn member_keys(
    seed: u8,
) -> (
    frasil_crypto::schemes::Signer,
    frasil_crypto::device::DeviceKeys,
) {
    let xwing = frasil_crypto::wrap::xwing_public(&[seed; 32]);
    let signer =
        frasil_crypto::schemes::Signer::from_seeds(&[seed; 32], &[seed + 1; 32], Some(&xwing));
    let keys = frasil_crypto::device::DeviceKeys {
        ed: *signer.identity_key(),
        keys: frasil_crypto::device::HybridKeys::new(signer.mldsa_public(), Some(&xwing)).unwrap(),
    };
    (signer, keys)
}

/// How many deliveries the space's key events carry.
async fn deliveries(device: &Device, space: EventId) -> usize {
    device
        .engine()
        .events(&space)
        .await
        .iter()
        .filter_map(|signed| {
            let event = frasil_events::decode(signed).ok()?;
            let visible = frasil_keys::body::VisiblePart::read(
                event.unverified_body(),
                event.author(),
                event.seq(),
            )
            .ok()?;
            Some(visible.deliveries.len())
        })
        .sum()
}

/// A member's welcome request reaches an administrator held back by a
/// removal it cannot judge: it is not answered then, and it is not lost.
/// Once the record arrives, the next collection of the mailbox answers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_welcome_request_that_arrives_while_held_back_is_answered_after() {
    let blobs = Arc::new(Withholding::default());
    let peer = peer(&blobs).await;
    let (alice, bob, carol) = (open(1).await, open(2).await, open(3).await);
    let space = alice.create_space().await.unwrap();
    let id = event(&space);
    share(&alice, &space, &bob, Level::Write).await;
    share(&alice, &space, &carol, Level::Administer).await;
    let (member, keys) = member_keys(71);
    alice
        .engine()
        .grant_device(
            id,
            keys.clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice.connect(&peer.origin).await.unwrap();
    space.propose_checkpoint().await.unwrap();
    let removal = alice
        .engine()
        .remove(id, MemberRef::device(bob.engine().device_id()))
        .await
        .unwrap();
    space.flush().await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let name = record(&alice, &id).await;
    blobs.back.lock().unwrap().insert(name);

    carol.connect(&peer.origin).await.unwrap();
    until("Carol holds the removal", async || {
        carol
            .engine()
            .read(&id, |replica| replica.status(&removal).is_some())
            .await
            .unwrap()
    })
    .await;
    assert!(!carol.engine().may_sign(&id).await);
    let before = deliveries(&carol, id).await;
    let request = frasil_admission::welcome_request::WelcomeRequest {
        space: id.0,
        device: keys.device_id(),
        request: [1; 16],
    };
    let item = frasil_transport::mailbox::seal_item_with(
        "frasil/welcome-request",
        &request.sign(&member),
        carol.engine().public_keys(),
        &[1; 64],
    )
    .unwrap();
    carol
        .deposit_item(&peer.origin, carol.id(), item)
        .await
        .unwrap();
    carol.mailbox_upkeep().await;
    carol.mailbox_upkeep().await;
    assert_eq!(deliveries(&carol, id).await, before, "not while held back");

    for locator in carol.engine().missing_objects(&id).await {
        if let Some(object) = alice.engine().stored_object(&id, &locator).await {
            carol
                .engine()
                .receive_object(id, &locator, &object)
                .await
                .unwrap();
        }
    }
    assert!(valid(&carol, &id, removal).await);
    carol.mailbox_upkeep().await;
    until("Carol answers the request", async || {
        deliveries(&carol, id).await > before
    })
    .await;
    peer.shutdown().await;
}
