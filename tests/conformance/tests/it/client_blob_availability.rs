//! `Blobs::availability` through a peer on loopback: two devices of a
//! space, and why a blob's bytes are or are not readable on the second
//! now. Every wait has a deadline.

use crate::provider;

use frasil::{Availability, BlobId, Blobs, Device, Level, Options, Peer, Read, Space, Storage};
use frasil_conformance::spawn_loopback;
use frasil_relay::blobs::{BlobError, Blobs as PeerBlobs, MemoryBlobs};
use frasil_relay::testing::{TestPeer, spawn_with};
use futures_util::future::BoxFuture;
use provider::{DirProvider, temp_dir};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

/// Waits until a blob's availability is `wanted`.
async fn until_availability(files: &Blobs, id: BlobId, wanted: Availability) {
    within(async {
        loop {
            if files.availability(id).await.unwrap() == wanted {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
}

async fn device(key: u8, options: Options) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], options.loopback())
        .await
        .expect("a device")
}

/// Alice's space, with a blob stream, and Bob admitted to it; both
/// connected to `peer`.
struct Two {
    alice: Device,
    space: Space,
    files: Blobs,
    bob: Device,
    bobs_space: Space,
    bobs_peer: Peer,
}

async fn two(peer: &TestPeer, alice: Device) -> Two {
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let files = space.create_blobs().unwrap();
    let bob = device(2, Options::new()).await;
    let joining = within(bob.join_via_peer(&peer.origin, "Bob", |_, _| async { true }))
        .await
        .unwrap();
    within(space.admit(joining.text(), Level::Write, "Alice", |_, _| async { true }))
        .await
        .unwrap();
    let bobs_space = within(joining.joined()).await.unwrap();
    let bobs_peer = bob.connect(&peer.origin).await.unwrap();
    Two {
        alice,
        space,
        files,
        bob,
        bobs_space,
        bobs_peer,
    }
}

/// Bob's handle on the stream, once it lists `id`.
async fn listed(bobs_space: &Space, files: &Blobs, id: BlobId) -> Blobs {
    within(async {
        loop {
            if let Ok(blobs) = bobs_space.blobs(files.id()).await
                && blobs
                    .list()
                    .await
                    .is_ok_and(|list| list.iter().any(|blob| blob.id == id))
            {
                break blobs;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
}

/// A blob the peer holds: reachable while the peer is connected, no source
/// with nothing connected, where a read fails as the answer says, and here
/// once a read fetched it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blob_is_reachable_then_has_no_source_then_is_here() {
    let peer = spawn_loopback().await.unwrap();
    let two = two(&peer, device(1, Options::new()).await).await;
    let id = two.files.put(Some("note"), b"at the peer").await.unwrap();
    assert_eq!(
        two.files.availability(id).await.unwrap(),
        Availability::Here,
        "the author's device holds it"
    );
    let bobs_files = listed(&two.bobs_space, &two.files, id).await;
    assert_eq!(
        bobs_files.availability(id).await.unwrap(),
        Availability::Reachable
    );

    // Nothing connected: a read gets nothing, as the answer said.
    two.bobs_peer.close();
    until_availability(&bobs_files, id, Availability::NoSource).await;
    assert_eq!(
        within(bobs_files.get(id, &Read::new())).await.unwrap(),
        None
    );
    assert_eq!(
        bobs_files.availability(id).await.unwrap(),
        Availability::NoSource
    );

    // Connected again, a read fetches it.
    two.bob.connect(&peer.origin).await.unwrap();
    until_availability(&bobs_files, id, Availability::Reachable).await;
    let read = within(bobs_files.get(id, &Read::new())).await.unwrap();
    assert_eq!(read.as_deref(), Some(&b"at the peer"[..]));
    assert_eq!(
        bobs_files.availability(id).await.unwrap(),
        Availability::Here
    );
    drop(two.alice);
    drop(two.space);
}

/// A blob whose unit reached the peer without its bytes: Alice's file was
/// saved over before the peer took them. Once Bob asked, the peer he is
/// connected to does not serve it; connected again, he has not asked yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blob_the_peer_never_received_is_not_at_sources_until_a_source_connects() {
    let peer = spawn_loopback().await.unwrap();
    let provider = DirProvider::new(temp_dir("availability-never-received"));
    let alice = device(1, Options::new().object_provider(provider.clone())).await;
    let two = two(&peer, alice).await;
    two.space.hold_objects(provider.clone()).await.unwrap();

    // Put while the space does not sync with the peer, and saved over
    // before it does.
    two.space.pause_sync();
    let token = provider.write("draft.bin", b"the first draft");
    let id = two.files.put_from("draft", &token).await.unwrap();
    provider.write("draft.bin", b"saved over before it left");
    two.space.resume_sync();

    let bobs_files = listed(&two.bobs_space, &two.files, id).await;
    assert!(
        !peer.peer.holds_object(
            two.space.id().as_bytes(),
            &two.files.info(id).await.unwrap().object
        ),
        "the peer never received the bytes"
    );
    assert_eq!(
        bobs_files.availability(id).await.unwrap(),
        Availability::Reachable,
        "nothing asked yet"
    );

    // A read asks: the peer answers that it does not hold the blob.
    let asked = async {
        let _ = bobs_files.get(id, &Read::new()).await;
    };
    let lacked = until_availability(&bobs_files, id, Availability::NotAtSources);
    tokio::select! {
        () = lacked => {}
        () = asked => until_availability(&bobs_files, id, Availability::NotAtSources).await,
    }

    // Nothing connected, then a source connects: it has not been asked.
    two.bobs_peer.close();
    until_availability(&bobs_files, id, Availability::NoSource).await;
    two.bob.connect(&peer.origin).await.unwrap();
    until_availability(&bobs_files, id, Availability::Reachable).await;
    drop(two.alice);
}

/// The peer's piece store, which gives no piece while `withheld` is set:
/// the peer then answers that it does not hold an object it was given.
#[derive(Default)]
struct Withholding {
    inner: MemoryBlobs,
    withheld: AtomicBool,
}

impl PeerBlobs for Withholding {
    fn put<'a>(&'a self, key: &'a str, bytes: Vec<u8>) -> BoxFuture<'a, Result<(), BlobError>> {
        self.inner.put(key, bytes)
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, BlobError>> {
        if self.withheld.load(SeqCst) {
            return Box::pin(async { Ok(None) });
        }
        self.inner.get(key)
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), BlobError>> {
        self.inner.delete(key)
    }
}

/// A blob the peer did not serve when Bob asked, and serves afterwards:
/// nothing tells Bob's device, so the answer stays what the peer said
/// last, and a read is what asks again and fetches the blob.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blob_the_peer_serves_later_is_not_at_sources_until_a_read_asks_again() {
    let pieces = Arc::new(Withholding::default());
    let peer = spawn_with(frasil_relay::testing::Options {
        blobs: Some(pieces.clone()),
        iroh: false,
        ..frasil_conformance::options()
    })
    .await
    .unwrap();
    let two = two(&peer, device(1, Options::new()).await).await;
    let bytes = vec![7; 1 << 20];
    let id = two.files.put(Some("photo"), &bytes).await.unwrap();
    let object = two.files.info(id).await.unwrap().object;
    let bobs_files = listed(&two.bobs_space, &two.files, id).await;
    within(async {
        while !peer.peer.holds_object(two.space.id().as_bytes(), &object) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    // The peer does not serve it while Bob's read asks; the read is given
    // up once the answer says so.
    pieces.withheld.store(true, SeqCst);
    {
        let asked = async {
            let _ = bobs_files.get(id, &Read::new()).await;
        };
        let lacked = until_availability(&bobs_files, id, Availability::NotAtSources);
        tokio::select! {
            () = lacked => {}
            () = asked => until_availability(&bobs_files, id, Availability::NotAtSources).await,
        }
    }

    // The peer serves it again: the answer is still what it said last.
    pieces.withheld.store(false, SeqCst);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        bobs_files.availability(id).await.unwrap(),
        Availability::NotAtSources,
        "nothing asked since"
    );
    let read = within(bobs_files.get(id, &Read::new())).await.unwrap();
    assert_eq!(read.as_deref(), Some(&bytes[..]));
    assert_eq!(
        bobs_files.availability(id).await.unwrap(),
        Availability::Here
    );
    drop(two.alice);
    drop(two.space);
}
