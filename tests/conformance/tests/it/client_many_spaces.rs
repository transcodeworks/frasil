//! A device with many spaces on one connection to a peer at its default
//! rates (peers.md, 3.20 Quotas and rates): the first present of each
//! credential the peer grants counts toward no rate of refusals, and a
//! create leaves nothing on that count, so every space is presented,
//! created and stored at once, at a single peer and through a cluster
//! node. The peer's clock stands still, so no minute passes here unless a
//! test advances it.

use frasil::{Device, Options, Space, Storage};
use frasil_conformance::spawn_loopback;
use std::future::Future;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(60);

async fn memory(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
        .await
        .unwrap()
}

/// Waits until `done`, for at most [`DEADLINE`].
async fn until<F: Future<Output = bool>>(what: &str, mut done: impl FnMut() -> F) {
    let start = Instant::now();
    while !done().await {
        assert!(start.elapsed() < DEADLINE, "never: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn durable(spaces: &[Space]) -> usize {
    let mut durable = 0;
    for space in spaces {
        durable += usize::from(space.is_durable().await);
    }
    durable
}

/// Forty spaces created at once, four presents each, two of them refused
/// `no_library`: each is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forty_spaces_created_at_once_are_stored() {
    let peer = spawn_loopback().await.unwrap();
    let alice = memory(1).await;
    let link = alice.connect(&peer.origin).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..40 {
        spaces.push(alice.create_space().await.unwrap());
    }
    until("every space stored", || async {
        durable(&spaces).await == spaces.len()
    })
    .await;
    let status = link.status();
    assert!(status.refused.is_empty(), "{status:?}");
    assert_eq!(status.spaces.len(), 40);
    alice.close().await.unwrap();
    peer.shutdown().await;
}

/// A device whose forty spaces the peer hosts, eighty presents, connects
/// them all at once, at every start: none is left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forty_hosted_spaces_connect_at_once() {
    let peer = spawn_loopback().await.unwrap();
    let alice = memory(2).await;
    // Ten creates, forty presents, then a minute passes: within any rate.
    let link = alice.connect(&peer.origin).await.unwrap();
    for _ in 0..4 {
        for _ in 0..10 {
            let space = alice.create_space().await.unwrap();
            space.wait_durable(DEADLINE).await.unwrap();
        }
        peer.advance(61).await;
    }
    link.close();
    for _ in 0..3 {
        let link = alice.connect(&peer.origin).await.unwrap();
        until("every space granted", || async {
            link.status().spaces.len() == 40
        })
        .await;
        assert!(link.status().refused.is_empty(), "{:?}", link.status());
        link.close();
    }
    alice.close().await.unwrap();
    peer.shutdown().await;
}

/// Through a cluster node, whose spaces' owners answer the presents it
/// forwards, forty spaces created at once are each stored, and connect
/// again at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forty_spaces_created_through_a_cluster_node_are_stored() {
    use frasil_relay::testing::cluster::{TIMING, TestCluster};
    let cluster = TestCluster::start(2, TIMING, 0x5a)
        .await
        .expect("two nodes form a cluster");
    let origin = &cluster.node(0).peer.origin;
    let alice = memory(3).await;
    let link = alice.connect(origin).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..40 {
        spaces.push(alice.create_space().await.unwrap());
    }
    until("every space stored", || async {
        durable(&spaces).await == spaces.len()
    })
    .await;
    assert!(link.status().refused.is_empty(), "{:?}", link.status());
    link.close();
    let link = alice.connect(origin).await.unwrap();
    until("every space granted", || async {
        link.status().spaces.len() == 40
    })
    .await;
    assert!(link.status().refused.is_empty(), "{:?}", link.status());
    alice.close().await.unwrap();
}
