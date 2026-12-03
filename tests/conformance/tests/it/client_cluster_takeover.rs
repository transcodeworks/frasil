//! A device writing through a cluster node while the owner of its space's
//! shard dies (peers.md, 3.1 Hosting a space, "One peer on several
//! machines"): its gateway refuses the write `busy` when no owner answers
//! within the gateway's wait, and the device sends the write again by
//! itself (peers.md, 2.8 Refusal codes, "An event refused for now"), so
//! that the write becomes durable with nothing asked of the application.

use frasil::{Device, Options, Storage};
use frasil_relay::testing::cluster::{TIMING, TestCluster};
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(60);

async fn durable_within(space: &frasil::Space, within: Duration) -> bool {
    let until = Instant::now() + within;
    while Instant::now() < until {
        if space.is_durable().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    space.is_durable().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_refused_busy_through_a_gateway_becomes_durable_once_an_owner_answers() {
    tokio::time::timeout(Duration::from_secs(120), async {
        // The nodes run the core protocol with no extension: what this
        // tests is the device's.
        let mut cluster = TestCluster::start(3, TIMING, 31)
            .await
            .expect("three nodes form a cluster");
        let alice = Device::open_with(Storage::Memory, &[31; 32], Options::new().loopback())
            .await
            .unwrap();
        let space = alice.create_space().await.unwrap();
        let id = *space.id().as_bytes();
        let owner = cluster.owner_of_space(&id).unwrap();
        // The node that owns the shard once the owner is gone, and the
        // device on the third, its gateway.
        let shard = cluster.node(owner).shards.space_shard_of(&id);
        let gone = cluster.node(owner).id;
        let placed: Vec<_> = cluster
            .node(owner)
            .cluster
            .membership()
            .placed()
            .into_iter()
            .filter(|(node, _)| *node != gone)
            .collect();
        let next = frasil_relay::cluster::placement::owner(&shard, &placed).unwrap();
        let next = cluster.index_of(next).unwrap();
        let gateway = (0..3).find(|&n| n != owner && n != next).unwrap();
        alice
            .connect(&cluster.node(gateway).peer.origin)
            .await
            .unwrap();
        assert!(
            durable_within(&space, DEADLINE).await,
            "the space is created"
        );

        // The gateway cannot reach the next owner, and the owner dies, so
        // no owner answers the gateway within its wait: the device's write
        // is refused `busy`.
        cluster
            .faults
            .partition(cluster.node(gateway).id, cluster.node(next).id);
        cluster.kill(owner).await;
        let note = space.create_document().unwrap();
        note.edit(|doc| doc.get_text("body").insert(0, "hello"))
            .await
            .unwrap();
        let link = alice.peers().into_iter().next().expect("one peer");
        let until = Instant::now() + DEADLINE;
        while link.status().refused_changes == 0 {
            assert!(Instant::now() < until, "the gateway refuses the write");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(!space.is_durable().await, "refused, so not durable");

        // The next owner is reachable again and takes the shard up; the
        // device sends the write again by itself.
        cluster.faults.reconnect(cluster.node(next).id);
        assert!(
            durable_within(&space, DEADLINE).await,
            "the write becomes durable with nothing asked"
        );
        assert!(link.status().connected, "on the same connection");
        alice.close().await.unwrap();
        cluster.shutdown().await;
    })
    .await
    .expect("the scenario ends within its deadline");
}
