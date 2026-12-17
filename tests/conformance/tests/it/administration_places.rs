//! A peer counts each administrator pseudonym once among a space's
//! administration connections (peers.md, "Administration connections",
//! "One place per pseudonym"): a pseudonym granted on a newer connection
//! takes its older connections' place, and the peer closes them with
//! `reconnect`, on either binding and through any node of a cluster.
//! Different pseudonyms stay bounded. The space is `peers.json`'s
//! `skeleton` history through A1's enrolment, which P0 and A1 administer.

use crate::common::{self, BINDINGS, Binding, DEADLINE, within};
use frasil_conformance::client::PeerClient;
use frasil_conformance::history::History;
use frasil_crypto::device::DeviceId;
use frasil_relay::Settings;
use frasil_relay::testing::TestPeer;
use frasil_relay::testing::cluster::{TIMING, TestCluster};
use frasil_transport::peer::Purpose;
use std::time::Duration;

/// The settings of a peer that keeps `limit` administration connections
/// per space.
fn limited(limit: usize) -> Settings {
    let mut settings = frasil_conformance::settings();
    settings.connections.admin_connections_per_space = limit;
    settings
}

/// The close code `reconnect` arrives as: WebSocket 4017, or QUIC
/// application code 17 (transport.md, 2.5 Codes).
fn reconnect(binding: Binding) -> u64 {
    match binding {
        Binding::WebSocket => 4017,
        Binding::Iroh => 17,
    }
}

/// Stores the history through A1's enrolment at `peer`.
async fn administer_space(peer: &TestPeer, binding: Binding, history: &History) {
    let mut founder = common::founder(peer, binding, history).await;
    let events = history.through("A1: enrols")[1..].to_vec();
    let acked = founder.store(history.space(), events, DEADLINE).await;
    assert!(
        acked.contains(&history.id("A1: enrols")),
        "A1's enrolment is stored"
    );
    founder.close().await;
}

/// A pseudonym of the history: its device ID, the author of `event`, and
/// its Ed25519 seed.
fn pseudonym(history: &History, event: &str, name: &str) -> (DeviceId, [u8; 32]) {
    let signed = history.signed(event);
    let author = *frasil_events::decode(&signed).unwrap().author();
    (author, history.seed(name))
}

/// A connection on which `who` presents, and the peer's answer.
async fn present(
    peer: &TestPeer,
    binding: Binding,
    history: &History,
    who: &(DeviceId, [u8; 32]),
) -> (PeerClient, Result<(), String>) {
    let mut connection = common::connect(peer, binding, Purpose::Administration).await;
    let answer = connection
        .present_pseudonym(history.space(), &who.1, &who.0)
        .await
        .map(drop);
    (connection, answer)
}

/// Presents `who` on new connections until one is granted, within
/// [`DEADLINE`]: a closed connection leaves the count once the peer, or
/// the node that holds the space, learns that it closed.
async fn granted_soon(
    peer: &TestPeer,
    binding: Binding,
    history: &History,
    who: &(DeviceId, [u8; 32]),
) -> PeerClient {
    let start = tokio::time::Instant::now();
    loop {
        let (connection, answer) = present(peer, binding, history, who).await;
        match answer {
            Ok(()) => return connection,
            Err(code) if start.elapsed() < DEADLINE => {
                assert_eq!(code, "busy");
                connection.close().await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(code) => panic!("{binding:?}: A1 never granted: {code}"),
        }
    }
}

/// With room for one administration connection, P0 opens one after
/// another and leaves each open: each is granted, and the one before is
/// closed with `reconnect`. A1 is refused `busy` throughout; over the
/// WebSocket, whose close the peer reads at once, it is granted once P0's
/// last connection closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pseudonym_holds_one_place_on_either_binding() {
    within(async {
        for binding in BINDINGS {
            let peer = common::peer(limited(1)).await;
            let history = History::skeleton();
            administer_space(&peer, binding, &history).await;
            let p0 = pseudonym(&history, "P0: root", "P0");
            let a1 = pseudonym(&history, "A1: enrols", "A1");
            let mut older: Option<PeerClient> = None;
            for _ in 0..4 {
                let (newer, answer) = present(&peer, binding, &history, &p0).await;
                assert_eq!(answer, Ok(()), "{binding:?}: P0 is granted again");
                if let Some(mut replaced) = older.take() {
                    assert_eq!(
                        replaced.closed(DEADLINE).await,
                        Some(Some(reconnect(binding))),
                        "{binding:?}: the older connection is closed with reconnect"
                    );
                }
                let (refused, answer) = present(&peer, binding, &history, &a1).await;
                assert_eq!(answer, Err("busy".into()), "{binding:?}: A1 finds no room");
                refused.close().await;
                older = Some(newer);
            }
            older.unwrap().close().await;
            if binding == Binding::WebSocket {
                granted_soon(&peer, binding, &history, &a1)
                    .await
                    .close()
                    .await;
            }
            peer.shutdown().await;
        }
    })
    .await;
}

/// In a cluster the node that holds the space counts the administration
/// connections that reach it through every node: P0's connection through
/// one node takes the place of its connection through another, which that
/// other node closes with `reconnect`, and A1 stays bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pseudonym_holds_one_place_across_a_clusters_nodes() {
    within(async {
        let cluster = TestCluster::start_with(3, TIMING, 11, limited(1))
            .await
            .expect("three nodes form a cluster");
        let history = History::skeleton();
        let node = |n: usize| &cluster.node(n).peer;
        administer_space(node(0), Binding::WebSocket, &history).await;
        let p0 = pseudonym(&history, "P0: root", "P0");
        let a1 = pseudonym(&history, "A1: enrols", "A1");
        let mut older: Option<PeerClient> = None;
        for n in [0, 1, 2, 0] {
            let (newer, answer) = present(node(n), Binding::WebSocket, &history, &p0).await;
            assert_eq!(answer, Ok(()), "P0 is granted through node {n}");
            if let Some(mut replaced) = older.take() {
                assert_eq!(
                    replaced.closed(DEADLINE).await,
                    Some(Some(4017)),
                    "the older connection is closed with reconnect"
                );
            }
            let (refused, answer) =
                present(node((n + 1) % 3), Binding::WebSocket, &history, &a1).await;
            assert_eq!(answer, Err("busy".into()), "A1 finds no room");
            refused.close().await;
            older = Some(newer);
        }
        older.unwrap().close().await;
        granted_soon(node(2), Binding::WebSocket, &history, &a1)
            .await
            .close()
            .await;
        cluster.shutdown().await;
    })
    .await;
}
