//! A receiver drops an ephemeral slot value when the connection that
//! delivered it closes (ext-ephemeral.md, 3.7 Relaying), also when the
//! connection closes with its node while the device's engine lives on: the
//! values it delivered go, and a new node's connection delivers them again.
//! Read in the device's replay state.

use crate::advanced::node::Node;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use frasil_ephemeral::replay::SlotKey;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_transport::ticket::TicketKind;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(20);

async fn engine(key: u8) -> Engine {
    Engine::create(
        Platform::memory(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device")
    .0
}

async fn grant(by: &Engine, space: EventId, to: &Engine) {
    by.grant_device(
        space,
        to.public_keys().clone(),
        Level::Write,
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .unwrap();
    to.follow(space).await;
    to.ingest(space, by.events(&space).await).await.unwrap();
}

/// The value `at` holds of `sender`'s ephemeral slot `name` in `space`.
async fn held(at: &Engine, space: EventId, sender: &Engine, name: &str) -> Option<Vec<u8>> {
    let key = SlotKey {
        space: space.0,
        sender: sender.device_id(),
        name: name.to_owned(),
        stream: None,
    };
    let state = at.lock().await;
    state.ephemeral.as_ref()?.replay.slot(&key)?.value.clone()
}

async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let waited = tokio::time::timeout(DEADLINE, async {
        while !done().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "not within the deadline: {what}");
}

/// Sets `sender`'s ephemeral slot `name` until `at` holds its value: the
/// channel is lossy, and a connection carries frames once admitted.
async fn set_until_held(at: &Engine, space: EventId, sender: &Engine, name: &str, data: &[u8]) {
    until("the value held", async || {
        sender
            .send_ephemeral(space, name, None, data, true)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        held(at, space, sender, name).await.as_deref() == Some(data)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_node_drops_the_values_its_connections_delivered() {
    let (alice, bob) = (engine(211).await, engine(212).await);
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob).await;
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    bob_node
        .dial(&alice_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    set_until_held(&bob, space, &alice, "cursor", b"12").await;

    // Bob closes his node; his engine lives on.
    bob_node.close().await;
    until("the value dropped", async || {
        held(&bob, space, &alice, "cursor").await.is_none()
    })
    .await;

    // A new node's connection delivers it again: Alice sends her live
    // ephemeral slots to a connection that admits the space.
    let again = Node::loopback(bob.clone()).await.unwrap();
    again
        .dial(&alice_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    until("the value delivered again", async || {
        held(&bob, space, &alice, "cursor").await.as_deref() == Some(b"12")
    })
    .await;
    again.close().await;
    alice_node.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_node_keeps_the_values_another_connection_delivered() {
    let (alice, bob, carol) = (engine(213).await, engine(214).await, engine(215).await);
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob).await;
    grant(&alice, space, &carol).await;
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let carol_node = Node::loopback(carol.clone()).await.unwrap();
    // Bob reaches Alice on one node and Carol on another.
    let to_alice = Node::loopback(bob.clone()).await.unwrap();
    let to_carol = Node::loopback(bob.clone()).await.unwrap();
    to_alice
        .dial(&alice_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    to_carol
        .dial(&carol_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    set_until_held(&bob, space, &alice, "cursor", b"a").await;
    set_until_held(&bob, space, &carol, "cursor", b"c").await;

    to_carol.close().await;
    until("Carol's value dropped", async || {
        held(&bob, space, &carol, "cursor").await.is_none()
    })
    .await;
    // Give the close a moment longer to reach anything else it would.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        held(&bob, space, &alice, "cursor").await.as_deref(),
        Some(&b"a"[..])
    );
    to_alice.close().await;
    alice_node.close().await;
    carol_node.close().await;
}
