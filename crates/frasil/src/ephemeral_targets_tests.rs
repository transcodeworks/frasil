//! A targeted ephemeral message goes only on connections whose device is a
//! target or that relay (ext-ephemeral.md, 3.1 Sending), seen at the
//! connections themselves through [`crate::member::hooks::EPHEMERAL_SENT`]:
//! Alice, connected to Bob and to Carol, writes a message targeted at Bob
//! on her connection to Bob only, and an untargeted one on both.

use crate::advanced::node::Node;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::ephemeral::OutgoingFrame;
use crate::member::hooks;
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_transport::ticket::TicketKind;
use std::collections::BTreeSet;
use std::time::Duration;
use tokio::sync::broadcast;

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

async fn grant(alice: &Engine, space: EventId, to: &Engine) {
    alice
        .grant_device(
            space,
            to.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    to.follow(space).await;
    to.ingest(space, alice.events(&space).await).await.unwrap();
}

/// The outer frames `by` wrote on its member connections to `to`.
fn written(by: &Engine, to: &Engine) -> BTreeSet<Vec<u8>> {
    let (by, to) = (by.device_id(), to.device_id());
    hooks::EPHEMERAL_SENT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|(from, at, _)| *from == by && *at == to)
        .map(|(_, _, frame)| frame.clone())
        .collect()
}

/// The frames Alice sent so far, as her connections took them: the
/// targeted ones and the others.
fn sent(
    outgoing: &mut broadcast::Receiver<OutgoingFrame>,
    targeted: &mut BTreeSet<Vec<u8>>,
    untargeted: &mut BTreeSet<Vec<u8>>,
) {
    while let Ok(frame) = outgoing.try_recv() {
        if frame.targets.is_some() {
            targeted.insert(frame.frame);
        } else {
            untargeted.insert(frame.frame);
        }
    }
}

/// Waits until `received` carries a frame named `name` from `sender`.
fn heard(
    received: &mut broadcast::Receiver<crate::ephemeral::EphemeralReceived>,
    sender: DeviceId,
    name: &str,
) -> bool {
    while let Ok(frame) = received.try_recv() {
        if frame.sender == sender && frame.name == name {
            return true;
        }
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_targeted_message_goes_only_on_the_targets_connection() {
    let (alice, bob, carol) = (engine(201).await, engine(202).await, engine(203).await);
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob).await;
    grant(&alice, space, &carol).await;
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    let carol_node = Node::loopback(carol.clone()).await.unwrap();
    let mut outgoing = alice.ephemeral_outgoing().await.unwrap();
    let mut at_bob = bob.subscribe_ephemeral().await.unwrap();
    let mut at_carol = carol.subscribe_ephemeral().await.unwrap();
    alice_node
        .dial(&bob_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    alice_node
        .dial(&carol_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    let (mut targeted, mut untargeted) = (BTreeSet::new(), BTreeSet::new());

    // An untargeted message reaches both: the channel is lossy, so Alice
    // sends until each has taken one.
    let both = tokio::time::timeout(DEADLINE, async {
        let (mut bob_heard, mut carol_heard) = (false, false);
        while !(bob_heard && carol_heard) {
            alice
                .send_ephemeral(space, "typing", None, b"alice", false)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            bob_heard |= heard(&mut at_bob, alice.device_id(), "typing");
            carol_heard |= heard(&mut at_carol, alice.device_id(), "typing");
        }
    })
    .await;
    assert!(both.is_ok(), "the untargeted message reached both");
    sent(&mut outgoing, &mut targeted, &mut untargeted);
    assert!(!written(&alice, &bob).is_disjoint(&untargeted));
    assert!(!written(&alice, &carol).is_disjoint(&untargeted));

    // A message targeted at Bob reaches him, on his connection.
    let reached = tokio::time::timeout(DEADLINE, async {
        loop {
            alice
                .send_ephemeral_to(space, "cue", &[bob.device_id()], b"bob")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            if heard(&mut at_bob, alice.device_id(), "cue") {
                return;
            }
        }
    })
    .await;
    assert!(reached.is_ok(), "the targeted message reached its target");
    // A while longer, for anything still queued on the connections.
    tokio::time::sleep(Duration::from_millis(300)).await;
    sent(&mut outgoing, &mut targeted, &mut untargeted);
    assert!(!targeted.is_empty());
    assert!(!written(&alice, &bob).is_disjoint(&targeted));
    // None of the targeted frames was written on the connection to Carol.
    assert!(written(&alice, &carol).is_disjoint(&targeted));
    assert!(!heard(&mut at_carol, alice.device_id(), "cue"));
    alice_node.close().await;
    bob_node.close().await;
    carol_node.close().await;
}
