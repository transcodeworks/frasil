//! The ephemeral channel between members over loopback QUIC: a message and
//! an ephemeral slot value, signed, sealed under the space's state and
//! checked at the receiver; the values a receiver holds, read back, and
//! the changes to them, as connections close and members are removed.
#![cfg(all(feature = "ephemeral", feature = "iroh"))]

use frasil::advanced::ephemeral::{ChangeCause, EphemeralChange, EphemeralSlot, EphemeralValue};
use frasil::advanced::node::Node;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_transport::ticket::TicketKind;
use std::time::Duration;
use tokio::sync::broadcast;

async fn device() -> Engine {
    Engine::create(
        Platform::memory(),
        &[7; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device")
    .0
}

async fn two_members() -> (Engine, Engine, EventId) {
    let (alice, mut others, space) = members(1).await;
    (alice, others.remove(0), space)
}

/// Alice's space with `count` other members, each holding her events.
async fn members(count: usize) -> (Engine, Vec<Engine>, EventId) {
    let alice = device().await;
    let space = alice.create_space().await.unwrap();
    let mut others = Vec::new();
    for _ in 0..count {
        let other = device().await;
        alice
            .grant_device(
                space,
                other.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        others.push(other);
    }
    for other in &others {
        other.follow(space).await;
        other
            .ingest(space, alice.events(&space).await)
            .await
            .unwrap();
    }
    (alice, others, space)
}

/// The first change to the held values that `matches`, within a deadline.
async fn change_where(
    changes: &mut broadcast::Receiver<EphemeralChange>,
    matches: impl Fn(&EphemeralChange) -> bool,
) -> EphemeralChange {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match changes.recv().await {
                Ok(change) if matches(&change) => return change,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => panic!("the changes ended"),
            }
        }
    })
    .await
    .expect("a change within the deadline")
}

fn slot(sender: &Engine, name: &str, stream: Option<[u8; 16]>) -> EphemeralSlot {
    EphemeralSlot {
        sender: sender.device_id(),
        name: name.to_owned(),
        stream,
    }
}

/// Alice's value of `cursor` in a stream, set before any connection, held
/// at Bob once he dials her.
async fn held_at_bob() -> (Engine, Engine, EventId, Node, Node, EphemeralSlot) {
    let (alice, bob, space) = two_members().await;
    let stream = Some([9; 16]);
    alice
        .send_ephemeral(space, "cursor", stream, b"12", true)
        .await
        .unwrap();
    let mut changes = bob.subscribe_held().await.unwrap();
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    bob_node
        .dial(&alice_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    let cursor = slot(&alice, "cursor", stream);
    let change = change_where(&mut changes, |change| change.set.contains(&cursor)).await;
    assert_eq!(change.space, space);
    assert_eq!(change.cause, ChangeCause::Frame);
    assert!(change.dropped.is_empty());
    (alice, bob, space, alice_node, bob_node, cursor)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_exchange_ephemeral_messages_and_slots() {
    let (alice, bob, space) = two_members().await;
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    let mut received = bob.subscribe_ephemeral().await.unwrap();
    bob_node
        .dial(&alice_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    // The channel is lossy: Alice sends until Bob, admitted, takes one.
    let message = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            alice
                .send_ephemeral(space, "typing", None, b"alice", false)
                .await
                .unwrap();
            if let Ok(Ok(frame)) =
                tokio::time::timeout(Duration::from_millis(200), received.recv()).await
            {
                return frame;
            }
        }
    })
    .await
    .expect("a message within the deadline");
    assert_eq!(message.sender, alice.device_id());
    assert_eq!(message.name, "typing");
    assert_eq!(message.data, b"alice");
    assert!(!message.slot);

    let stream = [9; 16];
    alice
        .send_ephemeral(space, "cursor", Some(stream), b"12", true)
        .await
        .unwrap();
    let slot = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let frame = received.recv().await.unwrap();
            if frame.slot {
                return frame;
            }
        }
    })
    .await
    .expect("a slot value");
    assert_eq!(slot.stream, Some(stream));
    assert_eq!(slot.data, b"12");
    alice_node.close().await;
    bob_node.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_only_command_needs_the_receivers_nonce() {
    let (alice, bob, space) = two_members().await;
    bob.set_fresh_only(["cue".to_owned()]);
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    let mut received = bob.subscribe_ephemeral().await.unwrap();
    bob_node
        .dial(&alice_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    // Alice sends until Bob takes one: a broadcast cue carries no fresh
    // entry, so Bob refuses it as Stale; a cue targeted at Bob carries his
    // nonce once Alice has his `frasil/nonce` slot, and he takes it.
    let cue = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            alice
                .send_ephemeral(space, "cue", None, b"broadcast", false)
                .await
                .unwrap();
            alice
                .send_ephemeral_to(space, "cue", &[bob.device_id()], b"targeted")
                .await
                .unwrap();
            if let Ok(Ok(frame)) =
                tokio::time::timeout(Duration::from_millis(200), received.recv()).await
                && frame.name == "cue"
            {
                return frame;
            }
        }
    })
    .await
    .expect("a cue within the deadline");
    assert_eq!(cue.data, b"targeted");
    alice_node.close().await;
    bob_node.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_value_set_before_the_reader_asks_is_read_back() {
    let (alice, bob, space, alice_node, bob_node, cursor) = held_at_bob().await;
    let held = bob.ephemeral_values(space, "cursor", cursor.stream).await;
    assert_eq!(
        held.values,
        vec![EphemeralValue {
            sender: alice.device_id(),
            data: b"12".to_vec(),
        }]
    );
    assert!(held.seq >= 1);
    // The same name unnarrowed, another name, another space: nothing.
    assert!(
        bob.ephemeral_values(space, "cursor", None)
            .await
            .values
            .is_empty()
    );
    assert!(
        bob.ephemeral_values(space, "typing", cursor.stream)
            .await
            .values
            .is_empty()
    );
    let elsewhere = EventId([1; 32]);
    assert!(
        bob.ephemeral_values(elsewhere, "cursor", cursor.stream)
            .await
            .values
            .is_empty()
    );
    // Alice holds no value of her own.
    assert!(
        alice
            .ephemeral_values(space, "cursor", cursor.stream)
            .await
            .values
            .is_empty()
    );
    alice_node.close().await;
    bob_node.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_connection_drops_the_values_it_delivered_and_says_so() {
    let (_alice, bob, space, alice_node, bob_node, cursor) = held_at_bob().await;
    let mut changes = bob.subscribe_held().await.unwrap();
    let before = bob
        .ephemeral_values(space, "cursor", cursor.stream)
        .await
        .seq;
    // Alice's side closes; Bob's connection ends, and the value with it.
    alice_node.close().await;
    let change = change_where(&mut changes, |change| change.dropped.contains(&cursor)).await;
    assert_eq!(change.space, space);
    assert_eq!(change.cause, ChangeCause::Closed);
    assert!(change.set.is_empty());
    assert!(change.seq > before);
    let held = bob.ephemeral_values(space, "cursor", cursor.stream).await;
    assert!(held.values.is_empty());
    assert!(held.seq >= change.seq);
    bob_node.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_members_values_go_with_no_further_frame_of_it() {
    let (alice, mut others, space) = members(2).await;
    let carol = others.pop().unwrap();
    let bob = others.pop().unwrap();
    // Bob's value, set before he connects, goes to Alice and Carol.
    bob.send_ephemeral(space, "cursor", None, b"bob", true)
        .await
        .unwrap();
    let mut at_alice = alice.subscribe_held().await.unwrap();
    let mut at_carol = carol.subscribe_held().await.unwrap();
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    let carol_node = Node::loopback(carol.clone()).await.unwrap();
    bob_node
        .dial(&alice_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    bob_node
        .dial(&carol_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    let cursor = slot(&bob, "cursor", None);
    change_where(&mut at_alice, |change| change.set.contains(&cursor)).await;
    change_where(&mut at_carol, |change| change.set.contains(&cursor)).await;

    // At the remover: gone when the removal returns.
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    assert!(
        alice
            .ephemeral_values(space, "cursor", None)
            .await
            .values
            .is_empty()
    );
    let change = change_where(&mut at_alice, |change| change.dropped.contains(&cursor)).await;
    assert_eq!((change.space, change.cause), (space, ChangeCause::Roster));

    // At a third device: gone when it takes the removal.
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    assert!(
        carol
            .ephemeral_values(space, "cursor", None)
            .await
            .values
            .is_empty()
    );
    let change = change_where(&mut at_carol, |change| change.dropped.contains(&cursor)).await;
    assert_eq!((change.space, change.cause), (space, ChangeCause::Roster));
    alice_node.close().await;
    bob_node.close().await;
    carol_node.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_targeted_message_in_a_stream_reaches_only_its_target() {
    let (alice, mut others, space) = members(2).await;
    let carol = others.pop().unwrap();
    let bob = others.pop().unwrap();
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    let carol_node = Node::loopback(carol.clone()).await.unwrap();
    let mut at_bob = bob.subscribe_ephemeral().await.unwrap();
    let mut at_carol = carol.subscribe_ephemeral().await.unwrap();
    for node in [&bob_node, &carol_node] {
        node.dial(&alice_node.ticket(TicketKind::Member), vec![space])
            .await
            .unwrap();
    }
    let stream = Some([5; 16]);
    let target = [bob.device_id()];
    let cue = || alice.send_ephemeral_to_stream(space, "cue", stream, &target, b"go");
    // The channel is lossy: Alice sends until Bob, admitted, takes one.
    let taken = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            cue().await.unwrap();
            if let Ok(Ok(frame)) =
                tokio::time::timeout(Duration::from_millis(200), at_bob.recv()).await
            {
                return frame;
            }
        }
    })
    .await
    .expect("the cue within the deadline");
    assert_eq!(taken.sender, alice.device_id());
    assert_eq!(taken.name, "cue");
    assert_eq!(taken.stream, stream);
    assert_eq!(taken.data, b"go");
    assert!(!taken.slot);

    // Carol, admitted once she takes a broadcast, never takes a cue: not
    // before, nor when Alice sends more of them, up to a second broadcast.
    let mut seen = Vec::new();
    for round in 0..2 {
        if round == 1 {
            for _ in 0..5 {
                cue().await.unwrap();
            }
        }
        let mark = format!("mark{round}");
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                alice
                    .send_ephemeral(space, &mark, None, b"", false)
                    .await
                    .unwrap();
                if let Ok(Ok(frame)) =
                    tokio::time::timeout(Duration::from_millis(200), at_carol.recv()).await
                {
                    let done = frame.name == mark;
                    seen.push(frame);
                    if done {
                        return;
                    }
                }
            }
        })
        .await
        .expect("a broadcast at Carol within the deadline");
    }
    while let Ok(frame) = at_carol.try_recv() {
        seen.push(frame);
    }
    assert!(seen.iter().all(|frame| frame.name != "cue"));
    alice_node.close().await;
    bob_node.close().await;
    carol_node.close().await;
}
