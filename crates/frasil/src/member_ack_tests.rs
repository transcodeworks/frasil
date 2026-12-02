//! A member that holds what another sends acknowledges it on their member
//! connection (units.md, 3.14 "Sync", step 5), with the order in which
//! messages are taken fixed by [`crate::member::hooks`]: no `Ack` before
//! both sides have sent `Admit` (transport.md, 3.9), and one as soon as
//! the device places, from another route, the heads the other side sent.

use crate::advanced::node::Node;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::member::hooks;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_transport::ticket::TicketKind;
use std::collections::BTreeSet;
use std::future::Future;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(30);

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("{what} within the deadline"))
}

async fn engine() -> Engine {
    Engine::create(
        Platform::memory(),
        &[7; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device")
    .0
}

async fn outbox_empties(device: &Engine, space: &EventId) {
    while !device.outbox(space).await.is_empty() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Three devices and no peer. Carol admits Bob while Alice is away, and
/// Bob takes everything from Carol, Alice's write included. Alice then
/// meets Bob: she holds him in probation until she fetches Carol's grant
/// from him, and drops an `Ack` meanwhile; he holds her heads already,
/// and takes her `Heads` as a message that came before his roster check.
/// He takes none of the events she sends, which he holds, so that no `Ack`
/// of what he stores stands in for it. His `Ack` of her heads goes once
/// both have sent `Admit`, and makes her write durable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ack_waits_until_both_sides_admitted_each_other() {
    let (alice, bob, carol) = (engine().await, engine().await, engine().await);
    let space = alice.create_space().await.unwrap();
    alice
        .grant_administrator(
            space,
            carol.public_keys().clone(),
            0,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    alice
        .edit_document(space, &doc, |d| {
            d.get_text("body").insert(0, "a").unwrap();
        })
        .await
        .unwrap();
    carol.follow(space).await;
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    carol
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.follow(space).await;
    bob.ingest(space, carol.events(&space).await).await.unwrap();
    assert!(
        !alice.outbox(&space).await.is_empty(),
        "no one holds it yet"
    );
    let bob_at_alice = alice
        .read(&space, |r| r.level_of(&bob.device_id()))
        .await
        .unwrap();
    assert_eq!(bob_at_alice, None, "Alice will hold Bob in probation");

    // Bob's roster check of Alice waits for her `Heads`.
    hooks::add(&hooks::CHECK_AFTER_HEADS, bob.device_id());
    hooks::add(&hooks::DROP_EVENTS, (bob.device_id(), alice.device_id()));
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    alice_node
        .dial(&bob_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    within("Alice's write durable", outbox_empties(&alice, &space)).await;
}

/// Three devices and no peer. Bob holds Alice's newest write pending on
/// the one before when her `Heads` arrive, and takes none of the events
/// she sends him. Carol delivers the write before it on her own
/// connection to Bob: he acknowledges Alice's heads on the connection
/// where they arrived, as he places them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heads_placed_from_another_route_are_acknowledged_on_the_connection_they_came_by() {
    let (alice, bob, carol) = (engine().await, engine().await, engine().await);
    let space = alice.create_space().await.unwrap();
    for device in [&bob, &carol] {
        alice
            .grant_device(
                space,
                device.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let mut held: BTreeSet<Vec<u8>> = alice.events(&space).await.into_iter().collect();
    bob.follow(space).await;
    bob.ingest(space, held.iter().cloned().collect())
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    let mut writes = Vec::new();
    for text in ["first", "second "] {
        alice
            .edit_document(space, &doc, |d| {
                d.get_text("body").insert(0, text).unwrap();
            })
            .await
            .unwrap();
        let new: Vec<Vec<u8>> = alice
            .events(&space)
            .await
            .into_iter()
            .filter(|event| held.insert(event.clone()))
            .collect();
        writes.push(new);
    }
    carol.follow(space).await;
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    // Bob holds the second write pending on the first.
    bob.ingest(space, writes[1].clone()).await.unwrap();
    let theirs = alice
        .read(&space, crate::replica::Replica::heads)
        .await
        .unwrap();
    for id in &theirs {
        assert!(bob.read(&space, |r| r.is_pending(id)).await.unwrap());
    }

    hooks::add(&hooks::DROP_EVENTS, (bob.device_id(), alice.device_id()));
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    alice_node
        .dial(&bob_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    // Bob took Alice's `Heads`, both admitted each other, and he looked
    // for an `Ack` and sent none.
    within("Bob holding Alice's heads back", async {
        let pair = (bob.device_id(), alice.device_id());
        while !hooks::has(&hooks::HELD_BACK, &pair) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let bobs_ack = (alice.device_id(), bob.device_id(), theirs);
    assert!(!hooks::has(&hooks::ACKS_TAKEN, &bobs_ack));

    let carol_node = Node::loopback(carol.clone()).await.unwrap();
    carol_node
        .dial(&bob_node.ticket(TicketKind::Member), vec![space])
        .await
        .unwrap();
    within("Bob's `Ack` of Alice's heads", async {
        while !hooks::has(&hooks::ACKS_TAKEN, &bobs_ack) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}
