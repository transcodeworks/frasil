//! A welcome handed over a member connection whose key 10 disagrees with
//! its space's genesis is refused there (`MarkMismatch`, admission.md, 3.10
//! Welcomes, "Taking a welcome", step 2), on the route itself; a space the
//! roster grants the device all the same stays, and once its genesis is
//! read, the genesis alone decides whether a peer is shown it
//! (ext-unhosted-spaces.md, "The client's rule").

use crate::advanced::node::Node;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::member::hooks;
use frasil_space::{HistoryMode, Level, Via};
use frasil_transport::ticket::TicketKind;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(30);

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

async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let waited = tokio::time::timeout(DEADLINE, async {
        while !done().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "not within the deadline: {what}");
}

/// Alice admits Bob to a hosted space with no code, through a space both
/// share, and the welcome waiting for him says the space is unhosted, as a
/// sender that breaks the rule would write it. Over their member
/// connection Bob refuses it, `MarkMismatch`; the roster grants him, so
/// the space stays, and it is shown to peers as the hosted space it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_welcome_whose_key_10_disagrees_is_refused_over_a_member_connection() {
    let (alice, bob) = (engine(51).await, engine(52).await);
    let known = alice.create_space().await.unwrap();
    alice
        .grant_device(
            known,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.follow(known).await;
    bob.ingest(known, alice.events(&known).await).await.unwrap();
    let space = alice.create_space().await.unwrap();
    alice
        .admit_member(space, known, bob.device_id(), Level::Write, None)
        .await
        .unwrap();
    let sealed = alice
        .waiting_sealed(&bob.device_id(), &space)
        .expect("the welcome waits");
    let mut welcome = bob.open_welcome(&sealed).unwrap();
    assert!(!welcome.unhosted, "a hosted space's welcome lacks key 10");
    welcome.unhosted = true;
    let forged = welcome.seal_with(bob.public_keys(), &[7; 64]).unwrap();
    alice
        .keep_unchecked_welcome(bob.device_id(), space, forged)
        .await
        .unwrap();

    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    alice_node
        .dial(&bob_node.ticket(TicketKind::Member), vec![known])
        .await
        .unwrap();
    let refused = (bob.device_id(), space, "MarkMismatch");
    until("Bob's check of the welcome", async || {
        hooks::has(&hooks::CHECKED, &refused)
    })
    .await;
    until("the space kept, as the roster grants Bob", async || {
        bob.spaces().await.contains(&space)
    })
    .await;
    assert!(
        bob.spaces_for_peers().await.contains(&space),
        "the genesis decides"
    );
}
