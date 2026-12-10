//! In an unhosted space, an administrator leaves by its own removal, and a
//! member that stores that removal acknowledges it on the attach before it
//! detaches the device (ext-unhosted-spaces.md, 3.6 Leaving), whatever
//! order the device's `Admit` and its removal arrive in, and on an attach
//! the device makes after the member came to hold the removal. A removal
//! another device signed is no leave, and calls for no such `Ack`.

use crate::advanced::member::run_member;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::member::{CLOSE_WAIT, hooks};
use frasil_events::EventId;
use frasil_iroh::{Alpn, Config, Endpoint};
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use std::time::{Duration, Instant};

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

/// One side of a member connection, as it runs.
type Side = tokio::task::JoinHandle<crate::Result<()>>;

/// An unhosted space Alice founds, in which Bob administers, and which Bob
/// follows.
async fn shared(alice: &Engine, bob: &Engine) -> EventId {
    let space = alice
        .create_space_as(
            frasil_space::Policy::default(),
            frasil_space::Descriptor {
                kind: frasil_space::DescriptorKind::Unhosted,
                parent: None,
                application: None,
            },
        )
        .await
        .unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(10),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    space
}

/// A space [`shared`] in which Bob then signs his removal, which only he
/// holds, as a leave whose removal no member held in time leaves it.
async fn left(alice: &Engine, bob: &Engine) -> EventId {
    let space = shared(alice, bob).await;
    bob.note_leaving(space, &[]).await;
    let removal = bob
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    bob.note_leaving(space, &[removal]).await;
    assert!(bob.is_leaving(&space).await);
    space
}

/// Bob dials Alice to attach `space`; his side of the connection and
/// hers, and the endpoints, which go last.
async fn connect(
    (alice, alice_key): (&Engine, u8),
    (bob, bob_key): (&Engine, u8),
    space: EventId,
) -> (Side, Side, [Endpoint; 2]) {
    let alice_endpoint = Endpoint::bind(Config::new([alice_key; 32], &[Alpn::Member]).loopback())
        .await
        .unwrap();
    let bob_endpoint = Endpoint::bind(Config::new([bob_key; 32], &[Alpn::Member]).loopback())
        .await
        .unwrap();
    let (key, addresses) = (alice_endpoint.key(), alice_endpoint.local_addresses());
    let (accepted, dialed) = tokio::join!(
        alice_endpoint.accept(),
        bob_endpoint.connect(&key, &addresses, &[], Alpn::Member)
    );
    let alices = tokio::spawn(run_member(
        alice.clone(),
        accepted.unwrap().unwrap(),
        Vec::new(),
    ));
    let bobs = tokio::spawn(run_member(bob.clone(), dialed.unwrap(), vec![space]));
    (bobs, alices, [alice_endpoint, bob_endpoint])
}

/// Bob holds Alice's acknowledgement of his removal within `within` of
/// `started`, and then both sides of the connection end, well before the
/// 30 seconds his leave waits for it.
async fn acknowledged(
    bob: &Engine,
    space: &EventId,
    (mut bobs, mut alices): (Side, Side),
    started: Instant,
    within: Duration,
) {
    let held = tokio::time::timeout(within, async {
        while !bob.removal_held(space).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        held.is_ok(),
        "Bob holds no acknowledgement of his removal after {:?}",
        started.elapsed()
    );
    let bound = Duration::from_secs(5) + CLOSE_WAIT + Duration::from_secs(2);
    for side in [&mut bobs, &mut alices] {
        let ended = tokio::time::timeout(bound, side).await;
        assert!(
            ended.is_ok(),
            "a side still runs after {:?}",
            started.elapsed()
        );
    }
}

/// Bob, who signed his removal, attaches the space to Alice, who does not
/// hold it yet, and Alice reads his `Admit` only after she took his removal
/// from the attach's sync stream and its notice re-checked him out. She
/// still acknowledges the removal on the attach before she detaches him.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leaver_whose_admit_follows_its_removal_is_acknowledged_before_its_detach() {
    let (alice, bob) = (engine(241).await, engine(242).await);
    let space = left(&alice, &bob).await;
    hooks::add(&hooks::ADMIT_AFTER_REMOVAL, alice.device_id());
    let started = Instant::now();
    let (bobs, alices, _endpoints) = connect((&alice, 241), (&bob, 242), space).await;
    acknowledged(
        &bob,
        &space,
        (bobs, alices),
        started,
        Duration::from_secs(10),
    )
    .await;
    assert!(matches!(
        alice.standing(&space, &bob.device_id()).await,
        frasil_transport::roster::Standing::Ended(_)
    ));
}

/// Alice holds Bob's removal already, and he attaches the space to her
/// again: she holds him in probation, acknowledges his removal there once
/// she reads his `Admit`, and only then detaches him.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leaver_attaching_to_a_member_holding_its_removal_is_acknowledged() {
    let (alice, bob) = (engine(243).await, engine(244).await);
    let space = left(&alice, &bob).await;
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    assert!(matches!(
        alice.standing(&space, &bob.device_id()).await,
        frasil_transport::roster::Standing::Ended(_)
    ));
    assert!(!bob.removal_held(&space).await);
    let started = Instant::now();
    let (bobs, alices, _endpoints) = connect((&alice, 243), (&bob, 244), space).await;
    acknowledged(
        &bob,
        &space,
        (bobs, alices),
        started,
        Duration::from_secs(10),
    )
    .await;
}

/// Alice removed Bob, who does not hold his removal yet, and he attaches
/// the space to her: she serves him his removal in probation, as any
/// device whose membership ended, and sends him no `Ack` there, as the
/// removal is none he signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_another_removed_attaching_to_a_member_is_sent_no_ack() {
    let (alice, bob) = (engine(245).await, engine(246).await);
    let space = shared(&alice, &bob).await;
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let started = Instant::now();
    let (bobs, alices, _endpoints) = connect((&alice, 245), (&bob, 246), space).await;
    let bound = Duration::from_secs(5) + CLOSE_WAIT + Duration::from_secs(2);
    for side in [bobs, alices] {
        let ended = tokio::time::timeout(bound, side).await;
        assert!(
            ended.is_ok(),
            "a side still runs after {:?}",
            started.elapsed()
        );
    }
    assert!(matches!(
        bob.standing(&space, &bob.device_id()).await,
        frasil_transport::roster::Standing::Ended(_)
    ));
    assert!(!hooks::has(&hooks::ACKS_SENT, &(alice.device_id(), space)));
}
