//! A close of a member connection with `done` waits for the other end to
//! acknowledge what this side sent on the control stream, and for at most
//! [`CLOSE_WAIT`] (transport.md, 3.16 The iroh binding).

use crate::advanced::member::run_member;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::member::CLOSE_WAIT;
use frasil_iroh::{Alpn, Config, Endpoint};
use frasil_space::{HistoryMode, Level, Via};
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

/// Alice and Bob attach a space; then Bob's runtime stops, his endpoint
/// with it, so that nothing Alice sends is acknowledged, as with a device
/// that vanished or withholds its acknowledgements. Alice forgets the
/// space, detaches its attach, and closes with `done`: her side of the
/// connection ends once [`CLOSE_WAIT`] passed, not at the idle timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_the_other_end_never_acknowledges_ends_within_its_bound() {
    let alice = engine(101).await;
    let bob = engine(102).await;
    let space = alice.create_space().await.unwrap();
    alice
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
    bob.ingest(space, alice.events(&space).await).await.unwrap();

    // Bob's endpoint and his side of the connection run on a runtime of
    // their own, which then sleeps: it reads and acknowledges nothing.
    let stopped = CLOSE_WAIT + Duration::from_secs(5);
    let (listening, at) = std::sync::mpsc::channel();
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    let listener = bob.clone();
    let bobs = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let endpoint = Endpoint::bind(Config::new([102; 32], &[Alpn::Member]).loopback())
                .await
                .unwrap();
            listening
                .send((endpoint.key(), endpoint.local_addresses()))
                .unwrap();
            let connection = endpoint.accept().await.unwrap().unwrap();
            let _serving = tokio::spawn(run_member(listener, connection, Vec::new()));
            let _ = stopping.await;
            std::thread::sleep(stopped);
        });
    });
    let (key, addresses) = tokio::task::spawn_blocking(move || at.recv().unwrap())
        .await
        .unwrap();
    let endpoint = Endpoint::bind(Config::new([101; 32], &[Alpn::Member]).loopback())
        .await
        .unwrap();
    let connection = endpoint
        .connect(&key, &addresses, &[], Alpn::Member)
        .await
        .unwrap();
    let mut alices = tokio::spawn(run_member(alice.clone(), connection, vec![space]));
    tokio::time::timeout(Duration::from_secs(20), async {
        while alice.attaches_with(&space, &bob.device_id()) == 0
            || bob.attaches_with(&space, &alice.device_id()) == 0
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the space attached on both sides");
    stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let started = Instant::now();
    alice.forget_space(&space).await.unwrap();
    let ended = tokio::time::timeout(CLOSE_WAIT + Duration::from_secs(3), &mut alices).await;
    let took = started.elapsed();
    assert!(ended.is_ok(), "Alice's side still runs after {took:?}");
    // It did wait: Bob acknowledged nothing.
    assert!(took >= CLOSE_WAIT, "{took:?}");
    tokio::task::spawn_blocking(move || bobs.join().unwrap())
        .await
        .unwrap();
}
