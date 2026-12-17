//! Events a peer refuses for now (peers.md, "Refusal codes", "An event
//! refused for now"): an event refused `busy` or `rate_limited` stays in
//! the device's outbox, not durable, and the device sends it again on the
//! same connection, so that it becomes durable once the peer stores again,
//! with nothing asked of the application. The waits are random and run on
//! real time here, so these tests check only what follows from them; the
//! bound of each wait, and that nothing is sent again before it ends, are
//! checked against a peer whose timers a test fires (`frasil`'s
//! `refused_for_now`). Every wait has a deadline, and nothing leaves the
//! host.

use frasil::{Device, Options, Storage};
use frasil_conformance::spawn_loopback;
use frasil_relay::testing::refuse_events;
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

/// A device whose space is durable at a fresh peer, connected to it.
async fn connected(seed: u8) -> (frasil_relay::testing::TestPeer, Device, frasil::Space) {
    let peer = spawn_loopback().await.unwrap();
    let device = Device::open_with(Storage::Memory, &[seed; 32], Options::new().loopback())
        .await
        .unwrap();
    let space = device.create_space().await.unwrap();
    device.connect(&peer.origin).await.unwrap();
    assert!(
        durable_within(&space, DEADLINE).await,
        "the genesis is stored"
    );
    (peer, device, space)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_event_refused_busy_once_becomes_durable_with_nothing_asked() {
    let (peer, alice, space) = connected(21).await;
    let refusals = refuse_events(*space.id().as_bytes(), "busy", 1);
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "hello"))
        .await
        .unwrap();
    // The application only waits: the device sends the event again.
    assert!(
        durable_within(&space, DEADLINE).await,
        "the refused event is sent again and acknowledged"
    );
    assert_eq!(refusals.refused().len(), 1, "one event was refused once");
    alice.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_event_refused_for_now_each_time_is_kept_and_sent_again() {
    for (seed, code) in [(22, "busy"), (23, "rate_limited")] {
        let (peer, alice, space) = connected(seed).await;
        let refusals = refuse_events(*space.id().as_bytes(), code, usize::MAX);
        let note = space.create_document().unwrap();
        note.edit(|doc| doc.get_text("body").insert(0, "hello"))
            .await
            .unwrap();
        // Each event is refused, and sent again by the device on the same
        // connection after each refusal. The first one refused may be a
        // second copy of an event of the space's creation, which the peer
        // stored already and the device does not send again.
        let until = Instant::now() + DEADLINE;
        loop {
            let refused = refusals.refused();
            if refused
                .iter()
                .any(|event| refused.iter().filter(|e| *e == event).count() >= 3)
            {
                break;
            }
            assert!(Instant::now() < until, "{code}: sent again after refusals");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Kept, not durable, and the connection goes on.
        assert!(
            !space.is_durable().await,
            "{code}: not durable while refused"
        );
        assert!(
            alice.peers().iter().all(|link| link.status().connected),
            "{code}: the connection stays up"
        );
        // Once the peer stores again, the next send is acknowledged.
        refusals.set_remaining(0);
        assert!(
            durable_within(&space, DEADLINE).await,
            "{code}: the kept event becomes durable"
        );
        alice.close().await.unwrap();
        peer.shutdown().await;
    }
}

/// A change of five events in a chain, the first of which the peer refuses
/// `rate_limited` once: the peer holds the others pending on it and answers
/// nothing for them, so the device sends them again once it acknowledges
/// the first, each in turn, and the whole change becomes durable on the
/// same connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_whose_first_event_is_refused_for_now_becomes_durable_whole() {
    let (peer, alice, space) = connected(24).await;
    let refusals = refuse_events(*space.id().as_bytes(), "rate_limited", 1);
    let note = space.create_document().unwrap();
    for word in ["e", "d", "c", "b", "a"] {
        note.edit(|doc| doc.get_text("body").insert(0, word))
            .await
            .unwrap();
    }
    assert!(
        durable_within(&space, DEADLINE).await,
        "the events held pending on the refused one are sent again"
    );
    assert_eq!(refusals.refused().len(), 1, "one event was refused once");
    assert!(
        alice.peers().iter().all(|link| link.status().connected),
        "the connection stays up"
    );
    alice.close().await.unwrap();
    peer.shutdown().await;
}
