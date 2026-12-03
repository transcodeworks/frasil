//! Leaving a hosted space by request with no way to send the request
//! (admission.md, 3.17 Leave requests, "How the leaver sends"): a device
//! that knows no peer of the space, and has no administering device
//! connected to take the request, is refused, signs and records nothing,
//! and writes on. Leaving through a peer is tests/conformance's
//! `client_leave_requests`.
#![cfg(all(feature = "iroh", feature = "sqlite", feature = "adapter-loro"))]

use frasil::{Device, Error, HistoryMode, Level, Options, Storage};
use std::future::Future;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

async fn until<F, Fut>(mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    within(async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
}

async fn device(key: u8) -> Device {
    Device::open_with(
        Storage::Memory,
        &[key; 32],
        Options::new().loopback().never_restored(),
    )
    .await
    .expect("a device")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_with_no_peer_and_no_administrator_connected_is_refused_and_writes_on() {
    let alice = device(21).await;
    let bob = device(22).await;
    // A hosted space, joined over a nearby connection: no peer hints, and
    // Bob never connects to a peer.
    let space = alice.create_space().await.unwrap();
    let invitation = space
        .invite_with(
            Level::Write,
            HistoryMode::WithHistory,
            "host",
            |_, _| async { true },
        )
        .await
        .unwrap();
    let bobs = within(bob.join(invitation.text(), "newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();
    until(|| async { bobs.level().await == Some(Level::Write) }).await;
    alice.close().await.unwrap();
    until(|| async { bobs.connected_members().is_empty() }).await;
    assert!(bobs.known_peers().await.unwrap().is_empty());

    assert!(matches!(
        within(bobs.leave()).await,
        Err(Error::Connection(_))
    ));
    // Nothing was kept to send, and Bob is not `Left`: it writes on.
    assert_eq!(bob.waiting_deposits().await, 0);
    assert_eq!(bobs.level().await, Some(Level::Write));
    bobs.create_document()
        .unwrap()
        .edit(|doc| doc.get_text("body").insert(0, "still here"))
        .await
        .unwrap();
    bob.close().await.unwrap();
}
