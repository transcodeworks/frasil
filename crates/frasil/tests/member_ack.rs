//! A member that already holds what another sends acknowledges it
//! (units.md, 3.14 "Sync", step 5), with no peer: a newcomer admitted
//! nearby, with the space's history or from now on, makes the founder's
//! write, made before the admission, durable although nothing more
//! arrives for it to store.
#![cfg(all(feature = "iroh", feature = "adapter-loro"))]

use frasil::{Device, HistoryMode, Level, Options, Storage};
use std::future::Future;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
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

async fn a_write_becomes_durable_by_a_member_admitted_nearby_with(mode: HistoryMode) {
    let alice = device(1).await;
    let bob = device(2).await;
    let space = alice.create_space().await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "before"))
        .await
        .unwrap();
    assert!(!space.is_durable().await, "no one holds it yet");

    let invitation = space
        .invite_with(Level::Write, mode, "host", |_, _| async { true })
        .await
        .unwrap();
    let bobs = within(bob.join(invitation.text(), "newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();
    assert!(alice.peers().is_empty() && bob.peers().is_empty());

    // Bob took everything on the connection that admitted him, or the
    // snapshot of it; his `Ack` on the member connection makes Alice's
    // write durable.
    space
        .wait_durable(Duration::from_secs(30))
        .await
        .expect("durable by the member's acknowledgement");
    assert!(space.is_durable().await);
    assert_eq!(bobs.id(), space.id());

    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_becomes_durable_by_a_member_admitted_nearby() {
    a_write_becomes_durable_by_a_member_admitted_nearby_with(HistoryMode::WithHistory).await;
}

/// The newcomer holds what precedes its base as stubs and the documents'
/// state: it acknowledges once its base is in use (units.md, 3.13, an
/// acknowledgement from a base).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_becomes_durable_by_a_member_admitted_nearby_from_now_on() {
    a_write_becomes_durable_by_a_member_admitted_nearby_with(HistoryMode::FromNowOn).await;
}
