//! A device admitted again by a compared code through an exchange mailbox
//! at a peer on loopback (admission.md, 3.2 The approver, "A device in the
//! roster already"): the administrator signed a grant of a newcomer whose
//! person answered no only once the Result was in the mailbox, so the grant
//! stands and the newcomer took nothing of it. The same device runs the
//! exchange again, and the administrator removes it and grants it once
//! more, so that it ends with one grant in force, a new one. Every wait has
//! a deadline.

use frasil::{Device, Error, Level, MemberId, Options, SpaceId, Storage};
use frasil_conformance::spawn_loopback;
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::MemberRef;
use std::collections::BTreeSet;
use std::future::Future;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
        .await
        .expect("a device")
}

/// The grants in force of `member` in `space`, in `host`'s roster.
async fn grants(host: &Device, space: SpaceId, member: MemberId) -> Option<BTreeSet<EventId>> {
    host.engine()
        .read(&EventId(*space.as_bytes()), |replica| {
            replica
                .roster()
                .state(&MemberRef::device(DeviceId(*member.as_bytes())))
                .map(|state| state.grants.clone())
        })
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_that_answered_no_is_admitted_through_a_peer_when_it_asks_again() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let bob = device(2).await;

    // Bob's person answers no once Alice's Result is in the mailbox.
    let (sent, result_sent) = tokio::sync::oneshot::channel::<()>();
    let joining = within(
        bob.join_via_peer(&peer.origin, "Bob", move |_, _| async move {
            let _ = result_sent.await;
            false
        }),
    )
    .await
    .unwrap();
    within(space.admit(joining.text(), Level::Write, "Alice", |_, _| async { true }))
        .await
        .unwrap();
    let _ = sent.send(());
    assert_eq!(
        within(joining.joined()).await.unwrap_err(),
        Error::Class("Mismatch")
    );
    let first = grants(&alice, space.id(), bob.id())
        .await
        .expect("the grant stands");

    // Bob asks again, and both persons confirm.
    let joining = within(bob.join_via_peer(&peer.origin, "Bob", |_, _| async { true }))
        .await
        .unwrap();
    within(space.admit(joining.text(), Level::Write, "Alice", |_, _| async { true }))
        .await
        .unwrap();
    let bobs = within(joining.joined()).await.unwrap();
    assert_eq!(bobs.level().await, Some(Level::Write));
    let now = grants(&alice, space.id(), bob.id()).await.unwrap();
    assert_eq!(now.len(), 1, "exactly one grant in force");
    assert!(now.is_disjoint(&first));
}
