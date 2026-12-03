//! The client's rule beside a live peer in every build of the client, with
//! the `ext-unhosted-spaces` feature or without it (roster.md, "The space
//! descriptor"; ext-unhosted-spaces.md, "The client's rule" and "Before the
//! genesis"). The rule runs in every build: a hosted space is presented and
//! made durable at the peer as always, and one taken by a welcome handed
//! over a member connection that lacks key 10 and names the peer is
//! fetched from it and presented there too. A build with the feature makes
//! an unhosted space beside them and never presents it; a build without it
//! has no call that makes one.
//!
//! Nothing leaves the host, and every wait has a deadline.

use frasil::{Device, Level, Options, Storage};
use frasil_conformance::spawn_loopback;
use frasil_relay::testing::Watch;
use std::future::Future;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

/// Every space any connection presented to the peer.
fn presented(watch: &Watch) -> Vec<[u8; 32]> {
    watch
        .connections()
        .iter()
        .flat_map(|shown| shown.presented.iter().map(|(space, _)| *space))
        .collect()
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
async fn every_build_presents_hosted_spaces_beside_a_peer() {
    let peer = spawn_loopback().await.unwrap();
    let watch = peer.peer.watch();
    let alice = device(90).await;
    let bob = device(91).await;
    for device in [&alice, &bob] {
        device.connect(&peer.origin).await.unwrap();
    }
    let known = alice.create_space().await.unwrap();
    let note = known.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "hosted"))
        .await
        .unwrap();
    within(async {
        while !presented(&watch).contains(known.id().as_bytes()) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    within(known.wait_durable(DEADLINE)).await.unwrap();

    // Bob joins nearby, then is granted a second hosted space with no
    // code: its welcome goes over their member connection, lacks key 10
    // and names the peer, so Bob fetches the space there as well.
    let invitation = known
        .invite(Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    within(bob.join(invitation.text(), "Bob", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();
    let team = alice.create_space().await.unwrap();
    team.admit_member(known.id(), bob.id(), Level::Write)
        .await
        .unwrap();
    let event = frasil_events::EventId(*team.id().as_bytes());
    within(async {
        loop {
            if let Ok(held) = bob.space(team.id()).await
                && held.level().await.is_some()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(bob.engine().shown_to_peers(&event).await);
    within(async {
        while !bob.engine().spaces_for_peers().await.contains(&event) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    #[cfg(feature = "ext-unhosted-spaces")]
    {
        // A hosted space made after the unhosted one, which the peer is
        // shown and holds a change of: by then the unhosted one would have
        // been shown too.
        let unhosted = alice.create_unhosted_space().await.unwrap();
        let later = alice.create_space().await.unwrap();
        let again = alice.connect(&peer.origin).await;
        assert!(again.is_ok());
        let note = later.create_document().unwrap();
        note.edit(|doc| doc.get_text("body").insert(0, "later"))
            .await
            .unwrap();
        within(async {
            while !presented(&watch).contains(later.id().as_bytes()) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        within(later.wait_durable(DEADLINE)).await.unwrap();
        assert!(!presented(&watch).contains(unhosted.id().as_bytes()));
        assert!(!peer.peer.hosts(unhosted.id().as_bytes()));
    }
    for device in [alice, bob] {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
}
