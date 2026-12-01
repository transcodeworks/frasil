//! A blob this device put in an unhosted space may be dropped by the
//! application whatever peers the device has kept for the space: no peer
//! ever holds it there (ext-unhosted-spaces.md, "Retention"). A hosted
//! space that keeps a peer refuses the same drop.

use crate::{Device, Error, Options, Storage};
use frasil_events::EventId;

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], Options::new().never_restored())
        .await
        .expect("a device")
}

#[tokio::test]
async fn a_put_blob_drops_in_an_unhosted_space_whatever_peers_are_kept() {
    let alice = device(1).await;
    let kept = ["https://peer.example".to_owned()];

    let hosted = alice.create_space().await.unwrap();
    let event = EventId(*hosted.id().as_bytes());
    alice.engine().keep_peer_hints(&event, &kept).await.unwrap();
    let blobs = hosted.create_blobs().unwrap();
    let id = blobs.put(Some("a"), b"bytes").await.unwrap();
    assert!(
        matches!(blobs.drop_local(id).await, Err(Error::NotAllowed(_))),
        "a space with a peer keeps what no peer holds yet"
    );

    let unhosted = alice.create_unhosted_space().await.unwrap();
    let event = EventId(*unhosted.id().as_bytes());
    alice.engine().keep_peer_hints(&event, &kept).await.unwrap();
    assert!(
        alice
            .engine()
            .kept_peers(&event)
            .await
            .unwrap_or_default()
            .hints
            .is_empty(),
        "no peer is kept for an unhosted space"
    );
    let blobs = unhosted.create_blobs().unwrap();
    let id = blobs.put(Some("a"), b"bytes").await.unwrap();
    blobs.drop_local(id).await.unwrap();
    assert_eq!(blobs.local(id).await.unwrap().bytes, 0);
    alice.close().await.unwrap();
}

/// A member's acknowledgement makes a change in an unhosted space durable
/// from the mark: even once a peer acknowledged something of the space,
/// which in another space would leave only a peer's acknowledgement
/// counting (ext-unhosted-spaces.md, "Durability").
#[tokio::test]
async fn a_member_acknowledgement_counts_in_an_unhosted_space_from_the_mark() {
    use crate::outbox::Acknowledger;
    let alice = device(2).await;
    for (unhosted, durable) in [(false, false), (true, true)] {
        let space = if unhosted {
            alice.create_unhosted_space().await.unwrap()
        } else {
            alice.create_space().await.unwrap()
        };
        let event = EventId(*space.id().as_bytes());
        let engine = alice.engine();
        engine
            .acknowledge(event, Acknowledger::Peer([9; 32]), &[])
            .await
            .unwrap();
        let pending = engine.outbox(&event).await;
        assert!(!pending.is_empty());
        engine
            .acknowledge(event, Acknowledger::Member([8; 32]), &pending)
            .await
            .unwrap();
        assert_eq!(
            engine.outbox(&event).await.is_empty(),
            durable,
            "{unhosted}"
        );
    }
    alice.close().await.unwrap();
}

#[cfg(all(feature = "iroh", feature = "sqlite", feature = "adapter-loro"))]
mod leaving {
    //! An administrator's leave in an unhosted space with no member to
    //! hold its removal in time, and the later leave that finishes
    //! (ext-unhosted-spaces.md, "Leaving").

    use crate::{Device, Error, HistoryMode, Level, Options, Space, Storage};
    use frasil_crypto::device::DeviceId;
    use frasil_events::EventId;
    use std::future::Future;
    use std::time::Duration;

    const DEADLINE: Duration = Duration::from_secs(90);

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

    async fn open(storage: Storage, key: u8) -> Device {
        Device::open_with(
            storage,
            &[key; 32],
            Options::new().loopback().never_restored(),
        )
        .await
        .expect("a device")
    }

    async fn joined(space: &Space, newcomer: &Device) -> Space {
        let invitation = space
            .invite_with(
                Level::Write,
                HistoryMode::WithHistory,
                "host",
                |_, _| async { true },
            )
            .await
            .unwrap();
        let theirs = within(newcomer.join(invitation.text(), "newcomer", |_, _| async { true }))
            .await
            .unwrap();
        within(invitation.admitted()).await.unwrap();
        until(|| async { space.connected_members().contains(&newcomer.id()) }).await;
        theirs
    }

    /// Bob, an administrator, signs his removal while the only member his
    /// device counts as connected never takes it: the call fails after 30
    /// seconds, the space stays, read-only. Once Alice is connected again,
    /// leaving again finishes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_leave_no_member_holds_in_time_fails_and_a_later_one_finishes() {
        let dir =
            std::env::temp_dir().join(format!("frasil-unhosted-leave-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let alice = open(Storage::Directory(dir.clone()), 31).await;
        let bob = open(Storage::Memory, 32).await;
        let space = alice.create_unhosted_space().await.unwrap();
        let bobs = joined(&space, &bob).await;
        space.raise(bob.id(), 1).await.unwrap();
        until(|| async { bobs.level().await == Some(Level::Administer) }).await;
        within(space.wait_durable(DEADLINE)).await.unwrap();
        let alice_id = DeviceId(*alice.id().as_bytes());
        alice.close().await.unwrap();
        until(|| async { bobs.connected_members().is_empty() }).await;

        // Alice counts as connected on Bob's side, and takes nothing.
        let event = EventId(*space.id().as_bytes());
        bob.engine().links().attach(event, Some(alice_id));
        let failed = within(bobs.leave()).await;
        assert!(matches!(failed, Err(Error::Connection(_))), "{failed:?}");
        assert!(bob.space(space.id()).await.is_ok(), "the space stays");
        assert_eq!(bobs.level().await, None, "read-only from the removal on");
        bob.engine().links().detach(&event, Some(alice_id));

        // Alice again: a later leave finishes once she holds the removal.
        let alice = open(Storage::Directory(dir.clone()), 31).await;
        let spaces = alice.space(space.id()).await.unwrap();
        within(bobs.leave()).await.unwrap();
        assert!(bob.space(space.id()).await.is_err(), "Bob forgot the space");
        until(|| async {
            spaces
                .members()
                .await
                .unwrap()
                .iter()
                .all(|member| member.id != bob.id())
        })
        .await;
        alice.close().await.unwrap();
        bob.close().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A person's new device on a direct connection is handed the welcomes of
/// the person's unhosted spaces after every other's, whatever the spaces'
/// IDs, so that a device that reads welcome keys 1 to 9 only takes every
/// hosted space before it refuses the first unhosted one
/// (ext-unhosted-spaces.md, "Admission and welcomes").
#[cfg(all(feature = "iroh", feature = "adapter-loro"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_on_a_direct_connection_takes_unhosted_spaces_last() {
    use crate::member::hooks;
    use std::time::Duration;
    let options = || Options::new().loopback().never_restored();
    let desktop = Device::open_with(Storage::Memory, &[70; 32], options())
        .await
        .unwrap();
    let person = desktop.make_person(&[70; 32]).await.unwrap();
    let hosted = desktop.create_space().await.unwrap();
    // An unhosted space whose ID sorts before the hosted one's, which the
    // device's own order of spaces would hand over first.
    let unhosted = loop {
        let space = desktop.create_unhosted_space().await.unwrap();
        if space.id().as_bytes() < hosted.id().as_bytes() {
            break space;
        }
    };
    let laptop = Device::open_with(Storage::Memory, &[71; 32], options())
        .await
        .unwrap();
    let invitation = desktop
        .invite_device("Desktop", |_, _| async { true })
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(60),
        laptop.join_person(
            invitation.text(),
            person,
            "Laptop",
            &[71; 32],
            |_, _| async { true },
        ),
    )
    .await
    .expect("within the deadline")
    .unwrap();
    let me = desktop.engine().device_id();
    let order: Vec<(EventId, bool, bool)> = hooks::WELCOMED
        .lock()
        .unwrap()
        .iter()
        .filter(|(by, ..)| *by == me)
        .map(|(_, space, key_10, peers)| (*space, *key_10, *peers))
        .collect();
    let at = |space: &crate::Space| {
        order
            .iter()
            .position(|(id, ..)| id.0 == *space.id().as_bytes())
            .expect("welcomed")
    };
    assert!(at(&hosted) < at(&unhosted), "{order:?}");
    // Key 10 on the unhosted space's welcome alone, which names no peer.
    assert!(order[at(&unhosted)].1);
    assert!(!order[at(&unhosted)].2);
    assert!(!order[at(&hosted)].1);
    desktop.close().await.unwrap();
    laptop.close().await.unwrap();
}

/// Every writer of a welcome to an unhosted space sets key 10 and names no
/// peer (admission.md, "The welcome"): the nearby code's Result, and the
/// welcome a grant with no code keeps waiting for a member connection.
/// The direct new-device route is checked beside its order above; the
/// routes through a peer refuse an unhosted space before they write one.
#[cfg(all(feature = "iroh", feature = "adapter-loro"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_welcome_to_an_unhosted_space_carries_key_10_and_names_no_peer() {
    use crate::member::hooks;
    use crate::{HistoryMode, Level};
    use std::time::Duration;
    let options = || Options::new().loopback().never_restored();
    let alice = Device::open_with(Storage::Memory, &[72; 32], options())
        .await
        .unwrap();
    let bob = Device::open_with(Storage::Memory, &[73; 32], options())
        .await
        .unwrap();
    let carol = Device::open_with(Storage::Memory, &[74; 32], options())
        .await
        .unwrap();
    let space = alice.create_unhosted_space().await.unwrap();
    // A peer the device keeps for the space, which a welcome must not name.
    let event = EventId(*space.id().as_bytes());
    let _ = alice
        .engine()
        .keep_peer_hints(&event, &["https://peer.example".to_owned()])
        .await;
    let invitation = space
        .invite_with(
            Level::Write,
            HistoryMode::WithHistory,
            "host",
            |_, _| async { true },
        )
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(60),
        bob.join(invitation.text(), "newcomer", |_, _| async { true }),
    )
    .await
    .expect("within the deadline")
    .unwrap();
    let me = alice.engine().device_id();
    let nearby: Vec<(bool, bool)> = hooks::WELCOMED
        .lock()
        .unwrap()
        .iter()
        .filter(|(by, at, ..)| *by == me && *at == event)
        .map(|(_, _, key_10, peers)| (*key_10, *peers))
        .collect();
    assert_eq!(nearby, vec![(true, false)], "the nearby code's Result");

    // A grant with no code, through a space Carol shares with Alice.
    let known = alice.create_space().await.unwrap();
    let invitation = known
        .invite_with(
            Level::Write,
            HistoryMode::WithHistory,
            "host",
            |_, _| async { true },
        )
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(60),
        carol.join(invitation.text(), "newcomer", |_, _| async { true }),
    )
    .await
    .expect("within the deadline")
    .unwrap();
    space
        .admit_member(known.id(), carol.id(), Level::Write)
        .await
        .unwrap();
    let carols = frasil_crypto::device::DeviceId(*carol.id().as_bytes());
    let sealed = alice
        .engine()
        .waiting_sealed(&carols, &event)
        .expect("the welcome waits");
    let welcome = carol.engine().open_welcome(&sealed).unwrap();
    assert!(welcome.unhosted, "the waiting welcome carries key 10");
    assert!(welcome.peers.is_empty(), "and names no peer");
    for device in [alice, bob, carol] {
        device.close().await.unwrap();
    }
}
