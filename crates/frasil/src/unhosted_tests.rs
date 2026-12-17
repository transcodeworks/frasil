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
    #[tokio::test]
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
        // Nothing crosses a network while the leave waits out its 30
        // seconds, which the paused clock passes at once.
        tokio::time::pause();
        let failed = within(bobs.leave()).await;
        tokio::time::resume();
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

    /// Bob, an administrator, signs his removal and no member holds it in
    /// time; he restarts, connects to Alice, and only then leaves again.
    /// His log says he is leaving, so after the restart each attach of the
    /// space stays for his removal, as before it: Alice takes the removal
    /// and acknowledges it there, and the leave finishes well within its
    /// 30 seconds (ext-unhosted-spaces.md, "Leaving").
    #[tokio::test]
    async fn a_leave_after_a_restart_and_a_connection_finishes() {
        use frasil_transport::ticket::TicketKind;
        let root = std::env::temp_dir().join(format!(
            "frasil-unhosted-leave-restart-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let (alice_dir, bob_dir) = (root.join("alice"), root.join("bob"));
        std::fs::create_dir_all(&alice_dir).unwrap();
        std::fs::create_dir_all(&bob_dir).unwrap();
        let alice = open(Storage::Directory(alice_dir.clone()), 33).await;
        let bob = open(Storage::Directory(bob_dir.clone()), 34).await;
        let space = alice.create_unhosted_space().await.unwrap();
        let bobs = joined(&space, &bob).await;
        // A hosted space both hold, whose attach says they are connected.
        let shared = alice.create_space().await.unwrap();
        let bob_shared = joined(&shared, &bob).await;
        space.raise(bob.id(), 1).await.unwrap();
        until(|| async { bobs.level().await == Some(Level::Administer) }).await;
        within(space.wait_durable(DEADLINE)).await.unwrap();
        within(shared.wait_durable(DEADLINE)).await.unwrap();
        let alice_id = DeviceId(*alice.id().as_bytes());
        alice.close().await.unwrap();
        drop((space, shared));
        until(|| async { bobs.connected_members().is_empty() }).await;
        let event = EventId(*bobs.id().as_bytes());
        bob.engine().links().attach(event, Some(alice_id));
        // No deadline of the test's own here: the paused clock also jumps
        // while the store's thread writes, and would pass it.
        tokio::time::pause();
        let failed = bobs.leave().await;
        tokio::time::resume();
        assert!(matches!(failed, Err(Error::Connection(_))), "{failed:?}");
        bob.engine().links().detach(&event, Some(alice_id));
        let (id, shared_id) = (bobs.id(), bob_shared.id());
        bob.close().await.unwrap();
        drop((bobs, bob_shared, bob));

        // Both open again, and Bob connects to Alice before he leaves.
        let alice = open(Storage::Directory(alice_dir.clone()), 33).await;
        let bob = open(Storage::Directory(bob_dir.clone()), 34).await;
        let spaces = alice.space(id).await.unwrap();
        let bobs = bob.space(id).await.unwrap();
        assert_eq!(bobs.level().await, None, "still read-only");
        // Leaving still, from his log: each attach of the space stays for
        // the removal, as before the restart.
        assert!(bob.engine().is_leaving(&event).await);
        let ticket = alice.node().await.unwrap().ticket(TicketKind::Member);
        bob.node()
            .await
            .unwrap()
            .dial(&ticket, vec![event, EventId(*shared_id.as_bytes())])
            .await
            .unwrap();
        let bob_shared = bob.space(shared_id).await.unwrap();
        until(|| async { bob_shared.connected_members().contains(&alice.id()) }).await;
        // The connection offers the space again, and Alice takes the
        // removal on it before Bob calls.
        until(|| async {
            spaces
                .members()
                .await
                .unwrap()
                .iter()
                .all(|member| member.id != bob.id())
        })
        .await;
        let started = std::time::Instant::now();
        within(bobs.leave()).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(25),
            "{:?}",
            started.elapsed()
        );
        assert!(bob.space(id).await.is_err(), "Bob forgot the space");
        alice.close().await.unwrap();
        bob.close().await.unwrap();
        let _ = std::fs::remove_dir_all(&root);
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
    // An unhosted space whose ID sorts before a hosted space's, which the
    // device's own order of spaces would hand over first. Each round makes
    // one of each, and their IDs sort that way with a probability of one
    // half. A pair that does not is forgotten, so that the device holds the
    // same spaces whatever the number of rounds, and each round costs the
    // same: every space the person writes in is handed over in the join,
    // at a cost that grows with their number.
    let (hosted, unhosted) = 'rounds: {
        for _ in 0..64 {
            let unhosted = desktop.create_unhosted_space().await.unwrap();
            let hosted = desktop.create_space().await.unwrap();
            if unhosted.id().as_bytes() < hosted.id().as_bytes() {
                break 'rounds (hosted, unhosted);
            }
            unhosted.forget().await.unwrap();
            hosted.forget().await.unwrap();
        }
        panic!("no round in 64 sorted the unhosted space first");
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
    // Every welcome with key 10 after every welcome without it.
    assert!(
        order
            .iter()
            .skip_while(|(_, key_10, _)| !key_10)
            .all(|(_, key_10, _)| *key_10),
        "{order:?}"
    );
    // Key 10 on the unhosted space's welcome alone, which names no peer.
    assert!(order[at(&unhosted)].1);
    assert!(!order[at(&unhosted)].2);
    assert!(!order[at(&hosted)].1);
    desktop.close().await.unwrap();
    laptop.close().await.unwrap();
}

/// Every writer of a welcome to an unhosted space sets key 10 and names no
/// peer (admission.md, "The welcome"), even where the device keeps a peer
/// hint for the space. Of the seven writers, this checks the nearby and
/// setup codes' Result, and the waiting welcome that a grant with no code
/// seals, which a grant of a person and a person's new device admitted
/// through a peer seal too (`Engine::seal_welcomes`). The direct
/// new-device route is checked beside its order above. The three routes
/// through a peer write none: the exchange through a peer's mailbox and the
/// batch through a peer refuse the space (`calls_that_need_a_peer_refuse_at_once`
/// in `tests/it/unhosted.rs`), and a welcome request for it is answered
/// through no peer (`client::person_grants::unhosted_requests`).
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

/// A space file of an unhosted space, read by keys: the device follows the
/// space by a route that presents nothing to a peer before it has read the
/// genesis the file carries, and nothing after (ext-unhosted-spaces.md,
/// "Before the genesis" and "Space files").
#[cfg(all(feature = "space-files", feature = "adapter-loro"))]
#[tokio::test]
async fn a_space_file_is_imported_by_a_route_that_shows_peers_nothing() {
    use crate::space_files::{Export, Opened};
    use crate::{Space, SpaceFile, SpaceFileFormat};

    struct Notes;
    impl SpaceFileFormat for Notes {
        const KIND: &'static str = "example.notes";
        type Opened = Space;
        async fn open(space: Space) -> crate::Result<Space> {
            Ok(space)
        }
    }

    let alice = device(75).await;
    let space = alice.create_unhosted_space().await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "carried"))
        .await
        .unwrap();
    let file = SpaceFile::<Notes>::export(&space, Export::default())
        .await
        .unwrap();
    let dan = device(76).await;
    let Opened::Reading(dans) = SpaceFile::<Notes>::import_bytes(&dan, file.bytes(), None)
        .await
        .unwrap()
    else {
        panic!("a reader by keys");
    };
    let event = EventId(*space.id().as_bytes());
    let shown: Vec<bool> = crate::space_file::SHOWN_BEFORE_EVENTS
        .lock()
        .unwrap()
        .iter()
        .filter(|(at, _)| *at == event)
        .map(|(_, shown)| *shown)
        .collect();
    assert_eq!(shown, vec![false], "nothing shown before the genesis");
    assert!(dans.is_unhosted().await);
    assert!(!dan.engine().spaces_for_peers().await.contains(&event));
    for device in [alice, dan] {
        device.close().await.unwrap();
    }
}
