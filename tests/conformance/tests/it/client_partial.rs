//! A partial replica beside a full one, through a peer on loopback
//! (units.md, "Partial replicas"): the partial device holds its space's
//! frame and the documents it opens, witnesses what its frame cites
//! beyond them, reads and writes its documents, judges every event it
//! holds as the full device does, and places a document it witnessed
//! once it opens it. Every wait has a deadline.
#![cfg(feature = "partial-replicas")]

use frasil::{Device, Document, Error, HistoryMode, Level, Options, Space, Storage, StreamId};
use frasil_conformance::spawn_loopback;
use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

/// Waits until `check` holds, polling.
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

async fn device(key: u8, options: Options) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], options.loopback())
        .await
        .expect("a device")
}

/// Admits `newcomer` to `space` through an exchange mailbox at the peer.
async fn admit(space: &Space, newcomer: &Device, origin: &str, level: Level) -> Space {
    let joining = within(newcomer.join_via_peer(origin, "newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(space.admit(joining.text(), level, "host", |_, _| async { true }))
        .await
        .unwrap();
    within(joining.joined()).await.unwrap()
}

/// The document once it reads `text`.
async fn document_reading(space: &Space, id: StreamId, text: &str) -> Document {
    within(async {
        loop {
            if let Ok(document) = space.document(id).await
                && document.text("body").await.unwrap() == text
            {
                break document;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
}

/// Each event the device placed, with its verdict.
async fn verdicts(device: &Device, space: &Space) -> BTreeMap<[u8; 32], String> {
    device
        .engine()
        .read(&frasil_events::EventId(*space.id().as_bytes()), |replica| {
            replica
                .log()
                .map(|log| {
                    log.canonical()
                        .into_iter()
                        .map(|id| (id.0, format!("{:?}", replica.status(&id))))
                        .collect()
                })
                .unwrap_or_default()
        })
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_replica_agrees_with_a_full_one() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1, Options::new()).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let alpha = space.create_document().unwrap();
    alpha
        .edit(|doc| doc.get_text("body").insert(0, "Alpha"))
        .await
        .unwrap();
    let beta = space.create_document().unwrap();
    beta.edit(|doc| doc.get_text("body").insert(0, "Beta"))
        .await
        .unwrap();
    let carol = device(3, Options::new()).await;
    admit(&space, &carol, &peer.origin, Level::Write).await;

    // Bob's device is partial: it holds the frame, and no document yet.
    let bob = device(2, Options::new().partial()).await;
    let bobs_space = admit(&space, &bob, &peer.origin, Level::Write).await;
    assert!(bob.engine().is_partial());
    assert!(bobs_space.streams().await.unwrap().is_empty());

    // He opens Alpha and reads it; Beta stays out.
    let bobs_alpha = document_reading(&bobs_space, alpha.id(), "Alpha").await;
    let held: Vec<StreamId> = bobs_space
        .streams()
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(held, vec![alpha.id()]);

    // Alice edits both, then removes Carol: the removal cites Beta's
    // change, which Bob witnesses to place it.
    alpha
        .edit(|doc| doc.get_text("body").insert(5, " one"))
        .await
        .unwrap();
    beta.edit(|doc| doc.get_text("body").insert(4, " two"))
        .await
        .unwrap();
    space.remove(carol.id()).await.unwrap();
    document_reading(&bobs_space, alpha.id(), "Alpha one").await;
    until(|| async {
        !bobs_space
            .members()
            .await
            .unwrap()
            .iter()
            .any(|member| member.id == carol.id())
    })
    .await;

    // Bob writes in Alpha; Alice reads it.
    bobs_alpha
        .edit(|doc| doc.get_text("body").insert(9, " three"))
        .await
        .unwrap();
    document_reading(&space, alpha.id(), "Alpha one three").await;

    // Every event Bob holds has the verdict Alice gives it, and his
    // roster is hers.
    until(|| async {
        let partial = verdicts(&bob, &bobs_space).await;
        let full = verdicts(&alice, &space).await;
        partial
            .iter()
            .all(|(id, verdict)| full.get(id) == Some(verdict))
    })
    .await;
    assert_eq!(
        bobs_space.members().await.unwrap(),
        space.members().await.unwrap()
    );
    assert!(
        verdicts(&bob, &bobs_space).await.len() < verdicts(&alice, &space).await.len(),
        "the partial replica holds less"
    );

    // Beta's change is witnessed, never placed.
    let witnessed = bob
        .engine()
        .read(&frasil_events::EventId(*space.id().as_bytes()), |replica| {
            replica.log().map_or(0, |log| log.witnesses().count())
        })
        .await
        .unwrap();
    assert!(witnessed > 0, "Bob witnesses what the removal cites");

    // Bob opens Beta: what he witnessed is placed, the rest fetched.
    document_reading(&bobs_space, beta.id(), "Beta two").await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    carol.close().await.unwrap();
    peer.shutdown().await;
}

/// A partial replica is caught up with its peer though the peer lists the
/// head of a document it does not hold: it holds that head as a witness,
/// which counts. After a new exchange, which lists the peer's heads again,
/// the wait returns, with the document it holds as the full device wrote
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_replica_is_caught_up_over_streams_it_does_not_hold() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1, Options::new()).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let alpha = space.create_document().unwrap();
    alpha
        .edit(|doc| doc.get_text("body").insert(0, "Alpha"))
        .await
        .unwrap();
    let beta = space.create_document().unwrap();
    beta.edit(|doc| doc.get_text("body").insert(0, "Beta"))
        .await
        .unwrap();
    let bob = device(2, Options::new().partial()).await;
    let bobs_space = admit(&space, &bob, &peer.origin, Level::Write).await;
    assert!(bob.engine().is_partial());
    document_reading(&bobs_space, alpha.id(), "Alpha").await;

    // Alice writes in both; the last change, and so a head at the peer,
    // is Beta's, which Bob does not hold.
    alpha
        .edit(|doc| doc.get_text("body").insert(5, " one"))
        .await
        .unwrap();
    beta.edit(|doc| doc.get_text("body").insert(4, " two"))
        .await
        .unwrap();
    within(space.wait_durable(DEADLINE)).await.unwrap();
    document_reading(&bobs_space, alpha.id(), "Alpha one").await;

    // A new exchange: the peer lists its heads again.
    bobs_space.pause_sync();
    assert_eq!(
        bobs_space.sync_status().await.state,
        frasil::SyncState::Away
    );
    bobs_space.resume_sync();
    let status = within(bobs_space.wait_caught_up(DEADLINE)).await.unwrap();
    assert!(status.caught_up_with_peer(), "{status:?}");
    let held: Vec<StreamId> = bobs_space
        .streams()
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(held, vec![alpha.id()], "Beta stays out");

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_replica_joins_with_history_over_streams_it_does_not_hold() {
    let alice = device(10, Options::new()).await;
    let space = alice.create_space().await.unwrap();
    // Several streams, so that the approver's heads are units a partial
    // replica only witnesses.
    let mut documents = Vec::new();
    for text in ["Alpha", "Beta", "Gamma"] {
        let document = space.create_document().unwrap();
        document
            .edit(|doc| doc.get_text("body").insert(0, text))
            .await
            .unwrap();
        documents.push(document);
    }
    let bob = device(11, Options::new().partial()).await;
    let invitation = space
        .invite_with(
            Level::Write,
            HistoryMode::WithHistory,
            "Alice",
            |_, _| async { true },
        )
        .await
        .unwrap();
    let bobs_space = within(bob.join(invitation.text(), "Bob", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();
    assert!(bobs_space.streams().await.unwrap().is_empty());
    document_reading(&bobs_space, documents[1].id(), "Beta").await;
}

/// Alice, Bob and Carol, a partial administrator, through the peer; Alice
/// writes in a document Carol never opens and removes Bob, citing her last
/// change there, which Carol only witnesses. Returns Alice's space,
/// Carol's, the document, and the removal.
async fn removal_seen_by_a_partial_administrator(
    origin: &str,
    alice: &Device,
    bob: &Device,
    carol: &Device,
    changes: usize,
) -> (Space, Space, Document, frasil_events::EventId) {
    let space = alice.create_space().await.unwrap();
    alice.connect(origin).await.unwrap();
    admit(&space, bob, origin, Level::Write).await;
    let joining = within(carol.join_via_peer(origin, "carol", |_, _| async { true }))
        .await
        .unwrap();
    within(space.admit_administrator(
        joining.text(),
        10,
        HistoryMode::WithHistory,
        "host",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    let carols_space = within(joining.joined()).await.unwrap();
    let other = space.create_document().unwrap();
    for line in ["1", "2", "3"].into_iter().take(changes) {
        other
            .edit(|doc| doc.get_text("body").insert(0, line))
            .await
            .unwrap();
    }
    space.remove(bob.id()).await.unwrap();
    let removal = alice
        .engine()
        .read(&event_id(&space), |replica| {
            replica.log().unwrap().latest(&alice.engine().device_id())
        })
        .await
        .unwrap()
        .unwrap();
    until(|| async {
        !carols_space
            .members()
            .await
            .unwrap()
            .iter()
            .any(|member| member.id == bob.id())
    })
    .await;
    (space, carols_space, other, removal)
}

fn event_id(space: &Space) -> frasil_events::EventId {
    frasil_events::EventId(*space.id().as_bytes())
}

/// Carol admits a new device "from now on", once her device has synced
/// as it must first: the admission reaches Alice
/// through the peer and follows the removal there, and Bob, handed all
/// Carol signed, holds none of its keys.
async fn admits_after_the_removal(
    alice: &Device,
    bob: &Device,
    carol: &Device,
    space: &Space,
    removal: frasil_events::EventId,
    key: u8,
) {
    let id = event_id(space);
    let dave = device(key, Options::new()).await;
    let admitting = once_synced(|| {
        carol.engine().grant_device(
            id,
            dave.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            frasil_space::Via::Code,
        )
    })
    .await;
    until(|| async {
        alice
            .engine()
            .read(&id, |replica| replica.log().unwrap().contains(admitting))
            .await
            .unwrap()
    })
    .await;
    bob.engine()
        .ingest(id, carol.engine().events(&id).await)
        .await
        .unwrap();
    let held = bob
        .engine()
        .read(&id, |replica| replica.secrets_held(&admitting))
        .await
        .unwrap();
    assert!(!held, "Bob, removed, holds the keys of the admission");
    let follows = alice
        .engine()
        .read(&id, |replica| {
            replica.log().unwrap().precedes(removal, admitting)
        })
        .await
        .unwrap();
    assert!(follows, "the admission does not follow the removal");
    dave.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_administrator_opening_a_document_keeps_a_removal() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(20, Options::new()).await;
    let bob = device(21, Options::new()).await;
    let carol = device(22, Options::new().partial()).await;
    let (space, carols_space, other, removal) =
        removal_seen_by_a_partial_administrator(&peer.origin, &alice, &bob, &carol, 3).await;

    // Offline, Carol opens the document: the change the removal cites
    // waits for the two before it, and the removal stays.
    carols_space.pause_sync();
    carol
        .engine()
        .hold_stream(event_id(&space), *other.id().as_bytes())
        .await
        .unwrap();
    assert!(
        !carols_space
            .members()
            .await
            .unwrap()
            .iter()
            .any(|member| member.id == bob.id()),
        "opening the document brought Bob back"
    );
    assert!(carols_space.is_write_ready().await);
    carols_space.resume_sync();
    admits_after_the_removal(&alice, &bob, &carol, &space, removal, 23).await;
    document_reading(&carols_space, other.id(), "321").await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    carol.close().await.unwrap();
    peer.shutdown().await;
}

/// Carol, a partial administrator on a store that is never restored, so
/// that only the removal decides, writes a line in a document of her own
/// and sees Alice remove Bob; she is then read back from her store. With
/// `at_rest` false, her store keeps no witness, as one written before it
/// kept them. She connects at once when `online`, and otherwise first
/// edits offline.
async fn reopened(name: &str, keys: u8, at_rest: bool, online: bool) {
    let peer = spawn_loopback().await.unwrap();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    let key = [keys; 32];
    let options = || Options::new().partial().never_restored().loopback();
    let alice = device(keys, Options::new()).await;
    let bob = device(keys + 1, Options::new()).await;
    let carol = Device::open_with(Storage::directory(&dir), &key, options())
        .await
        .unwrap();
    carol.engine().keep_witnesses_in_memory(!at_rest);
    let (space, carols_space, _, removal) =
        removal_seen_by_a_partial_administrator(&peer.origin, &alice, &bob, &carol, 1).await;
    let mine = carols_space.create_document().unwrap();
    mine.edit(|doc| doc.get_text("body").insert(0, "c"))
        .await
        .unwrap();
    document_reading(&space, mine.id(), "c").await;
    carol.close().await.unwrap();

    let carol = Device::open_with(Storage::directory(&dir), &key, options())
        .await
        .unwrap();
    carol.engine().keep_witnesses_in_memory(!at_rest);
    let carols_space = carol.space(space.id()).await.unwrap();
    if online {
        carol.connect(&peer.origin).await.unwrap();
    }
    let bob_is_in = || async {
        carols_space
            .members()
            .await
            .unwrap()
            .iter()
            .any(|member| member.id == bob.id())
    };
    let dave = device(keys + 3, Options::new()).await;
    if at_rest {
        // The removal is read back placed.
        assert!(!bob_is_in().await, "Bob is back after the restart");
        assert!(carols_space.is_write_ready().await);
    } else if !online {
        // It waits for the change it cites, which she held in memory only:
        // she signs nothing that changes the roster or hands out keys, and
        // she may still edit.
        assert!(carols_space.is_write_ready().await);
        assert_eq!(
            carols_space.remove(bob.id()).await,
            Err(Error::SyncBeforeWriting)
        );
        assert_eq!(
            carol
                .engine()
                .grant_device(
                    event_id(&space),
                    dave.engine().public_keys().clone(),
                    Level::Write,
                    HistoryMode::FromNowOn,
                    frasil_space::Via::Code,
                )
                .await
                .map(|_| ()),
            Err(Error::SyncBeforeWriting)
        );
    }
    // She edits, offline or not. Read back offline from a store without
    // the witness, her document's only change came after the removal and
    // waits with it, so the document does not show yet: she starts
    // another.
    let (edited, reads) = if !at_rest && !online {
        let fresh = carols_space.create_document().unwrap();
        fresh
            .edit(|doc| doc.get_text("body").insert(0, "e"))
            .await
            .unwrap();
        (fresh.id(), "e")
    } else {
        carols_space
            .document(mine.id())
            .await
            .unwrap()
            .edit(|doc| doc.get_text("body").insert(0, "e"))
            .await
            .unwrap();
        (mine.id(), "ec")
    };
    if !online {
        carol.connect(&peer.origin).await.unwrap();
    }
    within(carols_space.wait_write_ready(DEADLINE))
        .await
        .unwrap();
    until(|| async { !bob_is_in().await }).await;
    document_reading(&space, edited, reads).await;
    admits_after_the_removal(&alice, &bob, &carol, &space, removal, keys + 4).await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    carol.close().await.unwrap();
    dave.close().await.unwrap();
    peer.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reopened_partial_administrator_keeps_its_removal_offline() {
    reopened("partial-reopened-offline", 30, true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reopened_partial_administrator_keeps_its_removal_online() {
    reopened("partial-reopened-online", 40, true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_store_edits_offline_and_admits_once_its_removal_is_placed_again() {
    reopened("partial-reopened-old", 50, false, false).await;
}

/// Admits `newcomer` to `space` as an administrator through an exchange
/// mailbox at the peer.
async fn admit_administrator(space: &Space, newcomer: &Device, origin: &str) -> Space {
    let joining = within(newcomer.join_via_peer(origin, "newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(space.admit_administrator(
        joining.text(),
        10,
        HistoryMode::WithHistory,
        "host",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    let joined = within(joining.joined()).await.unwrap();
    until(|| async { joined.level().await == Some(Level::Administer) }).await;
    joined
}

/// A partial device on a store in `dir` that keeps no witness, as one
/// written before stores kept them, and is never restored.
async fn partial_on(dir: &std::path::Path, key: u8) -> Device {
    let device = Device::open_with(
        Storage::directory(dir),
        &[key; 32],
        Options::new().partial().never_restored().loopback(),
    )
    .await
    .unwrap();
    device.engine().keep_witnesses_in_memory(true);
    device
}

/// Whether `member` is in `space`'s roster on this device.
async fn is_member(space: &Space, member: frasil::MemberId) -> bool {
    space
        .members()
        .await
        .unwrap()
        .iter()
        .any(|listed| listed.id == member)
}

/// Retries `attempt` while it reports that the device must sync first.
async fn once_synced<T, Fut>(mut attempt: impl FnMut() -> Fut) -> T
where
    Fut: Future<Output = Result<T, Error>>,
{
    within(async {
        loop {
            match attempt().await {
                Err(Error::SyncBeforeWriting) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                other => break other.unwrap(),
            }
        }
    })
    .await
}

/// Whether `device`, handed every event `from` holds of `space`, holds the
/// keys of `event`.
async fn holds_keys_of(
    device: &Device,
    from: &Device,
    space: frasil_events::EventId,
    event: frasil_events::EventId,
) -> bool {
    device
        .engine()
        .ingest(space, from.engine().events(&space).await)
        .await
        .unwrap();
    device
        .engine()
        .read(&space, |replica| replica.secrets_held(&event))
        .await
        .unwrap()
}

/// Alice and Erin, two administrators, each remove a writer without
/// knowing of the other, citing changes of documents Carol never opens,
/// and Carol, a partial administrator, receives both through the peer.
/// Read back offline from a store that kept no witness, she edits, but
/// changes no member and no key until a sync places both removals again;
/// what she then signs reaches neither removed writer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_store_changes_no_members_until_concurrent_removals_are_placed_again() {
    let peer = spawn_loopback().await.unwrap();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("partial-concurrent-removals");
    let _ = std::fs::remove_dir_all(&dir);
    let alice = device(60, Options::new()).await;
    let bob = device(61, Options::new()).await;
    let erin = device(62, Options::new()).await;
    let zed = device(63, Options::new()).await;
    let carol = partial_on(&dir, 64).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    admit(&space, &bob, &peer.origin, Level::Write).await;
    admit(&space, &zed, &peer.origin, Level::Write).await;
    let erins_space = admit_administrator(&space, &erin, &peer.origin).await;
    let carols_space = admit_administrator(&space, &carol, &peer.origin).await;
    let mine = carols_space.create_document().unwrap();
    mine.edit(|doc| doc.get_text("body").insert(0, "c"))
        .await
        .unwrap();
    document_reading(&space, mine.id(), "c").await;
    until(|| async { is_member(&erins_space, carol.id()).await }).await;

    // Neither administrator sees the other's removal before signing it,
    // and Carol receives both together.
    for paused in [&space, &erins_space, &carols_space] {
        paused.pause_sync();
    }
    for (by, removed) in [(&space, &bob), (&erins_space, &zed)] {
        let other = by.create_document().unwrap();
        for line in ["1", "2", "3"] {
            other
                .edit(|doc| doc.get_text("body").insert(0, line))
                .await
                .unwrap();
        }
        by.remove(removed.id()).await.unwrap();
    }
    space.resume_sync();
    erins_space.resume_sync();
    until(|| async {
        !is_member(&space, zed.id()).await && !is_member(&erins_space, bob.id()).await
    })
    .await;
    carols_space.resume_sync();
    until(|| async {
        !is_member(&carols_space, bob.id()).await && !is_member(&carols_space, zed.id()).await
    })
    .await;
    carol.close().await.unwrap();

    let carol = partial_on(&dir, 64).await;
    let carols_space = carol.space(space.id()).await.unwrap();
    let id = event_id(&space);
    let dave = device(65, Options::new()).await;
    let admission = || {
        carol.engine().grant_device(
            id,
            dave.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            frasil_space::Via::Code,
        )
    };
    assert!(carols_space.is_write_ready().await);
    assert_eq!(
        carols_space.remove(bob.id()).await,
        Err(Error::SyncBeforeWriting)
    );
    assert_eq!(admission().await.map(|_| ()), Err(Error::SyncBeforeWriting));
    assert_eq!(
        carol.engine().heal(id).await.map(|_| ()),
        Err(Error::SyncBeforeWriting)
    );
    let fresh = carols_space.create_document().unwrap();
    fresh
        .edit(|doc| doc.get_text("body").insert(0, "e"))
        .await
        .unwrap();

    carol.connect(&peer.origin).await.unwrap();
    // Once the removals' witnesses come back, the view waits for their
    // heights a moment, and meanwhile only the founder administers
    // (units.md, "Heights").
    let admitting = within(async {
        loop {
            match admission().await {
                Err(Error::SyncBeforeWriting | Error::NotAllowed(_)) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                other => break other.unwrap(),
            }
        }
    })
    .await;
    assert!(!is_member(&carols_space, bob.id()).await);
    assert!(!is_member(&carols_space, zed.id()).await);
    assert!(
        !holds_keys_of(&bob, &carol, id, admitting).await,
        "Bob, removed, holds the keys of the admission"
    );
    assert!(
        !holds_keys_of(&zed, &carol, id, admitting).await,
        "Zed, removed, holds the keys of the admission"
    );
    document_reading(&space, fresh.id(), "e").await;

    for device in [alice, bob, erin, zed, carol, dave] {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Carol, a partial device, administers a parent space and a restricted
/// space under it. Alice removes Bob from the parent, citing a
/// change Carol only witnesses, before the restricted space mirrors the
/// removal. Read back offline from a store that kept no witness, Carol
/// changes no member and no key of the restricted space, whose keys reach
/// the parent's members, until a sync places the removal again; her
/// rotation then reaches Bob nowhere.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restricted_space_changes_no_keys_until_its_parents_removal_is_placed_again() {
    let peer = spawn_loopback().await.unwrap();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("partial-restricted-parent");
    let _ = std::fs::remove_dir_all(&dir);
    let alice = device(70, Options::new()).await;
    let bob = device(71, Options::new()).await;
    let carol = partial_on(&dir, 72).await;
    let parent = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    admit(&parent, &bob, &peer.origin, Level::Write).await;
    let carols_parent = admit_administrator(&parent, &carol, &peer.origin).await;
    let restricted = parent.create_restricted().await.unwrap();
    admit(&restricted, &bob, &peer.origin, Level::Write).await;
    let carols_restricted = admit_administrator(&restricted, &carol, &peer.origin).await;
    assert_eq!(carols_restricted.level().await, Some(Level::Administer));

    restricted.pause_sync();
    let other = parent.create_document().unwrap();
    other
        .edit(|doc| doc.get_text("body").insert(0, "1"))
        .await
        .unwrap();
    parent.remove(bob.id()).await.unwrap();
    until(|| async { !is_member(&carols_parent, bob.id()).await }).await;
    carol.close().await.unwrap();

    let carol = partial_on(&dir, 72).await;
    let carols_restricted = carol.space(restricted.id()).await.unwrap();
    let id = event_id(&restricted);
    let dave = device(73, Options::new()).await;
    assert!(carols_restricted.is_write_ready().await);
    assert_eq!(
        carol.engine().heal(id).await.map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "a rotation of the restricted space"
    );
    assert_eq!(
        carol
            .engine()
            .grant_device(
                id,
                dave.engine().public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                frasil_space::Via::Code,
            )
            .await
            .map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "an admission to the restricted space"
    );
    let note = carols_restricted.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "n"))
        .await
        .unwrap();

    carol.connect(&peer.origin).await.unwrap();
    let rotation = once_synced(|| carol.engine().heal(id)).await;
    assert!(
        !holds_keys_of(&bob, &carol, id, rotation).await,
        "Bob, removed from the parent, holds the keys of the rotation"
    );
    restricted.resume_sync();
    document_reading(&restricted, note.id(), "n").await;

    for device in [alice, bob, carol, dave] {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Carol, a partial administrator whose store keeps the witness Alice's
/// removal of Bob rests on, has her store opened by a full device. That
/// device does not place the witness, so the removal waits: offline it
/// edits but changes no member. Once it connects, its sync places the
/// removal and ends the wait without the application doing anything, and
/// what it then signs gives Bob nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_store_opened_by_a_full_device_changes_no_members_until_synced() {
    let peer = spawn_loopback().await.unwrap();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("partial-opened-full");
    let _ = std::fs::remove_dir_all(&dir);
    let key = [80; 32];
    let alice = device(81, Options::new()).await;
    let bob = device(82, Options::new()).await;
    let carol = Device::open_with(
        Storage::directory(&dir),
        &key,
        Options::new().partial().never_restored().loopback(),
    )
    .await
    .unwrap();
    let (space, carols_space, _, removal) =
        removal_seen_by_a_partial_administrator(&peer.origin, &alice, &bob, &carol, 1).await;
    drop(carols_space);
    carol.close().await.unwrap();

    let carol = Device::open_with(
        Storage::directory(&dir),
        &key,
        Options::new().never_restored().loopback(),
    )
    .await
    .unwrap();
    let carols_space = carol.space(space.id()).await.unwrap();
    let id = event_id(&space);
    assert!(is_member(&carols_space, bob.id()).await);
    assert!(carols_space.is_write_ready().await);
    assert_eq!(
        carols_space.remove(bob.id()).await,
        Err(Error::SyncBeforeWriting)
    );
    let dave = device(83, Options::new()).await;
    let admission = || {
        carol.engine().grant_device(
            id,
            dave.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            frasil_space::Via::Code,
        )
    };
    assert_eq!(admission().await.map(|_| ()), Err(Error::SyncBeforeWriting));
    let note = carols_space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "n"))
        .await
        .unwrap();

    carol.connect(&peer.origin).await.unwrap();
    until(|| async { carol.engine().may_sign(&id).await }).await;
    assert!(!is_member(&carols_space, bob.id()).await);
    let admitting = admission().await.unwrap();
    assert!(
        !holds_keys_of(&bob, &carol, id, admitting).await,
        "Bob, removed, holds the keys of the admission"
    );
    until(|| async {
        alice
            .engine()
            .read(&id, |replica| replica.log().unwrap().contains(admitting))
            .await
            .unwrap()
    })
    .await;
    let follows = alice
        .engine()
        .read(&id, |replica| {
            replica.log().unwrap().precedes(removal, admitting)
        })
        .await
        .unwrap();
    assert!(follows, "the admission does not follow the removal");
    document_reading(&space, note.id(), "n").await;

    for device in [alice, bob, carol, dave] {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A team is granted to a project, and a restricted space is made under
/// the project. Bob is in the restricted space directly, and reaches the
/// project only through the team; Carol, a partial device, writes in the
/// team and administers the other two. Alice removes Bob from the team,
/// citing a change Carol only witnesses. Read back offline from a store
/// that kept no witness, Carol changes no member or key of the restricted
/// space until a sync places the removal again; her rotation then reaches
/// Bob nowhere.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restricted_space_changes_no_keys_until_a_team_of_its_parent_is_synced() {
    let peer = spawn_loopback().await.unwrap();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("partial-team-of-parent");
    let _ = std::fs::remove_dir_all(&dir);
    let alice = device(90, Options::new()).await;
    let bob = device(91, Options::new()).await;
    let carol = partial_on(&dir, 92).await;
    let team = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    admit(&team, &bob, &peer.origin, Level::Write).await;
    let carols_team = admit(&team, &carol, &peer.origin, Level::Write).await;
    let project = alice.create_space().await.unwrap();
    admit_administrator(&project, &carol, &peer.origin).await;
    alice
        .engine()
        .grant_space(event_id(&project), event_id(&team), Level::Write)
        .await
        .unwrap();
    let restricted = project.create_restricted().await.unwrap();
    let carols_restricted = admit_administrator(&restricted, &carol, &peer.origin).await;
    let id = event_id(&restricted);
    alice
        .engine()
        .grant_device(
            id,
            bob.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            frasil_space::Via::Code,
        )
        .await
        .unwrap();
    until(|| async { is_member(&carols_restricted, bob.id()).await }).await;

    restricted.pause_sync();
    let other = team.create_document().unwrap();
    other
        .edit(|doc| doc.get_text("body").insert(0, "1"))
        .await
        .unwrap();
    team.remove(bob.id()).await.unwrap();
    until(|| async { !is_member(&carols_team, bob.id()).await }).await;
    carol.close().await.unwrap();

    let carol = partial_on(&dir, 92).await;
    let carols_restricted = carol.space(restricted.id()).await.unwrap();
    let dave = device(93, Options::new()).await;
    assert!(carols_restricted.is_write_ready().await);
    assert_eq!(
        carol.engine().heal(id).await.map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "a rotation of the restricted space"
    );
    assert_eq!(
        carol
            .engine()
            .grant_device(
                id,
                dave.engine().public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                frasil_space::Via::Code,
            )
            .await
            .map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "an admission to the restricted space"
    );

    carol.connect(&peer.origin).await.unwrap();
    let rotation = once_synced(|| carol.engine().heal(id)).await;
    bob.engine().follow(id).await;
    bob.engine()
        .ingest(id, alice.engine().events(&id).await)
        .await
        .unwrap();
    assert!(
        !holds_keys_of(&bob, &carol, id, rotation).await,
        "Bob, removed from the team, holds the keys of the rotation"
    );
    restricted.resume_sync();

    for device in [alice, bob, carol, dave] {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Space events of 1 MiB each, by a device that was never a member, that
/// no one can place: 64 of them fill the bytes a replica keeps pending.
fn unplaceable(space: frasil_events::EventId) -> Vec<Vec<u8>> {
    let signer = frasil_crypto::schemes::Signer::from_seeds(&[88; 32], &[89; 32], None);
    let mut prev = frasil_events::EventId([77; 32]);
    let mut out = Vec::new();
    for n in 0..64u64 {
        let make = |pad: usize| {
            frasil_events::envelope::Envelope {
                kind: frasil_events::kind::SPACE,
                log: Some(space),
                ed: *signer.identity_key(),
                kc: *signer.kc(),
                seq: 5 + n,
                prev: Some(prev),
                parents: vec![prev],
                cuts: Vec::new(),
                body: vec![0u8; pad],
                scheme: frasil_crypto::schemes::Scheme::Hybrid,
            }
            .sign(&signer)
        };
        let over = make(1_000_000).len() - 1_000_000;
        let signed = make((1 << 20) - over);
        prev = frasil_events::decode(&signed).unwrap().id();
        out.push(signed);
    }
    out
}

/// Carol, a partial administrator on a directory store, holds 64 MiB of a
/// stranger's space events that cannot be placed, and closes. Alice then
/// removes Bob, citing a change of a document Carol never opens. Carol
/// opens again and syncs through the peer: the removal is placed, though
/// it waits at first for what it cites, and her rotation gives Bob
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_is_placed_after_a_strangers_events_filled_the_pending_limit() {
    let peer = spawn_loopback().await.unwrap();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("partial-pending-filled");
    let _ = std::fs::remove_dir_all(&dir);
    let options = || Options::new().partial().never_restored().loopback();
    let alice = device(181, Options::new()).await;
    let bob = device(182, Options::new()).await;
    let carol = Device::open_with(Storage::directory(&dir), &[180; 32], options())
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    admit(&space, &bob, &peer.origin, Level::Write).await;
    admit_administrator(&space, &carol, &peer.origin).await;
    let id = event_id(&space);
    carol.engine().ingest(id, unplaceable(id)).await.unwrap();
    carol.close().await.unwrap();
    let other = space.create_document().unwrap();
    other
        .edit(|doc| doc.get_text("body").insert(0, "1"))
        .await
        .unwrap();
    space.remove(bob.id()).await.unwrap();

    let carol = Device::open_with(Storage::directory(&dir), &[180; 32], options())
        .await
        .unwrap();
    let carols = carol.space(space.id()).await.unwrap();
    carol.connect(&peer.origin).await.unwrap();
    until(|| async { !is_member(&carols, bob.id()).await }).await;
    let rotation = once_synced(|| carol.engine().heal(id)).await;
    assert!(
        !holds_keys_of(&bob, &carol, id, rotation).await,
        "Bob holds the keys of the rotation"
    );

    for device in [alice, bob, carol] {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
