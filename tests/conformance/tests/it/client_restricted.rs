//! Restricted spaces end to end, through a peer on loopback
//! (ext-restricted-spaces.md): a restricted space under a parent, which
//! admits a member of the parent and no device outside it; a document
//! moved into it, with an edit made offline before the move re-applied
//! there; and the parent's removal mirrored. Every wait has a deadline.
#![cfg(feature = "ext-restricted-spaces")]

use frasil::{Device, Document, Error, Level, Options, Space, Storage, StreamId};
use frasil_conformance::spawn_loopback;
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

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restricted_space_through_a_peer() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let parent = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let bob = device(2).await;
    let bobs_parent = admit(&parent, &bob, &peer.origin, Level::Write).await;
    let carol = device(3).await;
    let _carols_parent = admit(&parent, &carol, &peer.origin, Level::Write).await;

    // A restricted space under the parent, which admits Bob.
    let restricted = parent.create_restricted().await.unwrap();
    let bobs_restricted = admit(&restricted, &bob, &peer.origin, Level::Write).await;
    assert_eq!(bobs_restricted.level().await, Some(Level::Write));
    let plan = restricted.create_document().unwrap();
    plan.edit(|doc| doc.get_text("body").insert(0, "Secret"))
        .await
        .unwrap();
    let bobs_plan = document_reading(&bobs_restricted, plan.id(), "Secret").await;
    bobs_plan
        .edit(|doc| doc.get_text("body").insert(6, " plan"))
        .await
        .unwrap();
    document_reading(&restricted, plan.id(), "Secret plan").await;

    // A device outside the parent gets nothing: Alice admits it nowhere
    // in the restricted space, and Carol, in the parent but not admitted,
    // holds nothing of it.
    let dave = device(4).await;
    let joining = within(dave.join_via_peer(&peer.origin, "Dave", |_, _| async { true }))
        .await
        .unwrap();
    let refused =
        within(restricted.admit(joining.text(), Level::Write, "host", |_, _| async { true })).await;
    assert!(matches!(refused, Err(Error::NotAllowed(_))), "{refused:?}");
    assert!(within(joining.joined()).await.is_err());
    assert!(dave.space(restricted.id()).await.is_err());
    assert!(carol.space(restricted.id()).await.is_err());

    // A document of the parent moves into the restricted space. Bob edits
    // the parent's copy offline, before he learns of the move.
    let draft = parent.create_document().unwrap();
    draft
        .edit(|doc| doc.get_text("body").insert(0, "Draft"))
        .await
        .unwrap();
    let bobs_draft = document_reading(&bobs_parent, draft.id(), "Draft").await;
    for connection in bob.peers() {
        connection.close();
    }
    until(|| async { bob.peers().iter().all(|p| !p.status().connected) }).await;
    bobs_draft
        .edit(|doc| doc.get_text("body").insert(5, " two"))
        .await
        .unwrap();
    let moved = draft.move_to(&restricted).await.unwrap();
    assert_eq!(moved.text("body").await.unwrap(), "Draft");
    assert_eq!(
        draft.moved().await.unwrap().map(|d| d.id()),
        Some(moved.id())
    );

    // Back online, Bob follows the move, and the late write is re-applied
    // in the moved document, where both read it.
    bob.connect(&peer.origin).await.unwrap();
    let bobs_moved = within(async {
        loop {
            if let Some(document) = bobs_draft.moved().await.unwrap() {
                break document;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert_eq!(bobs_moved.id(), moved.id());
    until(|| async {
        moved.text("body").await.unwrap().contains(" two")
            && bobs_moved.text("body").await.unwrap().contains(" two")
    })
    .await;

    // Bob's removal from the parent is mirrored in the restricted space.
    parent.remove(bob.id()).await.unwrap();
    until(|| async {
        !restricted
            .members()
            .await
            .unwrap()
            .iter()
            .any(|member| member.id == bob.id())
    })
    .await;
    assert_eq!(restricted.level().await, Some(Level::Administer));

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    carol.close().await.unwrap();
    dave.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blobs_in_a_restricted_space() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let parent = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let bob = device(2).await;
    let _bobs_parent = admit(&parent, &bob, &peer.origin, Level::Write).await;
    let restricted = parent.create_restricted().await.unwrap();
    let bobs_restricted = admit(&restricted, &bob, &peer.origin, Level::Write).await;

    // Put, list and get on the device that wrote it.
    let blobs = restricted.create_blobs().unwrap();
    let id = within(blobs.put(Some("diary.txt"), b"Dear diary."))
        .await
        .unwrap();
    let listed = blobs.list().await.unwrap();
    assert!(
        listed
            .iter()
            .any(|blob| blob.id == id && blob.name.as_deref() == Some("diary.txt")),
        "{listed:?}"
    );
    assert_eq!(
        blobs
            .get(id, &frasil::Read::new())
            .await
            .unwrap()
            .as_deref(),
        Some(&b"Dear diary."[..])
    );
    // The parent holds no blob of it.
    assert!(parent.blobs(blobs.id()).await.is_err());

    // And on another member's device, through the peer.
    let bobs_blobs = within(async {
        loop {
            if let Ok(found) = bobs_restricted.blobs(blobs.id()).await
                && found.list().await.unwrap().iter().any(|blob| blob.id == id)
            {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let read = within(async {
        loop {
            if let Some(bytes) = bobs_blobs.get(id, &frasil::Read::new()).await.unwrap() {
                break bytes;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert_eq!(read, b"Dear diary.");

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// A carve-out's guest admitted on the guest terms' default is admitted
/// from now on (ext-restricted-spaces.md, 3.6 Carve-out administration and
/// the guest), so its snapshot carries the parent's membership: it reads
/// the edit of a writer of the parent whom the carve-out reaches only
/// through its grant of the parent.
#[cfg(feature = "ext-guests")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carve_outs_guest_reads_a_writer_who_reaches_it_through_the_parent() {
    use crate::common::granted_history;
    use frasil::{Guest, HistoryMode};
    use frasil_events::EventId;

    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let parent = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let frank = device(6).await;
    let franks_parent = admit(&parent, &frank, &peer.origin, Level::Write).await;
    let original = parent.create_document().unwrap();
    original
        .edit(|doc| doc.get_text("body").insert(0, "hello"))
        .await
        .unwrap();
    document_reading(&franks_parent, original.id(), "hello").await;

    // Alice carves the document out and admits a guest on default terms.
    let carved = original.carve_out().await.unwrap();
    let carve_out = carved.space();
    let gina = device(7).await;
    let joining = within(gina.join_via_peer(&peer.origin, "Gina", |_, _| async { true }))
        .await
        .unwrap();
    within(carve_out.admit_guest(
        joining.text(),
        &Guest::new(Level::Read, [5; 16]),
        "Alice",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    let ginas_space = within(joining.joined()).await.unwrap();
    assert_eq!(
        granted_history(&alice, carve_out, &gina).await,
        Some(HistoryMode::FromNowOn)
    );
    let ginas = document_reading(&ginas_space, carved.id(), "hello").await;

    // Frank, a writer of the parent, reaches the carve-out only through
    // its grant of the parent. The carve-out's log is handed to him once;
    // from then on his device presents the carve-out to the peer and syncs
    // it there.
    let space = EventId(*carve_out.id().as_bytes());
    frank.engine().follow(space).await;
    frank
        .engine()
        .ingest(space, alice.engine().events(&space).await)
        .await
        .unwrap();
    for connection in frank.peers() {
        connection.close();
    }
    until(|| async { frank.peers().iter().all(|p| !p.status().connected) }).await;
    frank.connect(&peer.origin).await.unwrap();
    let franks_carve_out = within(async {
        loop {
            if let Ok(space) = frank.space(carve_out.id()).await
                && space.level().await == Some(Level::Write)
            {
                break space;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert_eq!(
        granted_history(&frank, &franks_carve_out, &frank).await,
        None
    );
    let franks = document_reading(&franks_carve_out, carved.id(), "hello").await;
    franks
        .edit(|doc| doc.get_text("body").insert(5, ", Frank"))
        .await
        .unwrap();

    // Alice reads Frank's edit, and so does the guest.
    document_reading(carve_out, carved.id(), "hello, Frank").await;
    document_reading(&ginas_space, carved.id(), "hello, Frank").await;
    assert_eq!(ginas.text("body").await.unwrap(), "hello, Frank");

    alice.close().await.unwrap();
    frank.close().await.unwrap();
    gina.close().await.unwrap();
    peer.shutdown().await;
}

/// Carves a document out of a new space of `alice`'s, at the peer she is
/// connected to, and returns the parent, the carve-out and the document.
async fn carved_out(alice: &Device) -> (Space, Space, StreamId) {
    let parent = alice.create_space().await.unwrap();
    let document = parent.create_document().unwrap();
    document
        .edit(|doc| doc.get_text("body").insert(0, "hello"))
        .await
        .unwrap();
    let carved = document.carve_out().await.unwrap();
    let carve_out = alice.space(carved.space().id()).await.unwrap();
    (parent, carve_out, carved.id())
}

/// In a carve-out, `Space::admit` admits a device member from now on, as
/// `Space::default_history` says, and `Space::admit_with` asking for
/// history admits with history (roster.md, 2.3 Changes, "History";
/// ext-restricted-spaces.md, 3.6 Carve-out administration and the guest).
/// The parent's default stays with history.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carve_out_admits_a_device_from_now_on_unless_asked_for_history() {
    use crate::common::granted_history;
    use frasil::HistoryMode;

    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    alice.connect(&peer.origin).await.unwrap();
    let (parent, carve_out, carved) = carved_out(&alice).await;
    assert_eq!(parent.default_history().await, HistoryMode::WithHistory);
    assert_eq!(carve_out.default_history().await, HistoryMode::FromNowOn);

    let dora = device(8).await;
    let doras = admit(&carve_out, &dora, &peer.origin, Level::Write).await;
    assert_eq!(
        granted_history(&alice, &carve_out, &dora).await,
        Some(HistoryMode::FromNowOn)
    );
    document_reading(&doras, carved, "hello").await;

    let eve = device(9).await;
    let joining = within(eve.join_via_peer(&peer.origin, "newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(carve_out.admit_with(
        joining.text(),
        Level::Write,
        HistoryMode::WithHistory,
        "host",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    within(joining.joined()).await.unwrap();
    assert_eq!(
        granted_history(&alice, &carve_out, &eve).await,
        Some(HistoryMode::WithHistory)
    );

    alice.close().await.unwrap();
    dora.close().await.unwrap();
    eve.close().await.unwrap();
    peer.shutdown().await;
}

/// In a carve-out, `Space::invite_link` admits its claimant from now on,
/// and `Space::invite_link_with` asking for history admits with history
/// (roster.md, 2.3 Changes, "History").
#[cfg(feature = "ext-invite-links")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carve_outs_invite_link_admits_from_now_on_unless_asked_for_history() {
    use crate::common::granted_history;
    use frasil::HistoryMode;

    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    alice.connect(&peer.origin).await.unwrap();
    let (_, carve_out, _) = carved_out(&alice).await;

    let link = within(carve_out.invite_link(Level::Read, Duration::from_secs(900)))
        .await
        .unwrap();
    let dora = device(8).await;
    let doras = within(dora.join(&link, "Dora's phone", |_, _| async { true }))
        .await
        .unwrap();
    until(|| async { doras.level().await == Some(Level::Read) }).await;
    until(|| async { granted_history(&alice, &carve_out, &dora).await.is_some() }).await;
    assert_eq!(
        granted_history(&alice, &carve_out, &dora).await,
        Some(HistoryMode::FromNowOn)
    );

    let link = within(carve_out.invite_link_with(
        Level::Read,
        Duration::from_secs(900),
        HistoryMode::WithHistory,
    ))
    .await
    .unwrap();
    let eve = device(9).await;
    let eves = within(eve.join(&link, "Eve's phone", |_, _| async { true }))
        .await
        .unwrap();
    until(|| async { eves.level().await == Some(Level::Read) }).await;
    until(|| async { granted_history(&alice, &carve_out, &eve).await.is_some() }).await;
    assert_eq!(
        granted_history(&alice, &carve_out, &eve).await,
        Some(HistoryMode::WithHistory)
    );

    alice.close().await.unwrap();
    dora.close().await.unwrap();
    eve.close().await.unwrap();
    peer.shutdown().await;
}
