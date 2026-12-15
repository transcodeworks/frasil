//! Guests end to end, through a peer on loopback (ext-guests.md): a guest
//! admitted for a session through an exchange mailbox reads what is shared
//! after its admission and writes; ending the session removes it, and what
//! it writes after reaches no one. A guest admitted with history, as by
//! default, reads what the space held before, its files included, and one
//! that keeps nothing at rest is admitted through a mailbox only so. Every
//! wait has a deadline.
#![cfg(feature = "ext-guests")]

use frasil::{Device, Error, Guest, Level, Options, Read, Storage};
use frasil_conformance::spawn_loopback;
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
    Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
        .await
        .expect("a device")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_is_admitted_for_a_session_and_removed_with_it() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let before = space.create_document().unwrap();
    before
        .edit(|doc| doc.get_text("body").insert(0, "Before"))
        .await
        .unwrap();

    let bob = device(2).await;
    let joining = within(bob.join_via_peer(&peer.origin, "Bob", |_, _| async { true }))
        .await
        .unwrap();
    let guest = Guest::new(Level::Write, [7; 16]).lasting(Duration::from_secs(3_600));
    within(space.admit_guest(joining.text(), &guest, "Alice", |_, _| async { true }))
        .await
        .unwrap();
    let bobs_space = within(joining.joined()).await.unwrap();
    assert_eq!(bobs_space.level().await, Some(Level::Write));

    // The guest reads what is shared after its admission, and writes.
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "Welcome"))
        .await
        .unwrap();
    let bobs_note = within(async {
        loop {
            if let Ok(note) = bobs_space.document(note.id()).await
                && note.text("body").await.unwrap() == "Welcome"
            {
                break note;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    bobs_note
        .edit(|doc| doc.get_text("body").insert(7, ", Alice"))
        .await
        .unwrap();
    until(|| async { note.text("body").await.unwrap() == "Welcome, Alice" }).await;

    // Ending the session removes the guest: what it writes after does not
    // reach the document.
    space.end_session(guest.session()).await.unwrap();
    assert!(
        !space
            .members()
            .await
            .unwrap()
            .iter()
            .any(|member| member.id == bob.id())
    );
    let _ = bobs_note
        .edit(|doc| doc.get_text("body").insert(0, "Late: "))
        .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(note.text("body").await.unwrap(), "Welcome, Alice");

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_admitted_with_history_through_a_mailbox_reads_what_the_space_held_before() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(3).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let before = space.create_document().unwrap();
    before
        .edit(|doc| doc.get_text("body").insert(0, "Before"))
        .await
        .unwrap();
    let files = space.create_blobs().unwrap();
    let bytes = vec![9u8; 50_000];
    let file = files.put(Some("before"), &bytes).await.unwrap();

    let bob = device(4).await;
    let joining = within(bob.join_via_peer(&peer.origin, "Bob", |_, _| async { true }))
        .await
        .unwrap();
    // A guest that keeps nothing at rest, from now on, takes its snapshot
    // on a nearby connection only.
    let from_now_on = Guest::new(Level::Read, [8; 16])
        .nothing_at_rest()
        .from_now_on();
    let refused = space
        .admit_guest(joining.text(), &from_now_on, "Alice", |_, _| async { true })
        .await;
    assert!(matches!(refused, Err(Error::Unsupported(_))), "{refused:?}");

    // Admitted with history, as a guest is unless asked otherwise.
    let guest = Guest::new(Level::Read, [8; 16]).nothing_at_rest();
    within(space.admit_guest(joining.text(), &guest, "Alice", |_, _| async { true }))
        .await
        .unwrap();
    let bobs_space = within(joining.joined()).await.unwrap();
    assert_eq!(bobs_space.level().await, Some(Level::Read));
    assert!(bobs_space.keeps_nothing_at_rest().await);

    // It reads the document and the file put before it joined.
    within(async {
        loop {
            if let Ok(note) = bobs_space.document(before.id()).await
                && note.text("body").await.unwrap() == "Before"
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let bobs_files = within(async {
        loop {
            if let Ok(blobs) = bobs_space.blobs(files.id()).await
                && blobs.info(file).await.is_ok()
            {
                break blobs;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let read = within(bobs_files.get(file, &Read::new())).await.unwrap();
    assert_eq!(read.as_deref(), Some(&bytes[..]));

    // Ending the session removes it.
    space.end_session(guest.session()).await.unwrap();
    until(|| async {
        !space
            .members()
            .await
            .unwrap()
            .iter()
            .any(|member| member.id == bob.id())
    })
    .await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}
