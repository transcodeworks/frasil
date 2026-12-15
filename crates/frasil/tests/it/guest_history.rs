//! A guest's history (ext-guests.md, 2.1 The guest preset, `history`): two
//! devices on loopback, with no peer, and a guest invited over a nearby
//! connection. A guest admitted with history reads the files put before
//! it joined; one admitted from now on reads only those put after. Ending
//! the session removes either. Every wait has a deadline.
#![cfg(all(feature = "iroh", feature = "adapter-blobs", feature = "ext-guests"))]

use frasil::{BlobId, Blobs, Device, Error, Guest, Level, Options, Read, Space, Storage};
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

/// `guest`'s device joins `space` over a nearby connection, and is
/// connected to the host's.
async fn invited(space: &Space, guest: &Device, terms: &Guest) -> Space {
    let invitation = space
        .invite_guest(terms, "Alice's laptop", |_, _| async { true })
        .await
        .unwrap();
    let joined = within(guest.join(invitation.text(), "Bob's phone", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();
    let host = space.device().id();
    within(async {
        while !joined.connected_members().contains(&host) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    joined
}

/// The guest's view of the stream `files`, once it lists `blob`.
async fn listing(space: &Space, files: &Blobs, blob: BlobId) -> Blobs {
    within(async {
        loop {
            if let Ok(blobs) = space.blobs(files.id()).await
                && blobs.info(blob).await.is_ok()
            {
                break blobs;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_reads_a_file_put_before_it_joined_unless_asked_otherwise() {
    let alice = device(41).await;
    let bob = device(42).await;
    let space = alice.create_space().await.unwrap();
    let files = space.create_blobs().unwrap();
    let bytes = vec![7u8; 50_000];
    let before = files.put(Some("before"), &bytes).await.unwrap();

    // With history, as a guest is admitted unless asked otherwise.
    let terms = Guest::new(Level::Read, [3; 16]);
    let bobs_space = invited(&space, &bob, &terms).await;
    assert_eq!(bobs_space.level().await, Some(Level::Read));
    let bobs_files = listing(&bobs_space, &files, before).await;
    let read = within(bobs_files.get(before, &Read::new())).await.unwrap();
    assert_eq!(read.as_deref(), Some(&bytes[..]));

    // Ending the session removes a guest admitted with history too.
    space.end_session(terms.session()).await.unwrap();
    assert!(
        !space
            .members()
            .await
            .unwrap()
            .iter()
            .any(|member| member.id == bob.id())
    );

    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_from_now_on_reads_only_the_files_put_after_it_joined() {
    let alice = device(43).await;
    let bob = device(44).await;
    let space = alice.create_space().await.unwrap();
    let files = space.create_blobs().unwrap();
    let bytes = vec![8u8; 50_000];
    let before = files.put(Some("before"), &bytes).await.unwrap();

    let terms = Guest::new(Level::Read, [4; 16]).from_now_on();
    let bobs_space = invited(&space, &bob, &terms).await;
    // It lists the file put before, and cannot open it.
    let bobs_files = listing(&bobs_space, &files, before).await;
    let read = within(bobs_files.get(before, &Read::new())).await;
    assert!(matches!(read, Err(Error::Class("Sealed"))), "{read:?}");

    // A file put after it joined, it reads.
    let after = files.put(Some("after"), &bytes).await.unwrap();
    let bobs_files = listing(&bobs_space, &files, after).await;
    let read = within(bobs_files.get(after, &Read::new())).await.unwrap();
    assert_eq!(read.as_deref(), Some(&bytes[..]));

    alice.close().await.unwrap();
    bob.close().await.unwrap();
}
