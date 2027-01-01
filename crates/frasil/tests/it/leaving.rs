//! Leaving a hosted space by request with no peer to deposit at
//! (admission.md, 3.17 Leave requests, "How the leaver sends"): a device
//! that knows no peer of the space, and has no administering device
//! connected, keeps its request sealed to the administering device, writes
//! nothing more there, and hands the request over the member connection
//! that opens once the administrator is back; the administrator removes it
//! and answers, and the member is told. Leaving through a peer is tests/conformance's
//! `client_leave_requests`.
#![cfg(all(feature = "iroh", feature = "sqlite", feature = "adapter-loro"))]

use frasil::{Device, Error, Event, HistoryMode, Level, Options, Storage};
use std::future::Future;
use std::path::PathBuf;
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

/// Both devices find each other on loopback by local discovery: a
/// device opened again binds a new member endpoint key.
fn options() -> Options {
    Options::new().loopback().local_discovery().never_restored()
}

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], options())
        .await
        .expect("a device")
}

/// A directory of its own for a device's store, removed when dropped.
struct Directory(PathBuf);

impl Directory {
    fn new(name: &str) -> Self {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Self(std::env::temp_dir().join(format!(
            "frasil-leaving-{name}-{}-{unique}",
            std::process::id()
        )))
    }

    async fn open(&self, key: u8) -> Device {
        Device::open_with(Storage::directory(&self.0), &[key; 32], options())
            .await
            .expect("a device")
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_with_no_peer_and_no_administrator_connected_keeps_its_request_until_one_connects()
{
    let alices = Directory::new("alice");
    let alice = alices.open(21).await;
    let bob = device(22).await;
    // A hosted space, joined over a nearby connection: no peer hints, and
    // Bob never connects to a peer.
    let space = alice.create_space().await.unwrap();
    let sid = space.id();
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
    let mut events = bob.events();
    alice.close().await.unwrap();
    drop((space, alice));
    until(|| async { bobs.connected_members().is_empty() }).await;
    assert!(bobs.known_peers().await.unwrap().is_empty());

    let mut observed = bobs.observe_write_state();
    assert_eq!(
        within(observed.ready()).await.as_deref(),
        Some(&frasil::WriteState::Ready)
    );
    within(bobs.leave()).await.unwrap();
    // The request places no event: who observes the write state hears of
    // it all the same.
    within(async {
        while observed.get().value.as_deref()
            != Some(&frasil::WriteState::Refused(frasil::WriteRefusal::Left))
        {
            observed.changed().await.expect("the observer is told");
        }
    })
    .await;
    // Nothing is deposited, and Bob writes nothing more there: he is told
    // so, and no wait ends it.
    assert_eq!(bob.waiting_deposits().await, 0);
    assert_eq!(
        bobs.write_state().await.unwrap(),
        frasil::WriteState::Refused(frasil::WriteRefusal::Left)
    );
    assert!(bobs.is_write_ready().await);
    let after = bobs
        .create_document()
        .unwrap()
        .edit(|doc| doc.get_text("body").insert(0, "after"))
        .await;
    assert_eq!(after.unwrap_err(), Error::Class("Left"));
    assert!(!bobs.leave_acted_on().await);

    // Alice, back, takes the request over the member connection, removes
    // Bob, and answers.
    let alice = alices.open(21).await;
    let space = alice.space(sid).await.unwrap();
    until(|| async {
        space
            .members()
            .await
            .unwrap()
            .iter()
            .all(|member| member.id != bob.id())
    })
    .await;
    // With no peer, the removal does not reach Bob; the acknowledgement
    // does, over the member connection.
    within(async {
        loop {
            if let Event::LeaveActedOn { space } = events.next().await.unwrap()
                && space == sid
            {
                break;
            }
        }
    })
    .await;
    assert!(bobs.leave_acted_on().await);
    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

/// A space the device forgot waits for nothing: its write state is
/// `UnknownSpace`, as an edit's error, and a wait for write readiness
/// returns at once and does not run out its time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forgotten_space_waits_for_nothing() {
    let alice = device(23).await;
    let space = alice.create_space().await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "kept"))
        .await
        .unwrap();
    assert_eq!(space.write_state().await, Ok(frasil::WriteState::Ready));
    space.forget().await.unwrap();
    assert_eq!(space.write_state().await, Err(Error::UnknownSpace));
    assert!(space.is_write_ready().await);
    let asked = std::time::Instant::now();
    space.wait_write_ready(DEADLINE).await.unwrap();
    assert!(asked.elapsed() < Duration::from_secs(5));
    let after = note
        .edit(|doc| doc.get_text("body").insert(0, "after"))
        .await;
    assert_eq!(after.unwrap_err(), Error::UnknownSpace);
    alice.close().await.unwrap();
}
