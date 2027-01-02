//! Where a space stands with the peer it syncs with, at the device: the
//! peer answers the device's `Heads` with its own (units.md, 3.14 "The
//! exchange"), and the device is caught up once it holds everything those
//! named. Every wait has a deadline, and nothing leaves the host.

use frasil::{Device, Event, Options, Space, Storage, SyncSource, SyncState};
use frasil_conformance::spawn_loopback;
use frasil_space::{HistoryMode, Level, Via};
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
        .await
        .expect("a device")
}

async fn until<F, Fut>(mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    tokio::time::timeout(DEADLINE, async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("within the deadline");
}

async fn text(space: &Space, id: frasil::StreamId) -> Option<String> {
    match space.document(id).await {
        Ok(doc) => doc.text("body").await.ok(),
        Err(_) => None,
    }
}

async fn heads(space: &Space) -> Vec<frasil_events::EventId> {
    let event = frasil_events::EventId(*space.id().as_bytes());
    space
        .device()
        .engine()
        .read(&event, |replica| replica.heads())
        .await
        .unwrap()
}

/// The states `device` raises for `space` from now on, as they come.
fn raised(device: &Device, space: &Space) -> Arc<Mutex<Vec<SyncState>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut events = device.events();
    let into = seen.clone();
    let id = space.id();
    tokio::spawn(async move {
        while let Some(event) = events.next().await {
            if let Event::SyncChanged { space, state } = event
                && space == id
            {
                into.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(state);
            }
        }
    });
    seen
}

fn seen(raised: &Mutex<Vec<SyncState>>) -> Vec<SyncState> {
    raised
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// A space of Alice's, with Bob granted it "with history" and holding
/// what she wrote then: her space and his.
async fn shared(alice: &Device, bob: &Device) -> (Space, Space) {
    let space = alice.create_space().await.unwrap();
    let event = frasil_events::EventId(*space.id().as_bytes());
    alice
        .engine()
        .grant_device(
            event,
            bob.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.engine().follow(event).await;
    bob.engine()
        .ingest(event, alice.engine().events(&event).await)
        .await
        .unwrap();
    let bobs = bob.space(space.id()).await.unwrap();
    (space, bobs)
}

/// Bob, far behind, connects: the wait returns once he holds everything
/// the peer held when his sync began, with nothing more to poll for. He
/// stays caught up as Alice goes on writing, is away while paused, and
/// catches up again on resume with what she wrote meanwhile. Each change
/// raises one event.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_returns_once_the_device_holds_what_the_peer_listed() {
    let peer = spawn_loopback().await.unwrap();
    let (alice, bob) = (device(1).await, device(2).await);
    let (space, bobs) = shared(&alice, &bob).await;
    let note = space.create_document().unwrap();
    let mut written = String::new();
    for word in 0..200 {
        let next = format!("{word} ");
        let at = written.len();
        note.edit(|doc| doc.get_text("body").insert(at, &next))
            .await
            .unwrap();
        written.push_str(&next);
    }
    alice.connect(&peer.origin).await.unwrap();
    space.wait_durable(DEADLINE).await.unwrap();
    assert_eq!(bobs.sync_status().await.state, SyncState::NotYet);
    let told = raised(&bob, &bobs);

    let link = bob.connect(&peer.origin).await.unwrap();
    let status = bobs.wait_caught_up(DEADLINE).await.unwrap();
    assert!(status.is_caught_up());
    assert_eq!(
        text(&bobs, note.id()).await.as_deref(),
        Some(written.as_str()),
        "everything is there when the wait returns"
    );
    assert_eq!(heads(&bobs).await, heads(&space).await);
    assert_eq!(status.sources.len(), 1);
    assert_eq!(
        status.sources[0].source,
        SyncSource::Peer(link.url().to_owned())
    );
    assert_eq!(
        status.caught_up_with,
        [SyncSource::Peer(link.url().to_owned())]
    );
    assert!(status.caught_up_at.is_some());
    assert!(status.caught_up_with_peer());
    assert!(bobs.wait_caught_up_with_peer(Duration::ZERO).await.is_ok());
    assert!(bobs.is_caught_up().await);

    // Alice writes on: Bob stays caught up, and her change reaches him.
    note.edit(|doc| doc.get_text("body").insert(0, "live "))
        .await
        .unwrap();
    space.wait_durable(DEADLINE).await.unwrap();
    until(|| async {
        text(&bobs, note.id())
            .await
            .is_some_and(|t| t.starts_with("live "))
    })
    .await;
    assert_eq!(bobs.sync_status().await.state, SyncState::CaughtUp);

    // Paused, Bob is away; resumed, he is caught up with what Alice wrote
    // meanwhile, once the wait returns.
    bobs.pause_sync();
    let status = bobs.sync_status().await;
    assert_eq!(status.state, SyncState::Away);
    assert!(status.paused && status.sources.is_empty());
    note.edit(|doc| doc.get_text("body").insert(0, "paused "))
        .await
        .unwrap();
    space.wait_durable(DEADLINE).await.unwrap();
    bobs.resume_sync();
    let status = bobs.wait_caught_up(DEADLINE).await.unwrap();
    assert!(!status.paused);
    assert!(
        text(&bobs, note.id())
            .await
            .is_some_and(|t| t.starts_with("paused live ")),
        "what was written while paused is there when the wait returns"
    );

    until(|| async { seen(&told).len() >= 5 }).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        seen(&told),
        [
            SyncState::CatchingUp,
            SyncState::CaughtUp,
            SyncState::Away,
            SyncState::CatchingUp,
            SyncState::CaughtUp,
        ]
    );
    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// A wait on a device whose only peer never answers times out; a device
/// that closes ends every wait at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_times_out_with_no_peer_and_ends_when_the_device_closes() {
    let (alice, bob) = (device(3).await, device(4).await);
    let (_space, bobs) = shared(&alice, &bob).await;
    let waited = bobs.wait_caught_up(Duration::from_millis(500)).await;
    assert!(matches!(waited, Err(frasil::Error::Timeout)), "{waited:?}");

    let waiting = bobs.clone();
    let wait = tokio::spawn(async move { waiting.wait_caught_up(DEADLINE).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = std::time::Instant::now();
    bob.close().await.unwrap();
    let waited = tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .expect("at once")
        .unwrap();
    assert!(
        matches!(waited, Err(frasil::Error::NotAllowed(_))),
        "{waited:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    alice.close().await.unwrap();
}

/// A device admitted to `space` by its code, over a member connection to
/// the device that holds `space`: the newcomer and its space.
async fn joined(space: &Space, key: u8, name: &'static str) -> (Device, Space) {
    let invitation = space
        .invite_with(
            Level::Write,
            HistoryMode::WithHistory,
            "Alice's laptop",
            move |_, newcomer| async move { newcomer == name },
        )
        .await
        .unwrap();
    let newcomer = device(key).await;
    let theirs = tokio::time::timeout(
        DEADLINE,
        newcomer.join(invitation.text(), name, |_, host| async move {
            host == "Alice's laptop"
        }),
    )
    .await
    .expect("joined within the deadline")
    .unwrap();
    tokio::time::timeout(DEADLINE, invitation.admitted())
        .await
        .expect("admitted within the deadline")
        .unwrap();
    (newcomer, theirs)
}

/// With no always-on peer, a device is caught up with the member whose
/// device it reaches: the wait returns once it holds what that member
/// listed, names the member, and a wait for a peer's word times out. It
/// stays caught up as the member writes on, and is away, with the member
/// still named, once the member's device is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_members_only_a_device_is_caught_up_with_the_member_it_reaches() {
    let alice = device(5).await;
    let space = alice.create_space().await.unwrap();
    let note = space.create_document().unwrap();
    let mut written = String::new();
    for word in 0..50 {
        let next = format!("{word} ");
        let at = written.len();
        note.edit(|doc| doc.get_text("body").insert(at, &next))
            .await
            .unwrap();
        written.push_str(&next);
    }
    let (bob, bobs) = joined(&space, 6, "Bob's laptop").await;
    assert!(alice.peers().is_empty() && bob.peers().is_empty());
    let told = raised(&bob, &bobs);

    let status = bobs.wait_caught_up(DEADLINE).await.unwrap();
    assert!(status.is_caught_up());
    assert_eq!(
        text(&bobs, note.id()).await.as_deref(),
        Some(written.as_str()),
        "everything is there when the wait returns"
    );
    let with_alice = SyncSource::Member(alice.id());
    assert_eq!(status.sources.len(), 1);
    assert_eq!(status.sources[0].source, with_alice);
    assert!(status.sources[0].listed && status.sources[0].caught_up);
    assert_eq!(status.caught_up_with, std::slice::from_ref(&with_alice));
    assert!(!status.caught_up_with_peer());
    let waited = bobs
        .wait_caught_up_with_peer(Duration::from_millis(500))
        .await;
    assert!(matches!(waited, Err(frasil::Error::Timeout)), "{waited:?}");
    // Alice is caught up with Bob too.
    let status = space.wait_caught_up(DEADLINE).await.unwrap();
    assert_eq!(status.caught_up_with, [SyncSource::Member(bob.id())]);

    // Alice writes on: Bob stays caught up, and her change reaches him.
    note.edit(|doc| doc.get_text("body").insert(0, "live "))
        .await
        .unwrap();
    until(|| async {
        text(&bobs, note.id())
            .await
            .is_some_and(|t| t.starts_with("live "))
    })
    .await;
    assert_eq!(bobs.sync_status().await.state, SyncState::CaughtUp);

    // Alice's device goes: Bob is away, and a wait times out.
    alice.close().await.unwrap();
    until(|| async { bobs.sync_status().await.state == SyncState::Away }).await;
    let status = bobs.sync_status().await;
    assert!(status.sources.is_empty());
    assert_eq!(status.caught_up_with, [with_alice]);
    assert!(status.caught_up_at.is_some());
    let waited = bobs.wait_caught_up(Duration::from_millis(500)).await;
    assert!(matches!(waited, Err(frasil::Error::Timeout)), "{waited:?}");
    until(|| async { seen(&told).last() == Some(&SyncState::Away) }).await;
    bob.close().await.unwrap();
}

/// Three devices and no peer: the two that joined through the first are
/// each caught up with it. Once the first is gone, each of the two says
/// it is caught up only while it still reaches a member, and what one of
/// them writes then reaches the other exactly when the other names it as
/// a source.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_members_only_a_member_that_goes_away_is_no_source() {
    let alice = device(7).await;
    let space = alice.create_space().await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "first"))
        .await
        .unwrap();
    let (bob, bobs) = joined(&space, 8, "Bob's laptop").await;
    let (carol, carols) = joined(&space, 9, "Carol's laptop").await;
    for theirs in [&bobs, &carols] {
        let status = theirs.wait_caught_up(DEADLINE).await.unwrap();
        assert!(
            status
                .caught_up_with
                .contains(&SyncSource::Member(alice.id())),
            "{status:?}"
        );
        assert_eq!(text(theirs, note.id()).await.as_deref(), Some("first"));
    }

    alice.close().await.unwrap();
    let gone = SyncSource::Member(alice.id());
    for theirs in [&bobs, &carols] {
        until(|| async {
            let status = theirs.sync_status().await;
            status.sources.iter().all(|source| source.source != gone)
        })
        .await;
    }
    // Bob writes. Carol holds it exactly when Bob's device is a source of
    // hers that she is caught up with; with no source she is away.
    let bobs_note = bobs.document(note.id()).await.unwrap();
    bobs_note
        .edit(|doc| doc.get_text("body").insert(0, "second "))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let status = carols.sync_status().await;
    let reaches_bob = status
        .sources
        .iter()
        .any(|source| source.source == SyncSource::Member(bob.id()));
    if reaches_bob {
        let status = carols.wait_caught_up(DEADLINE).await.unwrap();
        assert!(
            status
                .caught_up_with
                .contains(&SyncSource::Member(bob.id()))
        );
        until(|| async { text(&carols, note.id()).await.as_deref() == Some("second first") }).await;
    } else {
        assert_eq!(status.state, SyncState::Away, "{status:?}");
        assert!(status.sources.is_empty());
        assert_eq!(text(&carols, note.id()).await.as_deref(), Some("first"));
    }
    bob.close().await.unwrap();
    carol.close().await.unwrap();
}
