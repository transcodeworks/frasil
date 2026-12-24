//! Unhosted spaces with no peer at all (ext-unhosted-spaces.md), on
//! loopback: two devices sync documents and a blob over their member
//! connection; a change is durable once the other member acknowledges it;
//! a blob this device put stays until the application drops it, and it may;
//! an administrator leaves only while a member is connected to hold its
//! removal; a member that does not administer leaves with no administrator
//! connected, its request handed over once one is, across its own restart
//! and an administrator's inside its rank delay, and is told; a member
//! removed while away learns of its removal from another member, which
//! serves the removal's parent by ID; an erased space goes at once; and
//! every call that needs a peer refuses at once with `Error::Unhosted`.
//! What a peer sees is tests/conformance's `client_unhosted`.
#![cfg(all(
    feature = "ext-unhosted-spaces",
    feature = "iroh",
    feature = "sqlite",
    feature = "adapter-loro",
    feature = "adapter-blobs"
))]

use frasil::advanced::ManualClock;
use frasil::{
    BlobState, Device, Error, Event, HistoryMode, Level, Options, Space, SpaceId, Storage,
};
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(60);
/// A refusal comes before anything waits on a peer.
const AT_ONCE: Duration = Duration::from_secs(2);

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

fn options() -> Options {
    Options::new().loopback().never_restored()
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
            "frasil-unhosted-{name}-{}-{unique}",
            std::process::id()
        )))
    }

    async fn open(&self, key: u8) -> Device {
        self.open_with(key, options()).await
    }

    async fn open_with(&self, key: u8, options: Options) -> Device {
        Device::open_with(Storage::directory(&self.0), &[key; 32], options)
            .await
            .expect("a device")
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn is_member(space: &Space, device: &Device) -> bool {
    space
        .members()
        .await
        .unwrap()
        .iter()
        .any(|member| member.id == device.id())
}

/// Waits for this device's removal from `space` among `events`, and
/// returns how often it was told before that that its leave requests were
/// acted on.
async fn told(events: &mut frasil::Events, space: SpaceId) -> usize {
    let mut acted = 0;
    within(async {
        loop {
            match events.next().await.expect("the device is open") {
                Event::LeaveActedOn { space: s } if s == space => acted += 1,
                Event::Removed { space: s } if s == space => return,
                _ => {}
            }
        }
    })
    .await;
    acted
}

/// Waits until `left` is removed from `space` and told so, at `space`'s
/// device and at its own.
///
/// The administering device hands its acknowledgement and the removal
/// over the same connection, and either may be taken first: an
/// acknowledgement taken first is reported once, before `Removed`; one
/// taken after the removal tells nothing more and is not reported. So
/// the leaver is told once or not at all before `Removed`, and never
/// after it.
async fn removed_and_told(
    space: &Space,
    left: &Device,
    lefts: &Space,
    events: &mut frasil::Events,
) {
    until(|| async { !is_member(space, left).await }).await;
    let before = told(events, lefts.id()).await;
    assert!(
        matches!(before, 0 | 1),
        "told {before} times before Removed"
    );
    assert!(lefts.level().await.is_none());
    // Once `Removed` is reported, the leave is acted on.
    assert!(lefts.leave_acted_on().await);
    let id = lefts.id();
    let after = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            match events.next().await {
                Some(Event::LeaveActedOn { space: s }) if s == id => return,
                Some(_) => {}
                None => std::future::pending::<()>().await,
            }
        }
    })
    .await;
    assert!(after.is_err(), "told after Removed");
}

/// `newcomer` joins `space` over a nearby connection at `level`, with
/// history, and the two stay connected.
async fn joined(space: &Space, newcomer: &Device, level: Level) -> Space {
    let invitation = space
        .invite_with(level, HistoryMode::WithHistory, "host", |_, _| async {
            true
        })
        .await
        .unwrap();
    let theirs = within(newcomer.join(invitation.text(), "newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();
    until(|| async { space.connected_members().contains(&newcomer.id()) }).await;
    theirs
}

async fn text(space: &Space, id: frasil::StreamId) -> Option<String> {
    match space.document(id).await {
        Ok(doc) => doc.text("body").await.ok(),
        Err(_) => None,
    }
}

async fn fetched(space: &Space, stream: frasil::StreamId, id: frasil::BlobId) -> Vec<u8> {
    within(async {
        loop {
            if let Ok(blobs) = space.blobs(stream).await {
                match blobs.get(id, &frasil::Read::new()).await {
                    Ok(Some(bytes)) => return bytes,
                    Ok(None) | Err(Error::Class("Missing") | Error::Invalid(_)) => {}
                    Err(error) => panic!("the blob: {error}"),
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devices_sync_documents_and_a_blob_with_no_peer() {
    let alice = device(1).await;
    let bob = device(2).await;
    let space = alice.create_unhosted_space().await.unwrap();
    assert!(space.is_unhosted().await);
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "before"))
        .await
        .unwrap();
    let blobs = space.create_blobs().unwrap();
    let file: Vec<u8> = (0..1_200_000u32).map(|i| (i % 251) as u8).collect();
    let id = blobs.put(Some("take-1.wav"), &file).await.unwrap();

    let bobs = joined(&space, &bob, Level::Write).await;
    assert!(alice.peers().is_empty() && bob.peers().is_empty());
    assert!(bobs.is_unhosted().await, "the joiner reads the mark");
    until(|| async { text(&bobs, note.id()).await.as_deref() == Some("before") }).await;
    assert_eq!(fetched(&bobs, blobs.id(), id).await, file);

    // Both ways.
    let theirs = bobs.document(note.id()).await.unwrap();
    theirs
        .edit(|doc| doc.get_text("body").insert(6, ", after"))
        .await
        .unwrap();
    until(|| async { text(&space, note.id()).await.as_deref() == Some("before, after") }).await;
    let bobs_blobs = bobs.blobs(blobs.id()).await.unwrap();
    let reply = bobs_blobs
        .put(Some("take-2.wav"), b"bob's take")
        .await
        .unwrap();
    assert_eq!(fetched(&space, blobs.id(), reply).await, b"bob's take");

    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

/// A checkpoint made with no peer reaches a member already connected: the
/// device that makes it announces its record object as an object that
/// became whole, so the member follows the checkpoint without connecting
/// again, and its next edit is valid at both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connected_member_follows_a_checkpoint_made_with_no_peer() {
    let alice = device(161).await;
    let bob = device(162).await;
    for device in [&alice, &bob] {
        device.set_checkpoint_policy(frasil::CheckpointPolicy::MANUAL);
    }
    let space = alice.create_unhosted_space().await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "before"))
        .await
        .unwrap();
    let bobs = joined(&space, &bob, Level::Write).await;
    until(|| async { text(&bobs, note.id()).await.as_deref() == Some("before") }).await;

    let checkpoint = space.propose_checkpoint().await.unwrap();
    assert_eq!(
        space.checkpoints().await.unwrap().in_effect,
        Some(checkpoint)
    );
    until(|| async { bobs.checkpoints().await.unwrap().in_effect == Some(checkpoint) }).await;
    assert!(
        space.connected_members().contains(&bob.id()),
        "still connected"
    );

    // Bob's next edit builds on the checkpoint: valid at both, not late.
    let of = frasil_events::EventId(*space.id().as_bytes());
    let me = bob.engine().device_id();
    let before = bob
        .engine()
        .read(&of, |r| r.log().unwrap().chain(&me).len())
        .await
        .unwrap();
    let theirs = bobs.document(note.id()).await.unwrap();
    theirs
        .edit(|doc| doc.get_text("body").insert(6, ", after"))
        .await
        .unwrap();
    let units: Vec<frasil_events::EventId> = bob
        .engine()
        .read(&of, |r| {
            let log = r.log().unwrap();
            log.chain(&me)
                .into_iter()
                .skip(before)
                .filter(|id| log.event(*id).unwrap().kind() == frasil_events::kind::UNIT)
                .collect()
        })
        .await
        .unwrap();
    assert!(!units.is_empty());
    until(|| async { text(&space, note.id()).await.as_deref() == Some("before, after") }).await;
    for device in [&alice, &bob] {
        for id in &units {
            let verdict = device
                .engine()
                .read(&of, |r| {
                    r.status(id).map(|s| {
                        (
                            s.is_valid(),
                            s.class().map(frasil_base::errors::Class::name),
                        )
                    })
                })
                .await
                .unwrap();
            assert_eq!(verdict, Some((true, None)), "{id:?}");
        }
    }
    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

/// A change is durable once the other member's device acknowledges it,
/// and the wait's failure names a member, not a peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_is_durable_once_a_member_acknowledges_it() {
    let alice = device(3).await;
    let bob = device(4).await;
    let space = alice.create_unhosted_space().await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "alone"))
        .await
        .unwrap();
    assert!(!space.is_durable().await);
    match space.wait_durable(Duration::from_millis(300)).await {
        Err(Error::Connection(why)) => assert!(why.contains("member"), "{why}"),
        other => panic!("not durable yet: {other:?}"),
    }

    let _bobs = joined(&space, &bob, Level::Write).await;
    within(space.wait_durable(DEADLINE)).await.unwrap();
    assert!(space.is_durable().await);

    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

/// A blob this device put stays kept although the other member holds it
/// and acknowledged its change, and the application may drop it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_put_blob_stays_until_the_application_drops_it() {
    let alice = device(5).await;
    let bob = device(6).await;
    let space = alice.create_unhosted_space().await.unwrap();
    let blobs = space.create_blobs().unwrap();
    let file: Vec<u8> = (0..300_000u32).map(|i| (i % 241) as u8).collect();
    let id = blobs.put(Some("render.bin"), &file).await.unwrap();

    let bobs = joined(&space, &bob, Level::Write).await;
    assert_eq!(fetched(&bobs, blobs.id(), id).await, file);
    within(space.wait_durable(DEADLINE)).await.unwrap();
    let local = blobs.local(id).await.unwrap();
    assert_eq!(
        local.state,
        BlobState::Kept,
        "another member's copy releases nothing"
    );
    assert!(local.bytes > 0);

    blobs.drop_local(id).await.unwrap();
    assert_eq!(blobs.local(id).await.unwrap().bytes, 0);
    // Bob's copy serves it back.
    assert_eq!(fetched(&space, blobs.id(), id).await, file);

    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

/// An administrator leaves while another member's device is connected to
/// hold its removal; with none connected it is refused, signs nothing,
/// and keeps the space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_leaves_only_while_a_member_holds_its_removal() {
    let alice = device(7).await;
    let bob = device(8).await;
    let space = alice.create_unhosted_space().await.unwrap();
    let bobs = joined(&space, &bob, Level::Write).await;
    space.raise(bob.id(), 1).await.unwrap();
    until(|| async { bobs.level().await == Some(Level::Administer) }).await;
    within(space.wait_durable(DEADLINE)).await.unwrap();

    // Bob leaves with Alice connected: she holds his removal.
    within(bobs.leave()).await.unwrap();
    assert!(bob.space(space.id()).await.is_err(), "Bob forgot the space");
    until(|| async {
        space
            .members()
            .await
            .unwrap()
            .iter()
            .all(|member| member.id != bob.id())
    })
    .await;

    // A third device, an administrator too, then gone: Alice is refused.
    let carol = device(9).await;
    let carols = joined(&space, &carol, Level::Write).await;
    space.raise(carol.id(), 1).await.unwrap();
    until(|| async { carols.level().await == Some(Level::Administer) }).await;
    within(space.wait_durable(DEADLINE)).await.unwrap();
    carol.close().await.unwrap();
    until(|| async { space.connected_members().is_empty() }).await;
    let pending = space.pending_authored_changes().await;
    let started = Instant::now();
    assert!(matches!(space.leave().await, Err(Error::Unhosted(_))));
    assert!(started.elapsed() < AT_ONCE);
    assert_eq!(space.level().await, Some(Level::Administer));
    assert_eq!(
        space.pending_authored_changes().await,
        pending,
        "nothing signed"
    );
    assert!(alice.space(space.id()).await.is_ok());

    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

/// Erasing an unhosted space drops it at once, with no residue kept for
/// peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erased_unhosted_space_goes_at_once() {
    let alice = device(10).await;
    let space = alice.create_unhosted_space().await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "gone"))
        .await
        .unwrap();
    let started = Instant::now();
    space.erase().await.unwrap();
    assert!(started.elapsed() < AT_ONCE);
    assert!(alice.space(space.id()).await.is_err());
    assert!(alice.spaces().await.iter().all(|s| s.id() != space.id()));
    assert!(alice.engine().erasing().await.is_empty(), "no residue");
    alice.close().await.unwrap();
}

/// Each call that needs a peer refuses at once, before it signs or sends
/// anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_that_need_a_peer_refuse_at_once() {
    let alice = device(11).await;
    let space = alice.create_unhosted_space().await.unwrap();
    let hosted = alice.create_space().await.unwrap();
    let pending = space.pending_authored_changes().await;
    let refused = |result: frasil::Result<()>, what: &str| match result {
        Err(Error::Unhosted(_)) => {}
        other => panic!("{what}: {other:?}"),
    };
    let timed = Instant::now();

    refused(
        space
            .admit("123456", Level::Write, "Alice", |_, _| async { true })
            .await,
        "an admission through a peer's exchange mailbox",
    );
    refused(
        alice
            .admit_spaces_via_peer(
                "https://peer.invalid",
                hosted.id(),
                alice.id(),
                0,
                &[space.id()],
                |_| {},
            )
            .await
            .map(drop),
        "spaces admitted through a peer",
    );
    let blobs = space.create_blobs().unwrap();
    refused(
        blobs
            .put_version(b"bytes", &frasil::PutVersion::new().published())
            .await
            .map(drop),
        "a published put",
    );
    let id = blobs.put(Some("a"), b"bytes").await.unwrap();
    let elsewhere = hosted.create_blobs().unwrap();
    refused(
        elsewhere.reference_from(&blobs, id).await.map(drop),
        "a reference to an unhosted space's blob",
    );
    #[cfg(feature = "ext-invite-links")]
    refused(
        space
            .invite_link(Level::Write, Duration::from_secs(3600))
            .await
            .map(drop),
        "an invite link",
    );
    #[cfg(feature = "ext-libraries")]
    {
        refused(space.attach_library(&[0; 8]).await, "attaching a library");
        refused(
            space.set_home_peer("https://peer.example").await,
            "a home peer",
        );
        assert!(space.known_peers().await.unwrap().is_empty());
    }
    #[cfg(feature = "ext-restricted-spaces")]
    {
        refused(
            space.create_restricted().await.map(drop),
            "a restricted space under an unhosted one",
        );
        let note = space.create_document().unwrap();
        note.edit(|doc| doc.get_text("body").insert(0, "x"))
            .await
            .unwrap();
        refused(note.carve_out().await.map(drop), "a carve-out");
    }
    assert!(timed.elapsed() < AT_ONCE, "{:?}", timed.elapsed());
    // Only the blob put and the note were signed.
    let signed = space.pending_authored_changes().await - pending;
    assert!(signed <= 4, "{signed}");
    alice.close().await.unwrap();
}

/// A member that does not administer leaves with no administering device
/// connected: nothing waits, it writes nothing more, and its request,
/// kept, is handed over once the administrator is back, which removes it
/// and answers, and the member is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_leaves_with_no_administrator_connected_and_is_removed_once_one_connects() {
    let alices = Directory::new("leave-alice");
    let alice = alices.open(12).await;
    let bob = device(13).await;
    let space = alice.create_unhosted_space().await.unwrap();
    let sid = space.id();
    let bobs = joined(&space, &bob, Level::Write).await;
    let mut events = bob.events();
    alice.close().await.unwrap();
    drop((space, alice));
    until(|| async { bobs.connected_members().is_empty() }).await;

    let started = Instant::now();
    bobs.leave().await.unwrap();
    assert!(started.elapsed() < AT_ONCE);
    let note = bobs.create_document().unwrap();
    let after = note
        .edit(|doc| doc.get_text("body").insert(0, "after"))
        .await;
    assert_eq!(after.unwrap_err(), Error::Class("Left"));
    assert!(!bobs.leave_acted_on().await);

    let alice = alices.open(12).await;
    let space = alice.space(sid).await.unwrap();
    removed_and_told(&space, &bob, &bobs, &mut events).await;
    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

/// The member leaves, closes and opens again before an administering
/// device is back: its request, kept at rest with `Left`, still goes. Both
/// open again under new member endpoint keys, so they find each other by
/// local discovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_request_outlasts_the_leaver_s_restart() {
    let alices = Directory::new("restart-alice");
    let bobs_store = Directory::new("restart-bob");
    let discovering = || options().local_discovery();
    let alice = alices.open_with(21, discovering()).await;
    let bob = bobs_store.open_with(22, discovering()).await;
    let space = alice.create_unhosted_space().await.unwrap();
    let sid = space.id();
    let bobs = joined(&space, &bob, Level::Write).await;
    alice.close().await.unwrap();
    drop((space, alice));
    until(|| async { bobs.connected_members().is_empty() }).await;
    bobs.leave().await.unwrap();
    bob.close().await.unwrap();
    drop((bobs, bob));

    let bob = bobs_store.open_with(22, discovering()).await;
    let mut events = bob.events();
    let bobs = bob.space(sid).await.unwrap();
    let note = bobs.create_document().unwrap();
    let after = note
        .edit(|doc| doc.get_text("body").insert(0, "after"))
        .await;
    assert_eq!(after.unwrap_err(), Error::Class("Left"));
    assert!(!bobs.leave_acted_on().await);
    let alice = alices.open_with(21, discovering()).await;
    let space = alice.space(sid).await.unwrap();
    removed_and_told(&space, &bob, &bobs, &mut events).await;
    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

/// Of two administering devices, the one ranked second takes the request
/// over a member connection and closes inside its rank delay, which drops
/// it; opened again, it takes the request again on the next connection,
/// waits its delay from that sight, and removes the member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_that_restarts_inside_its_rank_delay_takes_the_request_again() {
    // A device opened again comes back under new endpoint keys, so
    // each finds the others by local discovery.
    let discovering = || options().local_discovery();
    let alices = Directory::new("rank-alice");
    let kims = Directory::new("rank-kim");
    let alice = alices.open_with(23, discovering()).await;
    let kim = kims.open_with(24, discovering()).await;
    let bob = Device::open_with(Storage::Memory, &[25; 32], discovering())
        .await
        .expect("a device");
    let space = alice.create_unhosted_space().await.unwrap();
    let (sid, id) = (space.id(), frasil_events::EventId(*space.id().as_bytes()));
    let kimss = joined(&space, &kim, Level::Write).await;
    space.raise(kim.id(), 255).await.unwrap();
    until(|| async { kimss.level().await == Some(Level::Administer) }).await;
    let bobs = joined(&space, &bob, Level::Write).await;
    until(|| async { bobs.members().await.unwrap().len() == 3 }).await;
    until(|| async { kimss.members().await.unwrap().len() == 3 }).await;
    let admins = [alice.engine().device_id().0, kim.engine().device_id().0];
    let mut events = bob.events();
    alice.close().await.unwrap();
    kim.close().await.unwrap();
    drop((space, kimss, alice, kim));
    until(|| async { bobs.connected_members().is_empty() }).await;

    // Bob asks with neither connected; the request's trigger decides
    // which administering device ranks second.
    let leaving = bob.engine().leave(id).await.unwrap();
    let trigger = frasil_admission::leave::leave_trigger(&leaving.signed[0]);
    let rank = |device: &[u8; 32]| {
        frasil_space::leave::rank_delay(&id, &trigger, &admins, device, 1)
            .unwrap()
            .0
    };
    let (store, key) = if rank(&admins[0]) == 1 {
        (&alices, 23)
    } else {
        assert_eq!(rank(&admins[1]), 1);
        (&kims, 24)
    };
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let open_late = async |clock: &Arc<ManualClock>| {
        store
            .open_with(key, discovering().clock(clock.clone()))
            .await
    };

    // It takes the request over its member connection with Bob, and
    // closes inside its rank delay, which has not begun to pass.
    let clock = Arc::new(ManualClock::new(1_000, Some(wall)));
    let late = open_late(&clock).await;
    until(|| async { late.engine().leave_requests_waiting(id).await == 1 }).await;
    assert_eq!(late.engine().act_on_leave_requests(id).await.unwrap(), None);
    late.close().await.unwrap();
    drop(late);

    // Opened again, it holds no request, takes it again, and removes Bob
    // once its delay has passed from that sight.
    let clock = Arc::new(ManualClock::new(1_000, Some(wall)));
    let late = open_late(&clock).await;
    let lates = late.space(sid).await.unwrap();
    assert!(is_member(&lates, &bob).await);
    until(|| async { late.engine().leave_requests_waiting(id).await == 1 }).await;
    assert_eq!(late.engine().act_on_leave_requests(id).await.unwrap(), None);
    assert!(is_member(&lates, &bob).await);
    clock.advance(
        frasil_base::time::Timer::RotationStep
            .spec()
            .maximum
            .unwrap(),
    );
    removed_and_told(&lates, &bob, &bobs, &mut events).await;
    late.close().await.unwrap();
    bob.close().await.unwrap();
}

/// A member that does not administer leaves while an administrator is
/// connected: its request reaches the administrator, which removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_request_reaches_a_connected_administrator() {
    let alice = device(14).await;
    let bob = device(15).await;
    let space = alice.create_unhosted_space().await.unwrap();
    let bobs = joined(&space, &bob, Level::Write).await;
    within(bobs.leave()).await.unwrap();
    until(|| async {
        space
            .members()
            .await
            .unwrap()
            .iter()
            .all(|member| member.id != bob.id())
    })
    .await;
    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

/// An erasure of an unhosted space reaches the member connected when it is
/// signed, before the erasing device drops the space; the member then
/// takes it as any replica does (peers.md, "At replicas").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erasure_reaches_a_connected_member() {
    let alice = device(16).await;
    let bob = device(17).await;
    let space = alice.create_unhosted_space().await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "gone"))
        .await
        .unwrap();
    let bobs = joined(&space, &bob, Level::Write).await;
    until(|| async { text(&bobs, note.id()).await.as_deref() == Some("gone") }).await;
    let started = Instant::now();
    within(space.erase()).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(alice.space(space.id()).await.is_err());
    let event = frasil_events::EventId(*space.id().as_bytes());
    let erased = |replica: &frasil::advanced::Replica| {
        replica.log().is_some_and(|log| {
            log.events().any(|e| {
                e.kind() == frasil_events::kind::STORAGE
                    && frasil_peers::body::StorageBody::read(e.unverified_body())
                        .is_ok_and(|body| matches!(body, frasil_peers::body::StorageBody::Erase))
            })
        })
    };
    assert!(
        bob.engine().read(&event, erased).await.unwrap(),
        "the member holds the erasure"
    );
    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

/// An administrator whose leave removes its person, with only another
/// device of that person connected, is refused: that device's membership
/// ends too, so it holds nothing (ext-unhosted-spaces.md, "Leaving").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_of_the_leaving_person_holds_no_removal() {
    let laptop = device(18).await;
    let person = laptop.make_person(&[18; 32]).await.unwrap();
    let alice = device(19).await;
    let space = laptop.create_unhosted_space().await.unwrap();
    let alices = joined(&space, &alice, Level::Write).await;
    space.raise(alice.id(), 1).await.unwrap();
    until(|| async { alices.level().await == Some(Level::Administer) }).await;
    within(space.wait_durable(DEADLINE)).await.unwrap();
    alice.close().await.unwrap();

    // The person's second device, admitted over a direct connection.
    let invitation = within(laptop.invite_device("Laptop", |_, _| async { true }))
        .await
        .unwrap();
    let phone = device(20).await;
    within(phone.join_person(
        invitation.text(),
        person,
        "Phone",
        &[20; 32],
        |_, _| async { true },
    ))
    .await
    .unwrap();
    within(invitation.admitted()).await.unwrap();
    until(|| async { space.connected_members().contains(&phone.id()) }).await;
    // What admitting the phone signed reaches it first, so the count below
    // changes only if the refused leave signs something.
    within(space.wait_durable(DEADLINE)).await.unwrap();

    let pending = space.pending_authored_changes().await;
    let started = Instant::now();
    let refused = space.leave().await;
    assert!(matches!(refused, Err(Error::Unhosted(_))), "{refused:?}");
    assert!(started.elapsed() < AT_ONCE);
    assert_eq!(space.level().await, Some(Level::Administer));
    assert_eq!(
        space.pending_authored_changes().await,
        pending,
        "nothing signed"
    );
    laptop.close().await.unwrap();
    phone.close().await.unwrap();
}

/// Waits until `events` reports `space`'s removal of this device.
async fn removed(events: &mut frasil::Events, space: frasil::SpaceId) {
    within(async {
        loop {
            if let Some(frasil::Event::Removed { space: at }) = events.next().await
                && at == space
            {
                return;
            }
        }
    })
    .await;
}

/// A member an administrator removes learns of its removal over their
/// member connection, before the administrator detaches it: no peer could
/// tell it (ext-unhosted-spaces.md, "Leaving").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_member_learns_of_its_removal_from_the_remover() {
    let alice = device(40).await;
    let bob = device(41).await;
    let space = alice.create_unhosted_space().await.unwrap();
    let bobs = joined(&space, &bob, Level::Write).await;
    within(space.wait_durable(DEADLINE)).await.unwrap();
    let mut events = bob.events();
    space.remove(bob.id()).await.unwrap();
    removed(&mut events, space.id()).await;
    assert_eq!(bobs.level().await, None, "read-only from the removal on");
    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

/// A member removed while it was away learns of its removal from the
/// member it meets next, which serves it its removal for a few seconds
/// before it detaches it (ext-unhosted-spaces.md, "Leaving").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_removed_while_away_learns_of_it_when_it_reconnects() {
    let dir = std::env::temp_dir().join(format!("frasil-unhosted-removed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let open = || {
        Device::open_with(
            Storage::Directory(dir.clone()),
            &[43; 32],
            Options::new().loopback().never_restored(),
        )
    };
    let alice = device(42).await;
    let bob = open().await.unwrap();
    let space = alice.create_unhosted_space().await.unwrap();
    let bobs = joined(&space, &bob, Level::Write).await;
    within(space.wait_durable(DEADLINE)).await.unwrap();
    within(bobs.wait_durable(DEADLINE)).await.unwrap();
    bob.close().await.unwrap();
    drop(bobs);
    drop(bob);
    until(|| async { space.connected_members().is_empty() }).await;

    space.remove(bob_id(&alice, &space).await).await.unwrap();
    // Bob's device meets Alice's as soon as it opens, so it may know of the
    // removal before it is asked anything.
    let bob = open().await.unwrap();
    let bobs = bob.space(space.id()).await.unwrap();
    until(|| async { bobs.level().await.is_none() }).await;
    alice.close().await.unwrap();
    bob.close().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A member removed while it was away, by an administrator whose event
/// before the removal is a unit, learns of its removal from another member
/// it meets: that member serves it the removal in catch-up and, asked for
/// it by ID, the unit the removal names as a parent (peers.md, "Catch-up";
/// ext-unhosted-spaces.md, "Leaving").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_removed_after_a_unit_learns_of_it_from_another_member() {
    let dir = Directory::new("removed-after-a-unit");
    let alice = device(44).await;
    let bob = device(45).await;
    let carol = dir.open(46).await;
    let space = alice.create_unhosted_space().await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "hello"))
        .await
        .unwrap();
    let bobs = joined(&space, &bob, Level::Write).await;
    let carols = joined(&space, &carol, Level::Write).await;
    let carol_id = carol.id();
    until(|| async { carols.connected_members().contains(&bob.id()) }).await;
    within(space.wait_durable(DEADLINE)).await.unwrap();
    within(carols.wait_durable(DEADLINE)).await.unwrap();
    carol.close().await.unwrap();
    drop(carols);
    drop(carol);
    until(|| async { !space.connected_members().contains(&carol_id) }).await;

    // Alice's event before the removal is a unit, which the removal names
    // as its `prev`; Bob holds both before Alice goes.
    note.edit(|doc| doc.get_text("body").insert(5, ", again"))
        .await
        .unwrap();
    space.remove(carol_id).await.unwrap();
    until(|| async {
        !bobs
            .members()
            .await
            .unwrap()
            .iter()
            .any(|member| member.id == carol_id)
    })
    .await;
    alice.close().await.unwrap();

    // Carol meets Bob alone.
    let carol = dir.open(46).await;
    let mut events = carol.events();
    let carols = carol.space(space.id()).await.unwrap();
    removed(&mut events, space.id()).await;
    assert_eq!(carols.level().await, None);
    bob.close().await.unwrap();
    carol.close().await.unwrap();
}

/// The one member of `space` other than `device`.
async fn bob_id(device: &Device, space: &Space) -> frasil::MemberId {
    space
        .members()
        .await
        .unwrap()
        .into_iter()
        .map(|member| member.id)
        .find(|id| *id != device.id())
        .unwrap()
}
