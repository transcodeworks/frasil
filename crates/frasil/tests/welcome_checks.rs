//! A welcome handed over a member connection is checked as one collected
//! from a device mailbox (admission.md, 3.10 Welcomes, "Taking a welcome"):
//! a device that shares a space with this one, and so knows its keys, can
//! hand it a welcome naming itself as approver for any space, and this
//! device keeps nothing of a space whose checks fail. It checks at most 8
//! welcomes of one connection at once. A space it forgot while the roster
//! still granted it stays forgotten until it is granted again ("The
//! forgotten list").
#![cfg(all(feature = "iroh", feature = "sqlite", feature = "adapter-loro"))]

use frasil::advanced::{Clock, ManualClock, Tasks};
use frasil::{Device, Level, MemberId, Options, Space, SpaceId, Storage};
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

/// Waits until `done`, at most [`DEADLINE`]; a timeout names `what`.
async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let waited = tokio::time::timeout(DEADLINE, async {
        while !done().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "not within the deadline: {what}");
}

fn dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("welcome-checks-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn memory(key: u8) -> Device {
    Device::open_with(
        Storage::Memory,
        &[key; 32],
        Options::new().loopback().never_restored(),
    )
    .await
    .expect("a device")
}

/// A clock the test moves on by hand, its wall clock at the real time, so
/// that a code exchange with a device on the system clock agrees on it.
fn clock() -> Arc<ManualClock> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    Arc::new(ManualClock::new(1_000, Some(now)))
}

/// A device whose store is `dir`, on `clock`.
async fn stored(dir: &Path, key: u8, clock: &Arc<ManualClock>) -> Device {
    Device::open_with(
        Storage::Directory(dir.to_owned()),
        &[key; 32],
        Options::new()
            .loopback()
            .never_restored()
            .clock(clock.clone() as Arc<dyn Clock>),
    )
    .await
    .expect("a device")
}

/// Tasks that run nothing in the background: a device opened on them
/// dials no member and keeps no upkeep.
struct Idle;

impl Tasks for Idle {
    fn spawn(&self, _: frasil_store::BoxFuture<'static, ()>) {}

    fn sleep(&self, duration: Duration) -> frasil_store::BoxFuture<'static, ()> {
        Box::pin(tokio::time::sleep(duration))
    }
}

/// The welcome sealed in `sealed`, opened by the device whose store is
/// `dir`, changed by `change`, and sealed to that device again: what a
/// device that knows its keys can make. The device opens on tasks that
/// run nothing, so it meets no member meanwhile.
async fn forge(
    dir: &Path,
    key: u8,
    clock: &Arc<ManualClock>,
    sealed: &[u8],
    change: impl FnOnce(&mut frasil_admission::welcome::Welcome),
) -> Vec<u8> {
    let device = Device::open_with(
        Storage::Directory(dir.to_owned()),
        &[key; 32],
        Options::new()
            .loopback()
            .never_restored()
            .clock(clock.clone() as Arc<dyn Clock>)
            .tasks(Arc::new(Idle)),
    )
    .await
    .expect("a device");
    let mut welcome = device.engine().open_welcome(sealed).unwrap();
    change(&mut welcome);
    let forged = welcome
        .seal_with(device.engine().public_keys(), &[7; 64])
        .unwrap();
    device.close().await.unwrap();
    forged
}

/// `newcomer` joins a new space of `granter`'s by a compared code, over a
/// nearby connection on loopback, and the two keep a member connection for
/// it.
async fn known_space(granter: &Device, newcomer: &Device) -> Space {
    let space = granter.create_space().await.unwrap();
    let invitation = space
        .invite(Level::Write, "granter", |_, _| async { true })
        .await
        .unwrap();
    within(newcomer.join(invitation.text(), "newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();
    let id = ev(space.id());
    until("a member connection for the known space", async || {
        space.connected_members().contains(&newcomer.id())
            && !newcomer
                .engine()
                .kept_endpoints(&id)
                .await
                .unwrap()
                .is_empty()
    })
    .await;
    space
}

async fn space_with_note(granter: &Device) -> Space {
    let space = granter.create_space().await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "before"))
        .await
        .unwrap();
    space
}

fn ev(space: SpaceId) -> EventId {
    EventId(*space.as_bytes())
}

fn device_of(member: MemberId) -> DeviceId {
    DeviceId(*member.as_bytes())
}

/// Whether `device` follows `space`, with or without its log.
async fn follows(device: &Device, space: SpaceId) -> bool {
    device.engine().read(&ev(space), |_| ()).await.is_ok()
}

/// Whether `device` holds `space` and its roster reaches the device.
async fn holds(device: &Device, space: SpaceId) -> bool {
    match device.space(space).await {
        Ok(held) => held.level().await.is_some(),
        Err(_) => false,
    }
}

/// Every space event `from` holds of `space`, handed to `to`, which
/// follows it: the log reaching the device by any route.
async fn carry(from: &Device, to: &Device, space: SpaceId) {
    to.engine()
        .ingest(ev(space), from.engine().events(&ev(space)).await)
        .await
        .unwrap();
}

/// A space of `granter`'s that admitted `victim`, by a member of the known
/// space, while the victim was away, and then removed it: the welcome the
/// grant made, sealed, which no longer rests on a grant of the victim.
async fn taken_back(granter: &Device, known: &Space, victim: MemberId) -> (Space, Vec<u8>) {
    let space = space_with_note(granter).await;
    space
        .admit_member(known.id(), victim, Level::Read)
        .await
        .unwrap();
    let sealed = granter
        .engine()
        .waiting_sealed(&device_of(victim), &ev(space.id()))
        .expect("the welcome waits");
    space.remove(victim).await.unwrap();
    (space, sealed)
}

/// After the welcome's space is forgotten, the device holds nothing of it,
/// and a reopen finds nothing of it at rest.
async fn holds_nothing(
    dir: &Path,
    key: u8,
    clock: &Arc<ManualClock>,
    device: Device,
    space: SpaceId,
) {
    until("the space forgotten", async || {
        !follows(&device, space).await
    })
    .await;
    assert!(!device.engine().spaces().await.contains(&ev(space)));
    device.close().await.unwrap();
    drop(device);
    let device = stored(dir, key, clock).await;
    assert!(!follows(&device, space).await, "nothing at rest");
    assert!(!device.engine().spaces().await.contains(&ev(space)));
    device.close().await.unwrap();
}

/// A device that shares a space with the victim hands it a welcome that
/// names itself as approver, for a space whose roster does not grant the
/// victim. The victim follows the space to check it; once the log reaches
/// it, check 4 fails, and it forgets the space: nothing of it is left, at
/// rest either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_welcome_of_a_space_that_does_not_grant_the_device_leaves_nothing() {
    let dir = dir("ungranted");
    let clock = clock();
    let granter = memory(101).await;
    let victim = stored(&dir, 102, &clock).await;
    let known = known_space(&granter, &victim).await;
    let id = victim.id();
    victim.close().await.unwrap();
    drop(victim);
    let (space, sealed) = taken_back(&granter, &known, id).await;
    granter
        .engine()
        .keep_unchecked_welcome(device_of(id), ev(known.id()), sealed)
        .await
        .unwrap();

    let victim = stored(&dir, 102, &clock).await;
    until("the space followed to check it", async || {
        follows(&victim, space.id()).await
    })
    .await;
    // The log reaches the victim, whatever the route.
    carry(&granter, &victim, space.id()).await;
    holds_nothing(&dir, 102, &clock, victim, space.id()).await;
    granter.close().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same for a welcome whose event never arrives: once 60 seconds pass
/// on the victim's timeline, it forgets the space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_welcome_whose_event_never_arrives_leaves_nothing() {
    let dir = dir("never");
    let clock = clock();
    let granter = memory(103).await;
    let victim = stored(&dir, 104, &clock).await;
    let known = known_space(&granter, &victim).await;
    let id = victim.id();
    victim.close().await.unwrap();
    drop(victim);
    let (space, sealed) = taken_back(&granter, &known, id).await;
    let forged = forge(&dir, 104, &clock, &sealed, |welcome| {
        welcome.event = EventId([9; 32]);
    })
    .await;
    granter
        .engine()
        .keep_unchecked_welcome(device_of(id), ev(known.id()), forged)
        .await
        .unwrap();

    let victim = stored(&dir, 104, &clock).await;
    until("the space followed to check it", async || {
        follows(&victim, space.id()).await
    })
    .await;
    carry(&granter, &victim, space.id()).await;
    // Still waiting for the event the welcome names.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(follows(&victim, space.id()).await);
    clock.advance(61);
    holds_nothing(&dir, 104, &clock, victim, space.id()).await;
    granter.close().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same for a welcome whose event its approver did not author: a
/// device that shares another space with the victim hands it a welcome of
/// the granter's event, naming itself as approver. Check 2 fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_welcome_whose_event_its_approver_did_not_author_leaves_nothing() {
    let dir = dir("approver");
    let clock = clock();
    let granter = memory(105).await;
    let other = memory(106).await;
    let victim = stored(&dir, 107, &clock).await;
    let known = known_space(&granter, &victim).await;
    let shared = known_space(&other, &victim).await;
    let id = victim.id();
    victim.close().await.unwrap();
    drop(victim);
    let (space, sealed) = taken_back(&granter, &known, id).await;
    let approver = device_of(other.id());
    let forged = forge(&dir, 107, &clock, &sealed, |welcome| {
        welcome.approver = approver;
    })
    .await;
    other
        .engine()
        .keep_unchecked_welcome(device_of(id), ev(shared.id()), forged)
        .await
        .unwrap();

    let victim = stored(&dir, 107, &clock).await;
    until("the space followed to check it", async || {
        follows(&victim, space.id()).await
    })
    .await;
    carry(&granter, &victim, space.id()).await;
    holds_nothing(&dir, 107, &clock, victim, space.id()).await;
    for device in [granter, other] {
        device.close().await.unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Ten welcomes handed over one connection at once: at most 8 are being
/// checked at a time, the others wait their turn, and every one of them,
/// genuine, ends up followed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_welcomes_on_one_connection_are_checked_eight_at_a_time() {
    let dir = dir("ten");
    let clock = clock();
    let granter = memory(108).await;
    let victim = stored(&dir, 109, &clock).await;
    let known = known_space(&granter, &victim).await;
    let id = victim.id();
    victim.close().await.unwrap();
    drop(victim);
    let mut spaces = Vec::new();
    for _ in 0..10 {
        let space = space_with_note(&granter).await;
        space
            .admit_member(known.id(), id, Level::Read)
            .await
            .unwrap();
        spaces.push(space);
    }
    assert_eq!(granter.waiting_welcomes().len(), 10);

    let victim = stored(&dir, 109, &clock).await;
    for space in &spaces {
        let space = space.id();
        until("every space held", async || holds(&victim, space).await).await;
    }
    let (received, followed, peak, _) = victim.engine().welcome_counts_now();
    assert_eq!(received, 10);
    assert_eq!(followed, 10);
    assert!((1..=8).contains(&peak), "{peak} at once");
    granter.close().await.unwrap();
    victim.close().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A space the victim forgot while its roster granted it stays forgotten:
/// the welcome it was admitted by, handed over again, follows nothing and
/// fetches nothing, before and after a reopen. Once the application lifts
/// the block, the next welcome brings it back. Forgotten again, only an
/// administrator's new grant brings it back, and takes it off the list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forgotten_space_stays_forgotten_until_it_is_granted_again() {
    let dir = dir("forgotten");
    let clock = clock();
    let granter = memory(110).await;
    let victim = stored(&dir, 111, &clock).await;
    let known = known_space(&granter, &victim).await;
    let id = victim.id();
    victim.close().await.unwrap();
    drop(victim);
    let space = space_with_note(&granter).await;
    space
        .admit_member(known.id(), id, Level::Read)
        .await
        .unwrap();
    let sealed = granter
        .engine()
        .waiting_sealed(&device_of(id), &ev(space.id()))
        .unwrap();
    let victim = stored(&dir, 111, &clock).await;
    until("the space held", async || holds(&victim, space.id()).await).await;

    victim
        .space(space.id())
        .await
        .unwrap()
        .forget()
        .await
        .unwrap();
    assert_eq!(victim.forgotten_spaces().await, vec![space.id()]);
    // The same welcome, handed over again.
    granter
        .engine()
        .keep_unchecked_welcome(device_of(id), ev(known.id()), sealed.clone())
        .await
        .unwrap();
    until("the welcome handed over again", async || {
        victim.engine().welcome_counts_now().0 >= 2
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!follows(&victim, space.id()).await, "not followed");
    assert_eq!(victim.engine().welcome_counts_now().1, 1, "no fetch");

    // The list survives a reopen, and the welcome is refused again.
    victim.close().await.unwrap();
    drop(victim);
    let victim = stored(&dir, 111, &clock).await;
    assert_eq!(victim.forgotten_spaces().await, vec![space.id()]);
    until("the welcome handed over after the reopen", async || {
        victim.engine().welcome_counts_now().0 >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!follows(&victim, space.id()).await, "not followed");
    assert_eq!(victim.engine().welcome_counts_now().1, 0, "no fetch");

    // Lifted: the next welcome, handed over on the next connection, is
    // followed.
    assert!(victim.unblock_forgotten(space.id()).await.unwrap());
    assert!(victim.forgotten_spaces().await.is_empty());
    victim.close().await.unwrap();
    drop(victim);
    let victim = stored(&dir, 111, &clock).await;
    // The granter ends a waiting welcome once a connection admits the
    // victim's attach of the known space, as the last one did: once this
    // one has, the welcome waits again, as one its signer still keeps,
    // and the connection hands it over.
    until("the victim is connected again", async || {
        known.connected_members().contains(&id)
    })
    .await;
    granter
        .engine()
        .keep_unchecked_welcome(device_of(id), ev(known.id()), sealed)
        .await
        .unwrap();
    until("the space held once the block is lifted", async || {
        holds(&victim, space.id()).await
    })
    .await;
    // Its check over: a connection takes one welcome of a space at a time.
    until("its check over", async || {
        victim.engine().welcome_counts_now().3 == 0
    })
    .await;

    // Forgotten again; then removed and granted anew.
    victim
        .space(space.id())
        .await
        .unwrap()
        .forget()
        .await
        .unwrap();
    assert_eq!(victim.forgotten_spaces().await, vec![space.id()]);
    space.remove(id).await.unwrap();
    space
        .admit_member(known.id(), id, Level::Write)
        .await
        .unwrap();
    until("the space held on the new grant", async || {
        holds(&victim, space.id()).await
    })
    .await;
    assert!(victim.forgotten_spaces().await.is_empty());
    assert_eq!(
        victim.space(space.id()).await.unwrap().level().await,
        Some(Level::Write)
    );

    granter.close().await.unwrap();
    victim.close().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
