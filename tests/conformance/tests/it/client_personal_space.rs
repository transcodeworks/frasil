//! The personal space on a device that joined its person through a peer,
//! on loopback (identity.md, 2.2 The person ID and the personal space): a
//! joined device tells it apart as the space the person's first device
//! founded, and, where that device founded two that grant the person
//! alone, takes it from `Device::confirm_personal_space`, keeps it across
//! a restart, and makes a recovery sheet that brings the person back.

use frasil::{Device, Error, Level, Options, PersonId, Space, SpaceId, Storage};
use frasil_conformance::spawn_loopback;
use frasil_events::EventId;
use frasil_relay::testing::TestPeer;
use frasil_space::{HistoryMode, Via};
use std::future::Future;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

async fn until<F: Future<Output = bool>>(mut check: impl FnMut() -> F) {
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

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "conformance-personal-space-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A device whose store is the directory `dir`, which it opens again.
async fn stored(dir: &std::path::Path, key: u8) -> Device {
    Device::open_with(
        Storage::Directory(dir.to_owned()),
        &[key; 32],
        Options::new().loopback().never_restored(),
    )
    .await
    .expect("a device")
}

/// Waits until the peer holds everything `space` wrote.
async fn durable(space: &Space) {
    until(|| async { space.is_durable().await }).await;
}

/// `new`, opened with the unlock key `[key; 32]`, joins `person` through
/// `peer`, admitted by `by`; every space that grants the person arrives.
async fn joins(peer: &TestPeer, by: &Device, new: &Device, key: u8, person: PersonId) {
    let joining =
        within(
            new.join_person_via_peer(&peer.origin, person, "New", &[key; 32], |_, _| async {
                true
            }),
        )
        .await
        .unwrap();
    within(by.admit_device(joining.text(), "Old", |_, _| async { true }))
        .await
        .unwrap();
    let joined = within(joining.finish()).await.unwrap();
    assert!(joined.arriving.is_empty() && joined.problem.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_device_told_its_personal_space_keeps_it_and_makes_a_sheet_that_recovers() {
    let peer = spawn_loopback().await.unwrap();
    let laptop = device(1).await;
    let person = laptop.make_person(&[1; 32]).await.unwrap();
    let personal = laptop.personal_space().await.unwrap();
    // A private space of the same first device, before any recovery entry:
    // two spaces grant the person alone, both founded by that device.
    let project = laptop.create_space().await.unwrap();
    laptop.connect(&peer.origin).await.unwrap();
    durable(&project).await;
    durable(&laptop.space(personal).await.unwrap()).await;

    let dir = temp_dir("told");
    let tablet = stored(&dir, 2).await;
    tablet.connect(&peer.origin).await.unwrap();
    joins(&peer, &laptop, &tablet, 2, person).await;
    assert_eq!(tablet.personal_space().await, None);
    assert!(matches!(
        tablet.create_recovery_sheet().await,
        Err(Error::NotAllowed(_))
    ));

    // The application passes on what the laptop knows.
    tablet.confirm_personal_space(personal).await.unwrap();
    assert_eq!(tablet.personal_space().await, Some(personal));
    // Once more changes nothing; the other candidate is refused now.
    tablet.confirm_personal_space(personal).await.unwrap();
    assert!(matches!(
        tablet.confirm_personal_space(project.id()).await,
        Err(Error::Invalid(_))
    ));

    // A restart keeps the answer.
    tablet.close().await.unwrap();
    let tablet = stored(&dir, 2).await;
    assert_eq!(tablet.personal_space().await, Some(personal));
    tablet.connect(&peer.origin).await.unwrap();

    // The tablet makes the person's first sheet, and a device that never
    // joined recovers the person from it.
    let sheet = tablet.create_recovery_sheet().await.unwrap();
    assert_eq!(sheet.personal_space(), personal);
    let text = sheet.text().to_string();
    drop(sheet);
    durable(&tablet.space(personal).await.unwrap()).await;
    let phone = within(Device::recover(
        Storage::Memory,
        &[3; 32],
        &text,
        &peer.origin,
        Options::new().loopback(),
    ))
    .await
    .unwrap();
    assert_eq!(phone.person().await, Some(person));
    assert_eq!(phone.personal_space().await, Some(personal));

    laptop.close().await.unwrap();
    tablet.close().await.unwrap();
    phone.close().await.unwrap();
    peer.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_space_of_a_later_device_does_not_hide_the_personal_space() {
    let peer = spawn_loopback().await.unwrap();
    let laptop = device(1).await;
    let person = laptop.make_person(&[1; 32]).await.unwrap();
    let personal = laptop.personal_space().await.unwrap();
    laptop.connect(&peer.origin).await.unwrap();
    durable(&laptop.space(personal).await.unwrap()).await;

    // With one space granting the person alone, the answer is that space.
    let tablet = device(2).await;
    tablet.connect(&peer.origin).await.unwrap();
    joins(&peer, &laptop, &tablet, 2, person).await;
    assert_eq!(tablet.personal_space().await, Some(personal));

    // The tablet makes a private space of its own and admits a third
    // device, which then holds two spaces that grant the person alone, and
    // takes the one the first device founded.
    let notes = tablet.create_space().await.unwrap();
    durable(&notes).await;
    let phone = device(3).await;
    phone.connect(&peer.origin).await.unwrap();
    joins(&peer, &tablet, &phone, 3, person).await;
    let mut held: Vec<SpaceId> = phone.spaces().await.iter().map(Space::id).collect();
    held.sort_unstable_by_key(ToString::to_string);
    let mut both = vec![personal, notes.id()];
    both.sort_unstable_by_key(ToString::to_string);
    assert_eq!(held, both);
    assert_eq!(phone.personal_space().await, Some(personal));

    laptop.close().await.unwrap();
    tablet.close().await.unwrap();
    phone.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_that_cannot_be_the_personal_space_is_refused() {
    let peer = spawn_loopback().await.unwrap();
    let laptop = device(1).await;

    // A device of no person.
    let own = laptop.create_space().await.unwrap();
    assert!(matches!(
        laptop.confirm_personal_space(own.id()).await,
        Err(Error::NotAllowed(_))
    ));

    let person = laptop.make_person(&[1; 32]).await.unwrap();
    let personal = laptop.personal_space().await.unwrap();
    // One space shared with another person's device.
    let shared = laptop.create_space().await.unwrap();
    let bob = device(9).await;
    laptop
        .engine()
        .grant_device(
            EventId(*shared.id().as_bytes()),
            bob.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    laptop.connect(&peer.origin).await.unwrap();
    durable(&shared).await;
    durable(&laptop.space(personal).await.unwrap()).await;

    let tablet = device(2).await;
    tablet.connect(&peer.origin).await.unwrap();
    joins(&peer, &laptop, &tablet, 2, person).await;
    // A private space the tablet founded is none of the first device's.
    let later = tablet.create_space().await.unwrap();
    assert!(matches!(
        tablet.confirm_personal_space(later.id()).await,
        Err(Error::Invalid(_))
    ));
    // A space the tablet does not hold.
    assert!(matches!(
        tablet.confirm_personal_space(own.id()).await,
        Err(Error::UnknownSpace)
    ));
    // The shared space grants the person and another device.
    assert!(tablet.space(shared.id()).await.is_ok());
    assert!(matches!(
        tablet.confirm_personal_space(shared.id()).await,
        Err(Error::Invalid(_))
    ));
    // The personal space is taken.
    tablet.confirm_personal_space(personal).await.unwrap();
    assert_eq!(tablet.personal_space().await, Some(personal));

    laptop.close().await.unwrap();
    tablet.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_device_names_no_personal_space_while_a_space_is_on_its_way() {
    let peer = spawn_loopback().await.unwrap();
    let laptop = device(1).await;
    let person = laptop.make_person(&[1; 32]).await.unwrap();
    let personal = laptop.personal_space().await.unwrap();
    let project = laptop.create_space().await.unwrap();
    laptop.connect(&peer.origin).await.unwrap();
    durable(&project).await;
    durable(&laptop.space(personal).await.unwrap()).await;
    // The peer answers every read credential of the personal space `busy`:
    // the new device follows it, and cannot fetch it yet.
    let refusals =
        frasil_relay::testing::refuse_read_presents(*personal.as_bytes(), "busy", usize::MAX);

    let tablet = device(2).await;
    tablet.connect(&peer.origin).await.unwrap();
    let joining =
        within(
            tablet
                .join_person_via_peer(&peer.origin, person, "New", &[2; 32], |_, _| async { true }),
        )
        .await
        .unwrap();
    within(laptop.admit_device(joining.text(), "Old", |_, _| async { true }))
        .await
        .unwrap();
    // The project has arrived, and the personal space has not.
    until(|| async {
        match tablet.space(project.id()).await {
            Ok(space) => space.level().await.is_some() && !refusals.refused().is_empty(),
            Err(_) => false,
        }
    })
    .await;
    // One space grants the person alone so far, and it is not the personal
    // space: the device names none, and writes no recovery entry there.
    assert_eq!(tablet.personal_space().await, None);
    assert!(matches!(
        tablet.create_recovery_sheet().await,
        Err(Error::NotAllowed(_))
    ));

    // The peer hands the personal space over. Both spaces grant the person
    // alone and the first device founded both, so the device is told.
    refusals.set_remaining(0);
    tokio::time::timeout(Duration::from_secs(150), joining.finish())
        .await
        .expect("finished past the wait")
        .unwrap();
    until(|| async {
        match tablet.space(personal).await {
            Ok(space) => space.level().await.is_some(),
            Err(_) => false,
        }
    })
    .await;
    assert_eq!(tablet.personal_space().await, None);
    tablet.confirm_personal_space(personal).await.unwrap();
    assert_eq!(tablet.personal_space().await, Some(personal));
    let sheet = tablet.create_recovery_sheet().await.unwrap();
    assert_eq!(sheet.personal_space(), personal);

    laptop.close().await.unwrap();
    tablet.close().await.unwrap();
    peer.shutdown().await;
}
