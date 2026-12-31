//! Unhosted spaces beside a peer (ext-unhosted-spaces.md): devices that use
//! a peer for their other spaces never show it an unhosted one. The peer
//! records what every connection showed it, and these scenarios assert
//! there that no `Present` names the space, that it hosts nothing of it,
//! and that nothing was deposited for it:
//!
//! - a device that creates one while connected, and again after a restart
//!   with nothing repeated by the application;
//! - devices that join one, nearby and by a grant whose welcome goes over a
//!   member connection, and sync documents and a blob in it over their
//!   member connection while they use the peer for a hosted space;
//! - a call that needs a peer is refused at once, connected or not;
//! - with ext-libraries, a ticket the device holds for creating spaces is
//!   not spent on an unhosted one.
//!
//! Nothing leaves the host, and every wait has a deadline.
#![cfg(feature = "ext-unhosted-spaces")]

use frasil::{Device, Error, HistoryMode, Level, Options, Space, Storage};
use frasil_conformance::spawn_loopback;
use frasil_relay::testing::{TestPeer, Watch};
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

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

fn options() -> Options {
    Options::new().loopback().never_restored()
}

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], options())
        .await
        .expect("a device")
}

fn directory(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("frasil-unhosted")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn id(space: &Space) -> [u8; 32] {
    *space.id().as_bytes()
}

/// Every space any connection presented to the peer.
fn presented(watch: &Watch) -> Vec<[u8; 32]> {
    watch
        .connections()
        .iter()
        .flat_map(|shown| shown.presented.iter().map(|(space, _)| *space))
        .collect()
}

/// The peer never saw `space`: no connection presented it, and the peer
/// holds nothing of it.
fn never_seen(peer: &TestPeer, watch: &Watch, space: &Space) {
    assert!(
        !presented(watch).contains(&id(space)),
        "an unhosted space was presented"
    );
    assert!(!peer.peer.hosts(&id(space)), "the peer hosts it");
    assert!(
        peer.peer.entries(&id(space)).is_none(),
        "the peer keeps entries of it"
    );
}

/// Waits until a connection of `device`'s has presented `space` and the
/// peer acknowledged its changes: what the device does for a hosted space,
/// which the unhosted one is checked beside.
async fn hosted_at(watch: &Watch, space: &Space) {
    until(|| async { presented(watch).contains(&id(space)) }).await;
    within(space.wait_durable(DEADLINE)).await.unwrap();
}

async fn write(space: &Space, text: &str) -> frasil::Document {
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, text))
        .await
        .unwrap();
    note
}

async fn text(space: &Space, id: frasil::StreamId) -> Option<String> {
    match space.document(id).await {
        Ok(doc) => doc.text("body").await.ok(),
        Err(_) => None,
    }
}

/// A device connected to a peer creates an unhosted space and writes in
/// it: the peer never learns its ID, before or after the device opens
/// again and connects, with nothing repeated by the application. The
/// device's hosted space, beside it, is presented as always.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_never_shows_its_peer_an_unhosted_space_after_a_restart_too() {
    let peer = spawn_loopback().await.unwrap();
    let watch = peer.peer.watch();
    let dir = directory("restart");
    let alice = Device::open_with(Storage::Directory(dir.clone()), &[1; 32], options())
        .await
        .unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let hosted = alice.create_space().await.unwrap();
    let unhosted = alice.create_unhosted_space().await.unwrap();
    write(&hosted, "hosted").await;
    write(&unhosted, "unhosted").await;
    hosted_at(&watch, &hosted).await;
    // A call that needs a peer is refused at once, with the peer connected.
    let started = Instant::now();
    assert!(matches!(
        unhosted
            .admit("123456", Level::Write, "Alice", |_, _| async { true })
            .await,
        Err(Error::Unhosted(_))
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
    never_seen(&peer, &watch, &unhosted);
    alice.close().await.unwrap();

    let connections = watch.connections().len();
    let alice = Device::open_with(Storage::Directory(dir), &[1; 32], options())
        .await
        .unwrap();
    let unhosted = alice.space(unhosted.id()).await.unwrap();
    assert!(
        unhosted.is_unhosted().await,
        "the mark is read from the store"
    );
    alice.connect(&peer.origin).await.unwrap();
    until(|| async {
        watch.connections()[connections..].iter().any(|shown| {
            shown
                .presented
                .iter()
                .any(|(space, _)| *space == id(&hosted))
        })
    })
    .await;
    write(&unhosted, "after").await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    never_seen(&peer, &watch, &unhosted);
    assert!(
        watch
            .connections()
            .iter()
            .all(|shown| shown.deposits.is_empty()),
        "nothing was deposited"
    );
    alice.close().await.unwrap();
    peer.shutdown().await;
}

/// Two devices, each connected to the peer for a hosted space, share an
/// unhosted one: Bob joins it nearby, Carol by a grant whose welcome goes
/// over a member connection. They sync documents and a blob in it over
/// member connections; the peer sees none of it, and no welcome is
/// deposited there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_that_use_a_peer_for_another_space_sync_an_unhosted_one_without_it() {
    let peer = spawn_loopback().await.unwrap();
    let watch: Arc<Watch> = peer.peer.watch();
    let alice = device(2).await;
    let bob = device(3).await;
    let carol = device(4).await;
    for device in [&alice, &bob, &carol] {
        device.connect(&peer.origin).await.unwrap();
    }
    let hosted = alice.create_space().await.unwrap();
    let unhosted = alice.create_unhosted_space().await.unwrap();
    let note = write(&unhosted, "before").await;
    let blobs = unhosted.create_blobs().unwrap();
    let file: Vec<u8> = (0..700_000u32).map(|i| (i % 233) as u8).collect();
    let blob = blobs.put(Some("stems.bin"), &file).await.unwrap();

    // Bob joins nearby.
    let invitation = unhosted
        .invite_with(
            Level::Write,
            HistoryMode::WithHistory,
            "Alice",
            |_, _| async { true },
        )
        .await
        .unwrap();
    let bobs = within(bob.join(invitation.text(), "Bob", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();
    assert!(bobs.is_unhosted().await);
    until(|| async { text(&bobs, note.id()).await.as_deref() == Some("before") }).await;
    let bobs_blob = within(async {
        loop {
            if let Ok(found) = bobs.blobs(blobs.id()).await
                && let Ok(Some(bytes)) = found.get(blob, &frasil::Read::new()).await
            {
                return bytes;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert_eq!(bobs_blob, file);
    let theirs = bobs.document(note.id()).await.unwrap();
    theirs
        .edit(|doc| doc.get_text("body").insert(6, ", Bob"))
        .await
        .unwrap();
    until(|| async { text(&unhosted, note.id()).await.as_deref() == Some("before, Bob") }).await;

    // Carol: a direct member of the hosted space, granted the unhosted one
    // with no code. Alice is connected to the peer, and deposits nothing.
    let invitation = hosted
        .invite(Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    within(carol.join(invitation.text(), "Carol", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();
    unhosted
        .admit_member(hosted.id(), carol.id(), Level::Write)
        .await
        .unwrap();
    let carols = within(async {
        loop {
            if let Ok(held) = carol.space(unhosted.id()).await
                && held.level().await.is_some()
            {
                return held;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(carols.is_unhosted().await);
    until(|| async { text(&carols, note.id()).await.as_deref() == Some("before, Bob") }).await;

    hosted_at(&watch, &hosted).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    never_seen(&peer, &watch, &unhosted);
    assert!(
        watch
            .connections()
            .iter()
            .all(|shown| shown.deposits.is_empty()),
        "no welcome was deposited at the peer"
    );
    for device in [alice, bob, carol] {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
}

/// A ticket the device holds for creating spaces goes to its next hosted
/// space, never to an unhosted one (ext-unhosted-spaces.md, "The client's
/// rule").
#[cfg(feature = "ext-libraries")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unhosted_space_spends_no_library_ticket() {
    use frasil_libraries::{Issuer, LibraryId, Purpose, Ticket, TrustedIssuers};
    use frasil_relay::libraries::LibrarySettings;
    let issuer = Issuer::from_seed(&[12; 32]);
    let peer = frasil_relay::testing::spawn_with(frasil_relay::testing::Options {
        settings: frasil_relay::Settings {
            libraries: LibrarySettings {
                issuers: TrustedIssuers::new([*issuer.public()]).unwrap(),
                ..LibrarySettings::default()
            },
            ..frasil_conformance::settings()
        },
        ..frasil_relay::testing::Options::default()
    })
    .await
    .unwrap();
    let watch = peer.peer.watch();
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ticket = issuer.sign(&Ticket {
        library: LibraryId::new("project:unhosted").unwrap(),
        id: [7; 16],
        purpose: Purpose::Create,
        not_after: wall + 3600,
        issuer: *issuer.public(),
        tokens: None,
    });
    let alice = device(5).await;
    alice.set_library_ticket(ticket).unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let unhosted = alice.create_unhosted_space().await.unwrap();
    write(&unhosted, "kept").await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(peer.peer.library_tickets_used().is_empty());
    never_seen(&peer, &watch, &unhosted);

    let hosted = alice.create_space().await.unwrap();
    write(&hosted, "hosted").await;
    hosted_at(&watch, &hosted).await;
    assert_eq!(peer.peer.library_tickets_used(), vec![[7; 16]]);
    alice.close().await.unwrap();
    peer.shutdown().await;
}

/// `newcomer` joins `space` nearby at `write`, with history, and stays
/// connected to its host.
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

/// Administration in an unhosted space, with every device connected to a
/// peer for a hosted space: raising an administrator, removing one, an
/// administrator's leave and an erasure open no administration connection
/// for it, so the peer never sees its ID or a pseudonym of it, and the
/// erasure waits on no peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn administering_an_unhosted_space_shows_the_peer_nothing() {
    let peer = spawn_loopback().await.unwrap();
    let watch = peer.peer.watch();
    let alice = device(21).await;
    let bob = device(22).await;
    let carol = device(23).await;
    for device in [&alice, &bob, &carol] {
        device.connect(&peer.origin).await.unwrap();
    }
    let hosted = alice.create_space().await.unwrap();
    write(&hosted, "hosted").await;
    let unhosted = alice.create_unhosted_space().await.unwrap();
    write(&unhosted, "unhosted").await;
    let bobs = joined(&unhosted, &bob).await;
    let carols = joined(&unhosted, &carol).await;

    // Two administrators raised, one removed: durable by a member.
    unhosted.raise(bob.id(), 1).await.unwrap();
    unhosted.raise(carol.id(), 1).await.unwrap();
    until(|| async {
        bobs.level().await == Some(Level::Administer)
            && carols.level().await == Some(Level::Administer)
    })
    .await;
    within(unhosted.flush()).await.unwrap();
    unhosted.remove(carol.id()).await.unwrap();
    within(unhosted.flush()).await.unwrap();

    // An administrator leaves, held by Alice.
    within(bobs.leave()).await.unwrap();

    // The erasure, with no member left connected: at once.
    let started = Instant::now();
    within(unhosted.erase()).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );

    hosted_at(&watch, &hosted).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    never_seen(&peer, &watch, &unhosted);
    for device in [alice, bob, carol] {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
}

/// A person's new device, admitted over a direct connection while both
/// devices are connected to a peer and their upkeep runs, takes the
/// person's hosted and unhosted spaces; the peer is shown the hosted one
/// alone, by either device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_of_a_person_shows_the_peer_none_of_its_unhosted_spaces() {
    let peer = spawn_loopback().await.unwrap();
    let watch = peer.peer.watch();
    let desktop = device(24).await;
    let person = desktop.make_person(&[24; 32]).await.unwrap();
    desktop.connect(&peer.origin).await.unwrap();
    let hosted = desktop.create_space().await.unwrap();
    write(&hosted, "hosted").await;
    let unhosted = desktop.create_unhosted_space().await.unwrap();
    let note = write(&unhosted, "unhosted").await;
    hosted_at(&watch, &hosted).await;

    let laptop = device(25).await;
    laptop.connect(&peer.origin).await.unwrap();
    // The laptop connects to the peer again throughout the join, as an
    // upkeep pass or the application would: each call keeps its one
    // connection and presents on it what the device holds by then.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reconnecting = {
        let (laptop, stop, origin) = (laptop.clone(), stop.clone(), peer.origin.clone());
        tokio::spawn(async move {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = laptop.connect(&origin).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };
    let invitation = within(desktop.invite_device("Desktop", |_, _| async { true }))
        .await
        .unwrap();
    let spaces = within(laptop.join_person(
        invitation.text(),
        person,
        "Laptop",
        &[25; 32],
        |_, _| async { true },
    ))
    .await
    .unwrap();
    within(invitation.admitted()).await.unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    reconnecting.await.unwrap();
    assert!(spaces.iter().any(|space| space.id() == unhosted.id()));
    let laptops = laptop.space(unhosted.id()).await.unwrap();
    assert!(laptops.is_unhosted().await);
    until(|| async { text(&laptops, note.id()).await.as_deref() == Some("unhosted") }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    never_seen(&peer, &watch, &unhosted);
    desktop.close().await.unwrap();
    laptop.close().await.unwrap();
    peer.shutdown().await;
}

/// A space file of an unhosted space, imported by a device connected to a
/// peer: the device reads the space from the file and shows the peer
/// nothing of it (ext-unhosted-spaces.md, "Space files"). The import needs
/// no rule of its own: what keeps the space off the peer is the client's
/// rule on every connection, read from the genesis the file carries, which
/// this checks on the space-file route.
#[cfg(feature = "space-files")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_file_of_an_unhosted_space_is_imported_off_the_peer() {
    use frasil::space_files::{Export, Opened};
    use frasil::{SpaceFile, SpaceFileFormat, StreamKind};

    struct Notes;
    impl SpaceFileFormat for Notes {
        const KIND: &'static str = "example.notes";
        type Opened = Space;
        async fn open(space: Space) -> frasil::Result<Space> {
            let streams = space.streams().await?;
            if streams.iter().any(|s| s.kind == StreamKind::Document) {
                Ok(space)
            } else {
                Err(Error::Class("WrongKind"))
            }
        }
    }

    let peer = spawn_loopback().await.unwrap();
    let watch = peer.peer.watch();
    let alice = device(26).await;
    alice.connect(&peer.origin).await.unwrap();
    let unhosted = alice.create_unhosted_space().await.unwrap();
    let note = write(&unhosted, "carried").await;
    let file = SpaceFile::<Notes>::export(&unhosted, Export::default())
        .await
        .unwrap();

    let dan = device(27).await;
    dan.connect(&peer.origin).await.unwrap();
    let Opened::Reading(dans) = SpaceFile::<Notes>::import_bytes(&dan, file.bytes(), None)
        .await
        .unwrap()
    else {
        panic!("a reader by keys");
    };
    assert!(dans.is_unhosted().await);
    assert_eq!(text(&dans, note.id()).await.as_deref(), Some("carried"));
    let again = dan.connect(&peer.origin).await;
    assert!(again.is_ok());
    tokio::time::sleep(Duration::from_secs(2)).await;
    never_seen(&peer, &watch, &unhosted);
    alice.close().await.unwrap();
    dan.close().await.unwrap();
    peer.shutdown().await;
}

/// A person's new device admitted through a peer takes the person's hosted
/// space through it at once, and the unhosted one over a member connection
/// once the two devices meet, from a welcome that waited on the approving
/// device: the peer is never shown the unhosted space
/// (ext-unhosted-spaces.md, "Admission and welcomes").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_admitted_through_a_peer_takes_unhosted_spaces_from_a_member() {
    let peer = spawn_loopback().await.unwrap();
    let watch = peer.peer.watch();
    let open = |key: u8| async move {
        Device::open_with(Storage::Memory, &[key; 32], options().local_discovery())
            .await
            .expect("a device")
    };
    let desktop = open(28).await;
    let person = desktop.make_person(&[28; 32]).await.unwrap();
    desktop.connect(&peer.origin).await.unwrap();
    let hosted = desktop.create_space().await.unwrap();
    write(&hosted, "hosted").await;
    let unhosted = desktop.create_unhosted_space().await.unwrap();
    let note = write(&unhosted, "unhosted").await;
    hosted_at(&watch, &hosted).await;

    let laptop = open(29).await;
    let joining = within(laptop.join_person_via_peer(
        &peer.origin,
        person,
        "Laptop",
        &[29; 32],
        |_, _| async { true },
    ))
    .await
    .unwrap();
    within(desktop.admit_device(joining.text(), "Desktop", |_, _| async { true }))
        .await
        .unwrap();
    let spaces = within(joining.joined()).await.unwrap();
    assert!(spaces.iter().any(|space| space.id() == hosted.id()));
    assert!(
        !spaces.iter().any(|space| space.id() == unhosted.id()),
        "not through the peer"
    );
    let laptops = within(async {
        loop {
            if let Ok(space) = laptop.space(unhosted.id()).await
                && space.level().await.is_some()
            {
                return space;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(laptops.is_unhosted().await);
    until(|| async { text(&laptops, note.id()).await.as_deref() == Some("unhosted") }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    never_seen(&peer, &watch, &unhosted);
    desktop.close().await.unwrap();
    laptop.close().await.unwrap();
    peer.shutdown().await;
}
