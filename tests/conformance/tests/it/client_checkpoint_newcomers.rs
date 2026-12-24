//! Newcomers that start from a space snapshot after a checkpoint, with a
//! peer on loopback (roster.md, 3.15.1 What follows a checkpoint; units.md,
//! "A base"): the units before the newcomer's base are stubs there, and an
//! administrator's grant that cites one of them, as a parent other than its
//! `prev`, is read as following the checkpoint by the cuts the stub
//! carries. So a newcomer admitted "from now on", by mailbox or by link,
//! after two members wrote past the checkpoint, joins, reads and writes,
//! and does so again once it is opened again from its directory; so does
//! one admitted by an administrator who was itself admitted after the
//! checkpoint, once another member wrote past it. Every wait has a
//! deadline, and nothing leaves the host.

use frasil::{
    CheckpointId, CheckpointPolicy, Device, HistoryMode, Level, Options, Space, SpaceId, Storage,
};
use frasil_conformance::spawn_loopback;
use frasil_events::{EventId, kind};
use frasil_peers::body::StorageBody;
use frasil_relay::testing::TestPeer;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The longest one wait polls its condition.
const DEADLINE: Duration = Duration::from_secs(90);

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

/// A device in memory whose checkpoint policy is manual and keeps
/// everything.
async fn device(key: u8) -> Device {
    device_in(Storage::Memory, key).await
}

/// A device stored in `storage`, whose checkpoint policy is manual and
/// keeps everything, given at open so that a device opened again does not
/// forget under the default policy first.
async fn device_in(storage: Storage, key: u8) -> Device {
    Device::open_with(
        storage,
        &[key; 32],
        Options::new()
            .loopback()
            .checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false)),
    )
    .await
    .expect("a device")
}

/// An empty directory of this test run for one device.
fn directory(name: &str) -> PathBuf {
    let at = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("checkpoint-newcomers")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).unwrap();
    at
}

/// A space's ID as the engine names it.
fn event_of(space: &Space) -> EventId {
    EventId(*space.id().as_bytes())
}

/// The checkpoint in effect at a device's replica of the space.
async fn in_effect(space: &Space) -> Option<CheckpointId> {
    space.checkpoints().await.ok()?.in_effect
}

/// Writes `words` at the end of a document's body.
async fn append(document: &frasil::Document, words: &str) {
    document
        .edit(|doc| {
            let body = doc.get_text("body");
            body.insert(body.len_unicode(), words)
        })
        .await
        .expect("an edit");
}

/// Waits until `device`, which administers the space, has signed its
/// acknowledgement of the checkpoint for the peer, and the peer holds it.
/// Signed later, it would follow the edits a test makes next, and the next
/// grant would cite it in their place.
async fn acknowledged(device: &Device, space: &Space) {
    let id = event_of(space);
    until(|| async {
        device.engine().events(&id).await.iter().any(|signed| {
            frasil_events::decode(signed).is_ok_and(|event| {
                event.kind() == kind::STORAGE
                    && StorageBody::read(event.unverified_body()) == Ok(StorageBody::Ack)
            })
        })
    })
    .await;
    until(|| async { space.is_durable().await }).await;
}

/// Waits until the device's copy of a document reads `expected`.
async fn reads(space: &Space, note: frasil::StreamId, expected: &str) {
    until(|| async {
        match space.document(note).await {
            Ok(found) => found.text("body").await.is_ok_and(|text| text == expected),
            Err(_) => false,
        }
    })
    .await;
}

/// The last space event `by` signed, as `by` holds it.
async fn last_space_event(by: &Device, space: &EventId) -> frasil_events::Event {
    let me = by.engine().device_id();
    by.engine()
        .events(space)
        .await
        .iter()
        .filter_map(|signed| frasil_events::decode(signed).ok())
        .rfind(|event| event.kind() == kind::SPACE && *event.author() == me)
        .expect("a space event of the device")
}

/// Asserts that `grant` cites, as a parent other than its `prev`, an event
/// that `newcomer` holds only as a stub of its base: what the newcomer
/// reads following from.
async fn cites_a_stub(newcomer: &Device, space: &EventId, grant: &frasil_events::Event) {
    let parents: Vec<EventId> = grant
        .parents()
        .iter()
        .copied()
        .filter(|&p| Some(p) != grant.prev())
        .collect();
    let stubbed = newcomer
        .engine()
        .read(space, |replica| {
            let log = replica.log().expect("a log");
            parents
                .iter()
                .any(|&p| log.event(p).is_none() && log.stub(p).is_some())
        })
        .await
        .expect("the space");
    assert!(
        stubbed,
        "the grant cites a unit the newcomer holds as a stub"
    );
}

/// The name of an event's class at a device, `None` while valid or not
/// held.
async fn class_of(device: &Device, space: &EventId, event: &EventId) -> Option<&'static str> {
    device
        .engine()
        .read(space, |replica| replica.status(event).copied())
        .await
        .ok()
        .flatten()
        .and_then(|status| status.class())
        .map(|class| frasil_base::errors::Class::name(class))
}

/// Alice administers alone, and Carol writes. A checkpoint takes effect;
/// then both write past it, Alice and after her Carol, and Alice reads
/// Carol's edit, so that Alice's heads are Carol's unit after the
/// checkpoint.
struct Edited {
    peer: TestPeer,
    alice: Device,
    carol: Device,
    space: Space,
    carols: Space,
    note: frasil::StreamId,
}

/// What the note reads once Alice and Carol wrote past the checkpoint.
const EDITED: &str = "before, Alice, Carol";

async fn edited_after_the_checkpoint() -> Edited {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let carol = device(3).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let note = space.create_document().unwrap();
    append(&note, "before").await;
    let joining = within(carol.join_via_peer(&peer.origin, "Carol", |_, _| async { true }))
        .await
        .unwrap();
    within(space.admit(joining.text(), Level::Write, "Alice", |_, _| async { true }))
        .await
        .unwrap();
    let carols = within(joining.joined()).await.unwrap();
    reads(&carols, note.id(), "before").await;
    until(|| async { space.is_durable().await && carols.is_durable().await }).await;

    let c = within(space.propose_checkpoint()).await.unwrap();
    until(|| async { in_effect(&carols).await == Some(c) }).await;
    acknowledged(&alice, &space).await;
    until(|| async { carols.is_durable().await }).await;

    append(&note, ", Alice").await;
    reads(&carols, note.id(), "before, Alice").await;
    let carols_note = carols.document(note.id()).await.unwrap();
    append(&carols_note, ", Carol").await;
    reads(&space, note.id(), EDITED).await;
    until(|| async { space.is_durable().await && carols.is_durable().await }).await;
    Edited {
        peer,
        alice,
        carol,
        space,
        carols,
        note: note.id(),
    }
}

/// The newcomer joined: Alice's grant cites a unit it holds as a stub and
/// is valid there, it can write, it reads the note, and what it writes
/// reaches both writers; what they write next reaches it. Returns the
/// grant and what the note then reads.
async fn joined_reads_and_writes(at: &Edited, bob: &Device, bobs: &Space) -> (EventId, String) {
    let id = event_of(&at.space);
    let grant = last_space_event(&at.alice, &id).await;
    cites_a_stub(bob, &id, &grant).await;
    assert_eq!(class_of(bob, &id, &grant.id()).await, None, "a valid grant");
    assert_eq!(class_of(&at.alice, &id, &grant.id()).await, None);
    assert_eq!(bobs.level().await, Some(Level::Write));
    reads(bobs, at.note, EDITED).await;
    let bobs_note = bobs.document(at.note).await.unwrap();
    append(&bobs_note, ", Bob").await;
    let text = format!("{EDITED}, Bob");
    reads(&at.space, at.note, &text).await;
    reads(&at.carols, at.note, &text).await;
    // Carol, who reads Bob's edit, holds the grant it rests on, valid.
    assert_eq!(class_of(&at.carol, &id, &grant.id()).await, None);
    let alices_note = at.space.document(at.note).await.unwrap();
    append(&alices_note, ", Alice again").await;
    reads(&at.carols, at.note, &format!("{text}, Alice again")).await;
    let carols_note = at.carols.document(at.note).await.unwrap();
    append(&carols_note, ", Carol again").await;
    let text = format!("{text}, Alice again, Carol again");
    reads(&at.space, at.note, &text).await;
    reads(bobs, at.note, &text).await;
    (grant.id(), text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_from_now_on_joins_by_mailbox_after_two_writers_edited_past_the_checkpoint() {
    let at = edited_after_the_checkpoint().await;
    let at_bob = directory("mailbox-bob");
    let bob = device_in(Storage::Directory(at_bob.clone()), 2).await;
    let joining = within(bob.join_via_peer(&at.peer.origin, "Bob", |_, _| async { true }))
        .await
        .unwrap();
    within(at.space.admit_with(
        joining.text(),
        Level::Write,
        HistoryMode::FromNowOn,
        "Alice",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    let bobs = within(joining.joined()).await.expect("Bob joins");
    let (grant, text) = joined_reads_and_writes(&at, &bob, &bobs).await;

    // Bob's device closes once what it holds is at the peer, and opens
    // again from its directory: offline, the grant is still valid and the
    // note reads as before; with the peer, what each writes reaches the
    // others.
    let id = event_of(&at.space);
    let space_id: SpaceId = bobs.id();
    until(|| async { bobs.is_durable().await }).await;
    bob.close().await.unwrap();
    let bob = device_in(Storage::Directory(at_bob.clone()), 2).await;
    assert!(bob.peers().is_empty(), "offline");
    let bobs = bob.space(space_id).await.unwrap();
    assert_eq!(class_of(&bob, &id, &grant).await, None, "valid on opening");
    assert_eq!(bobs.level().await, Some(Level::Write));
    reads(&bobs, at.note, &text).await;

    bob.connect(&at.peer.origin).await.unwrap();
    within(bobs.wait_write_ready(Duration::from_secs(30)))
        .await
        .unwrap();
    let carols_note = at.carols.document(at.note).await.unwrap();
    append(&carols_note, ", Carol later").await;
    let text = format!("{text}, Carol later");
    reads(&bobs, at.note, &text).await;
    let bobs_note = bobs.document(at.note).await.unwrap();
    append(&bobs_note, ", Bob again").await;
    let text = format!("{text}, Bob again");
    reads(&at.space, at.note, &text).await;
    reads(&at.carols, at.note, &text).await;
    assert_eq!(class_of(&bob, &id, &grant).await, None);

    at.alice.close().await.unwrap();
    at.carol.close().await.unwrap();
    bob.close().await.unwrap();
    at.peer.shutdown().await;
    let _ = std::fs::remove_dir_all(&at_bob);
}

#[cfg(feature = "ext-invite-links")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_from_now_on_joins_by_link_after_two_writers_edited_past_the_checkpoint() {
    let at = edited_after_the_checkpoint().await;
    let bob = device(2).await;
    let link = within(at.space.invite_link_with(
        Level::Write,
        Duration::from_secs(900),
        HistoryMode::FromNowOn,
    ))
    .await
    .unwrap();
    let bobs = within(bob.join(&link, "Bob", |_, _| async { true }))
        .await
        .expect("Bob joins");
    joined_reads_and_writes(&at, &bob, &bobs).await;

    at.alice.close().await.unwrap();
    at.carol.close().await.unwrap();
    bob.close().await.unwrap();
    at.peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_admitted_after_the_checkpoint_admits_a_newcomer_from_now_on() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let note = space.create_document().unwrap();
    append(&note, "before").await;
    let c = within(space.propose_checkpoint()).await.unwrap();
    acknowledged(&alice, &space).await;

    // Carol is admitted to administer after the checkpoint.
    let carol = device(3).await;
    let joining = within(carol.join_via_peer(&peer.origin, "Carol", |_, _| async { true }))
        .await
        .unwrap();
    within(space.admit_administrator(
        joining.text(),
        100,
        HistoryMode::WithHistory,
        "Alice",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    let carols = within(joining.joined()).await.unwrap();
    until(|| async { in_effect(&carols).await == Some(c) }).await;
    reads(&carols, note.id(), "before").await;
    until(|| async { space.is_durable().await && carols.is_durable().await }).await;
    // Alice edits; Carol reads the edit, so that her heads are Alice's
    // unit after the checkpoint.
    append(&note, ", after").await;
    reads(&carols, note.id(), "before, after").await;
    until(|| async { space.is_durable().await }).await;

    // Carol admits Bob from now on.
    let bob = device(2).await;
    let joining = within(bob.join_via_peer(&peer.origin, "Bob", |_, _| async { true }))
        .await
        .unwrap();
    within(carols.admit_with(
        joining.text(),
        Level::Write,
        HistoryMode::FromNowOn,
        "Carol",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    let bobs = within(joining.joined()).await.expect("Bob joins");
    let id = event_of(&space);
    let grant = last_space_event(&carol, &id).await;
    cites_a_stub(&bob, &id, &grant).await;
    assert_eq!(
        class_of(&bob, &id, &grant.id()).await,
        None,
        "a valid grant"
    );
    assert_eq!(class_of(&alice, &id, &grant.id()).await, None);
    assert_eq!(bobs.level().await, Some(Level::Write));
    reads(&bobs, note.id(), "before, after").await;

    alice.close().await.unwrap();
    carol.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}
