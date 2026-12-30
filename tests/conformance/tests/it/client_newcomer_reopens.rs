//! A newcomer admitted "from now on", closed and opened again from its
//! directory: it reads what was written before it from the space snapshot
//! it started from (units.md, 3.10 The space snapshot, "Using it", step 6),
//! offline and with the peer, whether the snapshot came through the peer,
//! by an invite link or over a nearby connection. What it writes after
//! lands where it should, and a compaction it writes keeps everyone's text.

use frasil::advanced::platform::ManualClock;
use frasil::{
    CheckpointId, CheckpointPolicy, Device, HistoryMode, Level, Options, Space, SpaceId, Storage,
    StreamId,
};
use frasil_conformance::spawn_loopback;
use frasil_events::EventId;
use frasil_relay::testing::TestPeer;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const DAY: u64 = 86_400;

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), future)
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
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
}

fn directory(name: &str) -> PathBuf {
    let at = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("newcomer-reopens")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).unwrap();
    at
}

/// A device on `at`, whose upkeep proposes and forgets by itself.
async fn open(at: &Path, key: u8, clock: &Arc<ManualClock>) -> Device {
    Device::open_with(
        Storage::Directory(at.to_owned()),
        &[key; 32],
        Options::new()
            .loopback()
            .clock(clock.clone())
            .checkpoint_policy(CheckpointPolicy::AUTOMATIC),
    )
    .await
    .unwrap()
}

/// [`open`], with a checkpoint policy that is manual and keeps everything,
/// given at open so that a device opened again does not forget under the
/// policy of [`open`] first.
async fn open_keeping(at: &Path, key: u8, clock: &Arc<ManualClock>) -> Device {
    Device::open_with(
        Storage::Directory(at.to_owned()),
        &[key; 32],
        Options::new()
            .loopback()
            .clock(clock.clone())
            .checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false)),
    )
    .await
    .unwrap()
}

fn wall() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn event_of(space: &Space) -> EventId {
    EventId(*space.id().as_bytes())
}

/// The note's text, or the error that stands in for it.
async fn text(space: &Space, note: StreamId) -> Result<String, String> {
    match space.document(note).await {
        Ok(document) => document.text("body").await.map_err(|e| e.to_string()),
        Err(error) => Err(error.to_string()),
    }
}

async fn append(space: &Space, note: StreamId, words: &str) -> frasil::Result<()> {
    let document = space.document(note).await?;
    let words = words.to_owned();
    document
        .edit(move |doc| {
            let body = doc.get_text("body");
            body.insert(body.len_unicode(), &words)
        })
        .await
        .map(|_| ())
}

async fn in_effect(space: &Space) -> Option<CheckpointId> {
    space.checkpoints().await.ok()?.in_effect
}

/// How the newcomer joins.
#[derive(Debug, Clone, Copy)]
enum Route {
    /// Through the peer's exchange mailbox.
    Mailbox,
    /// By an invite link that names the peer.
    #[cfg(feature = "ext-invite-links")]
    Link,
    /// Over a nearby connection with the administrator, who syncs with the
    /// peer.
    Nearby,
    /// As a guest, through the peer's exchange mailbox.
    #[cfg(feature = "ext-guests")]
    Guest,
}

/// Alice, who administers the space and syncs it with the peer, and Carol,
/// admitted from now on by `route` once Alice wrote "before" in a note.
struct Joined {
    peer: TestPeer,
    clock: Arc<ManualClock>,
    at_alice: PathBuf,
    at_carol: PathBuf,
    alice: Device,
    space: Space,
    carol: Device,
    carols: Space,
    note: StreamId,
    /// A blob stream with one file, put before the admission.
    files: Option<StreamId>,
    /// Whether the devices keep the policy [`open`] gives them, which
    /// proposes and forgets by itself.
    checkpointed: bool,
}

impl Joined {
    async fn new(name: &str, route: Route) -> Self {
        Self::with(name, route, false, false).await
    }

    /// With a blob stream holding one file, and with a checkpoint in effect
    /// before the admission, as asked.
    async fn with(name: &str, route: Route, files: bool, checkpointed: bool) -> Self {
        let peer = spawn_loopback().await.unwrap();
        let clock = Arc::new(ManualClock::new(1_000, Some(wall())));
        let at_alice = directory(&format!("{name}-alice"));
        let at_carol = directory(&format!("{name}-carol"));
        let alice = open(&at_alice, 1, &clock).await;
        let carol = open(&at_carol, 3, &clock).await;
        // Each test proposes and forgets when it means to, but the one
        // with checkpoints, which keeps the policy that does both by itself.
        if !checkpointed {
            for device in [&alice, &carol] {
                device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
            }
        }
        let space = alice.create_space().await.unwrap();
        alice.connect(&peer.origin).await.unwrap();
        let document = space.create_document().unwrap();
        document
            .edit(|doc| doc.get_text("body").insert(0, "before"))
            .await
            .unwrap();
        let note = document.id();
        let files = if files {
            let blobs = space.create_blobs().unwrap();
            blobs.put(Some("one"), b"put before").await.unwrap();
            Some(blobs.id())
        } else {
            None
        };
        if checkpointed {
            until(|| async { space.is_durable().await }).await;
            let checkpoint = space.propose_checkpoint().await.unwrap();
            until(|| async { in_effect(&space).await == Some(checkpoint) }).await;
        }
        until(|| async { space.is_durable().await }).await;
        let carols = match route {
            Route::Mailbox => {
                let joining =
                    within(carol.join_via_peer(&peer.origin, "Carol", |_, _| async { true }))
                        .await
                        .unwrap();
                within(space.admit_with(
                    joining.text(),
                    Level::Write,
                    HistoryMode::FromNowOn,
                    "Alice",
                    |_, _| async { true },
                ))
                .await
                .unwrap();
                within(joining.joined()).await.unwrap()
            }
            #[cfg(feature = "ext-invite-links")]
            Route::Link => {
                let link = within(space.invite_link_with(
                    Level::Write,
                    Duration::from_secs(3600),
                    HistoryMode::FromNowOn,
                ))
                .await
                .unwrap();
                within(carol.join(&link, "Carol", |_, _| async { true }))
                    .await
                    .unwrap()
            }
            #[cfg(feature = "ext-guests")]
            Route::Guest => {
                let joining =
                    within(carol.join_via_peer(&peer.origin, "Carol", |_, _| async { true }))
                        .await
                        .unwrap();
                let guest = frasil::Guest::new(Level::Write, [7; 16]).from_now_on();
                within(space.admit_guest(joining.text(), &guest, "Alice", |_, _| async { true }))
                    .await
                    .unwrap();
                within(joining.joined()).await.unwrap()
            }
            Route::Nearby => {
                let invitation = space
                    .invite_with(
                        Level::Write,
                        HistoryMode::FromNowOn,
                        "Alice",
                        |_, _| async { true },
                    )
                    .await
                    .unwrap();
                let carols = within(carol.join(invitation.text(), "Carol", |_, _| async { true }))
                    .await
                    .unwrap();
                within(invitation.admitted()).await.unwrap();
                carol.connect(&peer.origin).await.unwrap();
                carols
            }
        };
        let whole = text(&space, note).await.unwrap();
        until(|| async { text(&carols, note).await.as_deref() == Ok(&whole) }).await;
        Self {
            peer,
            clock,
            at_alice,
            at_carol,
            alice,
            space,
            carol,
            carols,
            note,
            files,
            checkpointed,
        }
    }

    /// Alice writes, and waits until Carol reads it.
    async fn alice_writes(&self, words: &str) {
        append(&self.space, self.note, words).await.unwrap();
        let whole = self.alices_text().await;
        until(|| async { text(&self.carols, self.note).await.as_deref() == Ok(&whole) }).await;
    }

    async fn alices_text(&self) -> String {
        text(&self.space, self.note).await.unwrap()
    }

    /// Carol's device, closed once everything it holds is at the peer and
    /// opened again from its directory, offline.
    async fn carol_opens_again(&mut self) {
        until(|| async { self.carols.is_durable().await }).await;
        let id: SpaceId = self.carols.id();
        self.carol.close().await.unwrap();
        self.carol = if self.checkpointed {
            open(&self.at_carol, 3, &self.clock).await
        } else {
            open_keeping(&self.at_carol, 3, &self.clock).await
        };
        assert!(self.carol.peers().is_empty(), "offline");
        self.carols = self.carol.space(id).await.unwrap();
    }

    async fn close(self) {
        self.carol.close().await.unwrap();
        self.alice.close().await.unwrap();
        self.peer.shutdown().await;
        for at in [&self.at_alice, &self.at_carol] {
            let _ = std::fs::remove_dir_all(at);
        }
    }
}

/// Opened again twice, offline and then with the peer, Carol reads what
/// Alice reads; then her edit reaches Alice at the end of the text.
async fn reads_after_opening_again(route: Route, written_since: bool) {
    let label = format!("{route:?}, written since {written_since}");
    let mut joined = Joined::new(&format!("{route:?}-{written_since}"), route).await;
    if written_since {
        joined.alice_writes(", after").await;
    }
    let whole = joined.alices_text().await;
    for turn in 1..=2 {
        joined.carol_opens_again().await;
        assert_eq!(
            text(&joined.carols, joined.note).await,
            Ok(whole.clone()),
            "{label}: opened {turn}, offline"
        );
    }
    joined.carol.connect(&joined.peer.origin).await.unwrap();
    within(joined.carols.wait_write_ready(Duration::from_secs(30)))
        .await
        .unwrap();
    assert_eq!(
        text(&joined.carols, joined.note).await,
        Ok(whole.clone()),
        "{label}: with the peer"
    );
    append(&joined.carols, joined.note, " carol").await.unwrap();
    let edited = format!("{whole} carol");
    until(|| async { joined.alices_text().await == edited }).await;
    assert_eq!(text(&joined.carols, joined.note).await, Ok(edited.clone()));
    // And once more, after what it wrote.
    joined.carol_opens_again().await;
    assert_eq!(
        text(&joined.carols, joined.note).await,
        Ok(edited),
        "{label}: opened after writing"
    );
    joined.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_through_a_mailbox_reads_after_opening_again() {
    reads_after_opening_again(Route::Mailbox, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_through_a_mailbox_reads_what_came_since_after_opening_again() {
    reads_after_opening_again(Route::Mailbox, true).await;
}

#[cfg(feature = "ext-invite-links")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_by_a_link_reads_after_opening_again() {
    reads_after_opening_again(Route::Link, false).await;
}

#[cfg(feature = "ext-invite-links")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_by_a_link_reads_what_came_since_after_opening_again() {
    reads_after_opening_again(Route::Link, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_nearby_reads_after_opening_again() {
    reads_after_opening_again(Route::Nearby, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_nearby_reads_what_came_since_after_opening_again() {
    reads_after_opening_again(Route::Nearby, true).await;
}

#[cfg(feature = "ext-guests")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_from_now_on_reads_after_opening_again() {
    reads_after_opening_again(Route::Guest, true).await;
}

/// The space snapshots Alice published, found among the objects her units
/// name, with their locators, oldest first.
async fn published_snapshots(
    alice: &Device,
    space: &Space,
) -> Vec<([u8; 64], frasil_units::snapshot::SpaceSnapshot)> {
    let id = event_of(space);
    let mut out = Vec::new();
    for signed in alice.engine().events(&id).await {
        let Ok(unit) = frasil_events::decode(&signed)
            .map_err(|_| ())
            .and_then(|event| frasil_units::Unit::from_event(event).map_err(|_| ()))
        else {
            continue;
        };
        for locator in &unit.body.objects {
            if let Ok(plaintext) = alice.engine().object(&id, locator).await
                && let Ok(read) = frasil_units::snapshot::SpaceSnapshot::read(&plaintext, &id, &())
            {
                out.push((*locator, read.into_unverified()));
            }
        }
    }
    out
}

/// Whether the device holds a unit that names the object.
async fn names(device: &Device, space: EventId, locator: &[u8; 64]) -> bool {
    device.engine().events(&space).await.iter().any(|signed| {
        frasil_events::decode(signed)
            .ok()
            .and_then(|event| frasil_units::Unit::from_event(event).ok())
            .is_some_and(|unit| unit.body.objects.contains(locator))
    })
}

/// Beside the snapshot Alice published for Carol, Carol's store holds one
/// that Mallory, a member, signed at the same base and published under a
/// unit of hers, smaller since it carries no document, and the one Alice
/// published for Dave, admitted after Carol. Opened again, Carol takes the
/// one she started from, and reads what Alice reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_opened_again_takes_only_the_snapshot_it_started_from() {
    let mut joined = Joined::new("several", Route::Mailbox).await;
    let id = event_of(&joined.space);
    let (_, carols_snapshot) = published_snapshots(&joined.alice, &joined.space)
        .await
        .pop()
        .expect("Carol's snapshot");
    let me = frasil_space::MemberRef::device(joined.carol.engine().device_id());
    let admitting = joined
        .alice
        .engine()
        .read(&id, |replica| {
            replica
                .roster()
                .state(&me)
                .and_then(|state| state.grants.iter().next().copied())
        })
        .await
        .unwrap()
        .expect("Carol's grant");

    // Mallory, a member with history.
    let mallory = open(&directory("several-mallory"), 4, &joined.clock).await;
    let joining =
        within(mallory.join_via_peer(&joined.peer.origin, "Mallory", |_, _| async { true }))
            .await
            .unwrap();
    within(joined.space.admit_with(
        joining.text(),
        Level::Write,
        HistoryMode::WithHistory,
        "Alice",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    let mallorys = within(joining.joined()).await.unwrap();
    until(|| async { text(&mallorys, joined.note).await.is_ok() }).await;
    let signer = frasil_crypto::schemes::Signer::from_seeds(&[40; 32], &[41; 32], None);
    let forged = frasil_units::snapshot::SpaceSnapshot {
        sender: signer.signatory(),
        streams: Vec::new(),
        ..carols_snapshot.clone()
    };
    let made = frasil::advanced::snapshots::NewcomerSnapshot {
        signed: forged.sign(&signer).unwrap(),
        objects: Vec::new(),
    };
    let (forged_at, _) = mallory
        .engine()
        .publish_newcomer_snapshot(&id, admitting, &made)
        .await
        .unwrap();

    // Dave, admitted from now on after Carol.
    let dave = open(&directory("several-dave"), 5, &joined.clock).await;
    let joining = within(dave.join_via_peer(&joined.peer.origin, "Dave", |_, _| async { true }))
        .await
        .unwrap();
    within(joined.space.admit_with(
        joining.text(),
        Level::Write,
        HistoryMode::FromNowOn,
        "Alice",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    within(joining.joined()).await.unwrap();

    let daves = published_snapshots(&joined.alice, &joined.space)
        .await
        .into_iter()
        .find(|(_, snapshot)| snapshot.base != carols_snapshot.base)
        .expect("Dave's snapshot")
        .0;
    let whole = joined.alices_text().await;

    // Carol holds every one of them.
    for (locator, from) in [(forged_at, &mallory), (daves, &joined.alice)] {
        until(|| async { names(&joined.carol, id, &locator).await }).await;
        let stored = from.engine().stored_object(&id, &locator).await.unwrap();
        joined
            .carol
            .engine()
            .receive_object(id, &locator, &stored)
            .await
            .unwrap();
    }
    assert!(
        joined
            .carol
            .engine()
            .stored_object(&id, &forged_at)
            .await
            .is_some()
    );
    for turn in 1..=2 {
        joined.carol_opens_again().await;
        assert_eq!(
            text(&joined.carols, joined.note).await,
            Ok(whole.clone()),
            "opened {turn}"
        );
    }
    mallory.close().await.unwrap();
    dave.close().await.unwrap();
    joined.close().await;
}

/// Opened again, the newcomer edits and compacts the note, and Alice
/// collects the units it covers: Alice keeps every word, also once she
/// opens again (units.md, "Compacting").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_compaction_after_opening_again_keeps_the_text_of_others() {
    let mut joined = Joined::new("compacts", Route::Mailbox).await;
    joined.alice_writes(" later").await;
    joined.carol_opens_again().await;
    joined.carol.connect(&joined.peer.origin).await.unwrap();
    within(joined.carols.wait_write_ready(Duration::from_secs(30)))
        .await
        .unwrap();
    append(&joined.carols, joined.note, " carol").await.unwrap();
    joined
        .carol
        .engine()
        .compact(event_of(&joined.carols), *joined.note.as_bytes())
        .await
        .unwrap();
    until(|| async { joined.carols.is_durable().await }).await;
    until(|| async { joined.alices_text().await.contains("carol") }).await;
    assert_eq!(joined.alices_text().await, "before later carol");
    until(|| async { joined.space.is_durable().await }).await;
    // Alice uses Carol's compaction once it has settled, a week after she
    // first sees it, and collects the units it covers.
    until(|| async {
        joined.clock.advance(DAY);
        !joined
            .alice
            .engine()
            .collect(event_of(&joined.space))
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    assert_eq!(joined.alices_text().await, "before later carol");
    let id = joined.space.id();
    joined.alice.close().await.unwrap();
    joined.alice = open(&joined.at_alice, 1, &joined.clock).await;
    joined.space = joined.alice.space(id).await.unwrap();
    assert_eq!(joined.alices_text().await, "before later carol");
    joined.close().await;
}

/// The files of a blob stream, as Carol lists them, and the bytes of one.
async fn files_of(space: &Space, files: StreamId) -> Result<Vec<(Option<String>, u64)>, String> {
    let blobs = space.blobs(files).await.map_err(|e| e.to_string())?;
    let listed = blobs.list().await.map_err(|e| e.to_string())?;
    Ok(listed
        .into_iter()
        .map(|blob| (blob.name, blob.size))
        .collect())
}

/// A blob stream begun before the newcomer: opened again, it lists the
/// same files, and reads the one put after it joined.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_lists_and_reads_files_after_opening_again() {
    let mut joined = Joined::with("files", Route::Mailbox, true, false).await;
    let id = joined.files.expect("a blob stream");
    let files = joined.space.blobs(id).await.unwrap();
    let after = files.put(Some("two"), b"put after").await.unwrap();
    until(|| async {
        files_of(&joined.carols, id)
            .await
            .is_ok_and(|listed| listed.len() == 2)
    })
    .await;
    let listed = files_of(&joined.carols, id).await;
    joined.carol_opens_again().await;
    assert_eq!(files_of(&joined.carols, id).await, listed);
    joined.carol.connect(&joined.peer.origin).await.unwrap();
    let blobs = joined.carols.blobs(id).await.unwrap();
    let read = within(blobs.get(after, &frasil::Read::new()))
        .await
        .unwrap();
    assert_eq!(read.as_deref(), Some(&b"put after"[..]));
    joined.close().await;
}

/// A newcomer that started from a checkpoint forgets under the next one:
/// the state that sealed the snapshot it fetched through the peer seals no
/// unit it keeps, and forgetting keeps its secrets all the same (at-rest.md,
/// 3.4, "Forgetting before a checkpoint"). Opened again, it finds the
/// snapshot, and the note holds what was written before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_that_forgot_finds_the_snapshot_it_fetched_after_opening_again() {
    let mut joined = Joined::with("forgot", Route::Mailbox, false, true).await;
    joined.alice_writes(", after").await;
    let id = event_of(&joined.space);
    until(|| async { joined.space.is_durable().await && joined.carols.is_durable().await }).await;
    let second = within(async {
        loop {
            match joined.space.propose_checkpoint().await {
                Ok(checkpoint) => break checkpoint,
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    })
    .await;
    until(|| async {
        in_effect(&joined.carols).await == Some(second)
            && joined.carols.checkpoints().await.is_ok_and(|c| c.forgot)
            && joined
                .carol
                .engine()
                .read(&id, |replica| {
                    replica
                        .log()
                        .is_some_and(|log| log.dropped_ids().count() > 0)
                })
                .await
                .unwrap()
    })
    .await;
    joined.carol_opens_again().await;
    let missing = joined
        .carol
        .engine()
        .read(&id, |replica| replica.snapshot_missing())
        .await
        .unwrap();
    assert!(!missing);
    let shown = text(&joined.carols, joined.note).await.unwrap();
    assert!(shown.starts_with("before"), "{shown:?}");
    joined.close().await;
}

/// Carol, admitted to `space` through the peer's exchange mailbox.
#[cfg(feature = "ext-restricted-spaces")]
async fn admitted(space: &Space, carol: &Device, origin: &str, history: HistoryMode) -> Space {
    let joining = within(carol.join_via_peer(origin, "Carol", |_, _| async { true }))
        .await
        .unwrap();
    within(space.admit_with(
        joining.text(),
        Level::Write,
        history,
        "Alice",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    within(joining.joined()).await.unwrap()
}

/// A restricted space's objects are sealed under a key that needs its
/// parent's keys too (ext-restricted-spaces.md), and a device refreshes
/// its spaces in the order of their IDs when it opens. Carol, admitted to
/// one parent with history and to another from now on, is admitted from
/// now on to a restricted space of each whose ID sorts before the
/// parent's, and to one whose ID sorts after it. Opened again offline,
/// twice, she reads each whole; then her edits reach the parents' owners.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restricted_spaces_from_now_on_read_after_opening_again_whatever_their_order() {
    let peer = spawn_loopback().await.unwrap();
    let clock = Arc::new(ManualClock::new(1_000, Some(wall())));
    let at_carol = directory("restricted-carol");
    let mut carol = open(&at_carol, 3, &clock).await;
    carol.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    // Each space Carol joins: its owner, its ID, its note and its text, and
    // whether it is a restricted space that sorts before its parent.
    let mut joined: Vec<(usize, SpaceId, StreamId, &str, bool)> = Vec::new();
    // Each parent has an owner of its own, so that the spaces a device
    // makes, to find one on each side of a parent, stay few.
    let mut owners = Vec::new();
    for (key, history) in [(1, HistoryMode::WithHistory), (2, HistoryMode::FromNowOn)] {
        let at = directory(&format!("restricted-owner-{key}"));
        let owner = open(&at, key, &clock).await;
        owner.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        owner.connect(&peer.origin).await.unwrap();
        // A parent whose ID sorts in the middle half, so that a restricted
        // space sorts on either side of it in at least one try out of four.
        let parent = loop {
            let parent = owner.create_space().await.unwrap();
            if (0x40..0xc0).contains(&parent.id().as_bytes()[0]) {
                break parent;
            }
        };
        let document = parent.create_document().unwrap();
        document
            .edit(|doc| doc.get_text("body").insert(0, "parent"))
            .await
            .unwrap();
        until(|| async { parent.is_durable().await }).await;
        let carols = admitted(&parent, &carol, &peer.origin, history).await;
        until(|| async { text(&carols, document.id()).await.as_deref() == Ok("parent") }).await;
        joined.push((owners.len(), parent.id(), document.id(), "parent", false));
        for before in [true, false] {
            let restricted = loop {
                let restricted = parent.create_restricted().await.unwrap();
                if (restricted.id().as_bytes() < parent.id().as_bytes()) == before {
                    break restricted;
                }
            };
            let document = restricted.create_document().unwrap();
            document
                .edit(|doc| doc.get_text("body").insert(0, "before"))
                .await
                .unwrap();
            until(|| async { restricted.is_durable().await }).await;
            let carols = admitted(&restricted, &carol, &peer.origin, HistoryMode::FromNowOn).await;
            until(|| async { text(&carols, document.id()).await.as_deref() == Ok("before") }).await;
            append(&restricted, document.id(), " after").await.unwrap();
            until(|| async { text(&carols, document.id()).await.as_deref() == Ok("before after") })
                .await;
            until(|| async { carols.is_durable().await }).await;
            joined.push((
                owners.len(),
                restricted.id(),
                document.id(),
                "before after",
                before,
            ));
        }
        owners.push((owner, at));
    }
    for turn in 1..=2 {
        carol.close().await.unwrap();
        carol = open_keeping(&at_carol, 3, &clock).await;
        assert!(carol.peers().is_empty(), "offline");
        for (_, id, note, expected, before) in &joined {
            let space = carol.space(*id).await.unwrap();
            assert_eq!(
                text(&space, *note).await.as_deref(),
                Ok(*expected),
                "opened {turn}, sorts before its parent: {before}"
            );
            let missing = carol
                .engine()
                .read(&event_of(&space), |r| r.snapshot_missing())
                .await
                .unwrap();
            assert!(!missing, "opened {turn}, sorts before its parent: {before}");
        }
    }
    carol.connect(&peer.origin).await.unwrap();
    for (owner, id, note, expected, _) in &joined {
        let space = carol.space(*id).await.unwrap();
        within(space.wait_write_ready(Duration::from_secs(30)))
            .await
            .unwrap();
        append(&space, *note, " carol").await.unwrap();
        let owners = owners[*owner].0.space(*id).await.unwrap();
        let edited = format!("{expected} carol");
        until(|| async { text(&owners, *note).await.as_deref() == Ok(edited.as_str()) }).await;
    }
    carol.close().await.unwrap();
    for (owner, at) in owners {
        owner.close().await.unwrap();
        let _ = std::fs::remove_dir_all(at);
    }
    peer.shutdown().await;
    let _ = std::fs::remove_dir_all(&at_carol);
}
