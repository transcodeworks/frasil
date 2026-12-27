//! A document behind its base (units.md, 3.8 Rebuilds, "A document behind
//! its base"; 3.17 The adapter interface, item 5).
//!
//! A member admitted "from now on" starts its documents from a
//! history-free state. A unit that another member wrote without the last
//! edits of that state rests on history the state dropped: the document
//! cannot take it in, nor any edit written over it. An accept of a
//! suggestion made before the admission names text the state left out, and
//! the document cannot take that in either. Its content waits; the
//! replica asks a member it syncs with for a fresh history-free state of
//! the document, takes it only when it loses nothing and holds the unit,
//! and takes it again when it opens. Meanwhile it signs no state of the
//! document.

use crate::adapters::ContentOutcome;
use crate::advanced::{Acknowledger, AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use crate::replica::WITHHOLD_FRESH_STATES;
use crate::sync::SyncSession;
use frasil_base::errors::{Class as _, ErrorClass};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::messages::{Message, SyncMessage};
use frasil_units::stream::{Opening, StreamId};
use std::sync::Arc;

async fn device(key: u8, clock: &Arc<ManualClock>) -> (Engine, Platform, Vec<u8>) {
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (device, sealed) = Engine::create(
        platform.clone(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device");
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    (device, platform, sealed.to_vec())
}

async fn grant(
    by: &Engine,
    to: &Engine,
    space: EventId,
    level: Level,
    history: HistoryMode,
) -> EventId {
    match level {
        Level::Administer => {
            by.grant_administrator(space, to.public_keys().clone(), 1, history, Via::Code)
                .await
        }
        _ => {
            by.grant_device(space, to.public_keys().clone(), level, history, Via::Code)
                .await
        }
    }
    .expect("a grant")
}

async fn write(device: &Engine, space: EventId, doc: &Opening, words: &str) -> EventId {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), words).unwrap();
        })
        .await
        .expect("an edit")
}

/// Writes at the start of the note, so that its place does not depend on
/// how Loro orders two concurrent insertions at one place.
async fn write_first(device: &Engine, space: EventId, doc: &Opening, words: &str) -> EventId {
    device
        .edit_document(space, doc, |d| {
            d.get_text("body").insert(0, words).unwrap();
        })
        .await
        .expect("an edit")
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    device
        .document(&space, &doc.stream())
        .await
        .expect("the document")
        .get_text("body")
        .to_string()
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let _ = to.ingest(space, from.events(&space).await).await;
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &stored).await;
        }
    }
}

async fn exchange(space: EventId, devices: &[&Engine]) {
    for _ in 0..2 {
        for from in devices {
            for to in devices {
                if !std::ptr::eq(*from, *to) {
                    carry(from, to, space).await;
                }
            }
        }
    }
}

async fn behind(device: &Engine, space: EventId) -> Vec<StreamId> {
    device
        .read(&space, crate::replica::Replica::behind_their_base)
        .await
        .unwrap()
}

async fn outcome(device: &Engine, space: EventId, unit: EventId) -> Option<ContentOutcome> {
    device
        .read(&space, |replica| replica.content_outcome(&unit))
        .await
        .unwrap()
}

fn waiting() -> Option<ContentOutcome> {
    Some(ContentOutcome::Waiting(ErrorClass::Pending.name()))
}

/// The streams of the `SnapshotWant` messages among these.
fn asked(messages: &[SyncMessage]) -> Vec<Vec<StreamId>> {
    messages
        .iter()
        .filter_map(|m| match &m.message {
            Message::SnapshotWant { streams } => Some(streams.clone()),
            _ => None,
        })
        .collect()
}

/// A sync session between two members, both sides on member connections,
/// carried until neither has anything to send. Returns every message `a`
/// sent.
async fn session(a: &Engine, b: &Engine, space: EventId) -> Vec<SyncMessage> {
    let mut a_session = SyncSession::new(space);
    let mut b_session = SyncSession::new(space);
    let mut to_b = a.sync_start(&mut a_session).await.unwrap();
    let mut to_a = b.sync_start(&mut b_session).await.unwrap();
    let mut sent = to_b.clone();
    for _ in 0..64 {
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
        for message in std::mem::take(&mut to_b) {
            to_a.extend(
                b.sync_receive(
                    &mut b_session,
                    Acknowledger::Member(a.device_id().0),
                    message,
                )
                .await
                .unwrap(),
            );
        }
        for message in std::mem::take(&mut to_a) {
            let out = a
                .sync_receive(
                    &mut a_session,
                    Acknowledger::Member(b.device_id().0),
                    message,
                )
                .await
                .unwrap();
            sent.extend(out.iter().cloned());
            to_b.extend(out);
        }
    }
    sent
}

/// Alice and Gus hold a note that reads `one`, and Carol, a member who
/// then goes offline, holds it too. Alice adds ` two`; Gus, without it,
/// puts `gus ` before it. Alice admits Bob and Dave "from now on" before
/// she holds Gus's edit, and each starts from her snapshot. Carol then
/// takes what Alice holds, the admissions and ` two` among it, but not
/// Gus's edit.
/// Alice and Gus exchange, and Alice hands the key of Gus's unit, sealed
/// under a state from before Bob's admission (admission.md, "Top-ups").
/// Bob has not yet received Gus's unit.
struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    gus: Engine,
    carol: Engine,
    dave: Engine,
    bob: Engine,
    bobs: (Platform, Vec<u8>),
    team: EventId,
    note: Opening,
    admitting: EventId,
    gus_unit: EventId,
    /// The snapshot Bob started from.
    bobs_start: crate::snapshots::NewcomerSnapshot,
}

impl Scene {
    async fn new(bob_level: Level) -> Self {
        Self::with_notes(bob_level, 1).await.0
    }

    /// The scene with `notes` notes, each written the same way.
    async fn with_notes(bob_level: Level, notes: usize) -> (Self, Vec<Opening>) {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let (alice, ..) = device(1, &clock).await;
        let (gus, ..) = device(11, &clock).await;
        let (carol, ..) = device(21, &clock).await;
        let (dave, ..) = device(31, &clock).await;
        let (bob, platform, sealed) = device(4, &clock).await;
        let team = alice.create_space().await.unwrap();
        let docs: Vec<Opening> = (0..notes).map(|_| alice.new_document().unwrap()).collect();
        grant(&alice, &gus, team, Level::Write, HistoryMode::WithHistory).await;
        grant(&alice, &carol, team, Level::Write, HistoryMode::WithHistory).await;
        exchange(team, &[&alice, &gus, &carol]).await;
        for doc in &docs {
            write(&alice, team, doc, "one").await;
        }
        exchange(team, &[&alice, &gus, &carol]).await;
        let mut gus_unit = None;
        for doc in &docs {
            write(&alice, team, doc, " two").await;
            gus_unit = Some(write_first(&gus, team, doc, "gus ").await);
        }
        let admitting = grant(&alice, &bob, team, bob_level, HistoryMode::FromNowOn).await;
        let daves = grant(&alice, &dave, team, Level::Write, HistoryMode::FromNowOn).await;
        let mut bobs_start = None;
        for (newcomer, admitting) in [(&bob, admitting), (&dave, daves)] {
            let snapshot = alice.newcomer_snapshot(&team, admitting).await.unwrap();
            bobs_start.get_or_insert_with(|| snapshot.clone());
            newcomer.follow(team).await;
            newcomer
                .adopt_snapshot(team, &snapshot.signed, snapshot.parts())
                .await
                .unwrap();
            carry(&alice, newcomer, team).await;
        }
        carry(&alice, &carol, team).await;
        for doc in &docs {
            assert_eq!(text(&bob, team, doc).await, "one two");
        }
        assert!(behind(&bob, team).await.is_empty());
        exchange(team, &[&alice, &gus]).await;
        clock.advance(3_600);
        alice.top_up(team).await.unwrap();
        exchange(team, &[&alice, &gus]).await;
        let scene = Self {
            clock,
            alice,
            gus,
            carol,
            dave,
            bob,
            bobs: (platform, sealed),
            team,
            note: docs[0].clone(),
            admitting,
            gus_unit: gus_unit.unwrap(),
            bobs_start: bobs_start.unwrap(),
        };
        (scene, docs)
    }

    /// Bob receives what Alice holds, Gus's unit and its key among it,
    /// outside any sync session: his note stands behind its base.
    async fn deliver(&self) {
        carry(&self.alice, &self.bob, self.team).await;
        carry(&self.alice, &self.bob, self.team).await;
        assert_eq!(text(&self.bob, self.team, &self.note).await, "one two");
        assert_eq!(behind(&self.bob, self.team).await, vec![self.note.stream()]);
        assert_eq!(
            outcome(&self.bob, self.team, self.gus_unit).await,
            waiting()
        );
    }

    /// Bob closes his store and opens it again.
    async fn restart_bob(&mut self) {
        let (platform, sealed) = self.bobs.clone();
        let (stand_in, ..) = device(40, &Arc::new(ManualClock::new(1_000, None))).await;
        drop(std::mem::replace(&mut self.bob, stand_in));
        self.bob = Engine::open(
            platform,
            &sealed,
            &[4; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
    }

    async fn everyone_reads(&self, words: &str) {
        for device in [&self.alice, &self.gus, &self.bob] {
            assert_eq!(text(device, self.team, &self.note).await, words);
        }
    }
}

/// The smallest scene, over a session: Gus's unit reaches Bob from Alice,
/// his note stands behind its base, and he asks her, in the same session,
/// for a fresh state of it. He takes it, reads what Alice and Gus read,
/// and still does after a restart. Later edits by anyone reach everyone.
#[tokio::test]
async fn the_smallest_scene_mends_over_a_session() {
    let mut scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    assert_eq!(text(&scene.alice, team, &note).await, "gus one two");
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two");
    assert_eq!(
        outcome(&scene.bob, team, scene.gus_unit).await,
        None,
        "the fresh state holds Gus's unit"
    );
    // A session with nothing behind asks for nothing.
    assert!(asked(&session(&scene.bob, &scene.gus, team).await).is_empty());

    scene.restart_bob().await;
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two");
    assert!(asked(&session(&scene.bob, &scene.alice, team).await).is_empty());

    write(&scene.gus, team, &note, " after").await;
    exchange(team, &[&scene.alice, &scene.gus, &scene.bob]).await;
    write(&scene.bob, team, &note, " bob").await;
    exchange(team, &[&scene.alice, &scene.gus, &scene.bob]).await;
    scene.everyone_reads("gus one two after bob").await;
}

/// Bob's own edit, written while his note stands behind its base, stays.
/// A fresh state from Alice that does not hold it, cut after her ` later`
/// so that his edit cannot be taken in over it, is not taken: Bob reads as
/// before. Over a session he asks once Alice holds his edit; her fresh
/// state, with his units handed over again after its cover, holds
/// everything he read before and Gus's unit, and Alice's edit written over
/// Gus's, which waited inside the document, shows with it.
#[tokio::test]
async fn nothing_the_device_showed_is_lost_when_it_takes_a_fresh_state() {
    let mut scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    scene.deliver().await;
    let later = write(&scene.alice, team, &note, " later").await;
    write(&scene.bob, team, &note, " bob").await;
    carry(&scene.alice, &scene.bob, team).await;
    // Neither Gus's edit nor Alice's, written over it, shows at Bob, and
    // neither is reported applied.
    assert_eq!(outcome(&scene.bob, team, later).await, waiting());
    let before = text(&scene.bob, team, &note).await;
    assert_eq!(before, "one two bob");
    let without_bobs = scene
        .alice
        .newcomer_snapshot(&team, scene.admitting)
        .await
        .unwrap();
    // The entry covers Gus's unit, so Bob keeps it; it does not load.
    assert_eq!(
        scene
            .bob
            .take_fresh_states(team, &without_bobs.signed, without_bobs.parts())
            .await
            .unwrap(),
        1
    );
    assert_eq!(text(&scene.bob, team, &note).await, before);
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    session(&scene.bob, &scene.alice, team).await;
    assert!(behind(&scene.bob, team).await.is_empty());
    let after = text(&scene.bob, team, &note).await;
    for word in before.split_whitespace() {
        assert!(after.contains(word), "{after:?} lost {word:?}");
    }
    exchange(team, &[&scene.alice, &scene.gus, &scene.bob]).await;
    let alices = text(&scene.alice, team, &note).await;
    assert!(alices.starts_with("gus one two"), "{alices:?}");
    assert!(
        alices.contains(" later") && alices.contains(" bob"),
        "{alices:?}"
    );
    scene.everyone_reads(&alices).await;
    scene.restart_bob().await;
    scene.everyone_reads(&alices).await;
}

/// Two notes behind their base: one answer brings in a fresh state of
/// each.
#[tokio::test]
async fn two_documents_behind_take_their_fresh_states_from_one_answer() {
    let (scene, notes) = Scene::with_notes(Level::Write, 2).await;
    let team = scene.team;
    carry(&scene.alice, &scene.bob, team).await;
    carry(&scene.alice, &scene.bob, team).await;
    let mut streams: Vec<StreamId> = notes.iter().map(Opening::stream).collect();
    streams.sort_unstable();
    let mut held = behind(&scene.bob, team).await;
    held.sort_unstable();
    assert_eq!(held, streams);
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![streams]);
    assert!(behind(&scene.bob, team).await.is_empty());
    for note in &notes {
        assert_eq!(text(&scene.bob, team, note).await, "gus one two");
    }
}

/// A second unit written beside the base reaches Bob after he took a
/// fresh state: Carol, who was offline since ` two`, puts `carol ` first,
/// on history the fresh state, cut after Alice's ` three`, dropped. The
/// note stands behind the fresh state, and the next session takes another.
#[tokio::test]
async fn a_second_unit_beside_the_base_after_the_mend_is_mended_again() {
    let mut scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    write(&scene.alice, team, &note, " three").await;
    session(&scene.bob, &scene.alice, team).await;
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two three");
    let carols = write_first(&scene.carol, team, &note, "carol ").await;
    exchange(team, &[&scene.alice, &scene.carol]).await;
    carry(&scene.alice, &scene.bob, team).await;
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    assert_eq!(outcome(&scene.bob, team, carols).await, waiting());
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two three");
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    let alices = text(&scene.alice, team, &note).await;
    assert!(
        alices.contains("carol") && alices.contains("gus"),
        "{alices:?}"
    );
    assert_eq!(text(&scene.bob, team, &note).await, alices);
    // Opened again, of the two fresh states he stored, he takes the one
    // that holds both units.
    scene.restart_bob().await;
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, alices);
}

/// Dave, the member Bob first syncs with, started from a snapshot too and
/// is behind as well: he answers with nothing, Bob reads as before and
/// asks him no more in that session, and takes Alice's fresh state when he
/// next syncs with her.
#[tokio::test]
async fn a_member_behind_as_well_mends_nothing_and_another_is_asked() {
    let scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    scene.deliver().await;
    carry(&scene.alice, &scene.dave, team).await;
    carry(&scene.alice, &scene.dave, team).await;
    assert_eq!(behind(&scene.dave, team).await, vec![note.stream()]);
    let sent = session(&scene.bob, &scene.dave, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert_eq!(text(&scene.bob, team, &note).await, "one two");
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    assert_eq!(outcome(&scene.bob, team, scene.gus_unit).await, waiting());
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two");
    // Dave, asking Bob now, is mended by him.
    session(&scene.dave, &scene.bob, team).await;
    assert!(behind(&scene.dave, team).await.is_empty());
    assert_eq!(text(&scene.dave, team, &note).await, "gus one two");
}

/// What Bob refuses, each time unchanged: a snapshot from Carol, who does
/// not hold Gus's unit, whose entry does not cover it; an offer on a
/// session that did not ask; an offer on a connection that identified
/// another device than its signer; and a snapshot from Carol once his
/// view shows her removed. Then Alice's, which covers it.
#[tokio::test]
async fn an_offer_that_does_not_cover_the_unit_or_is_not_entitled_is_refused() {
    let scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    scene.deliver().await;
    let unchanged = async || {
        assert_eq!(text(&scene.bob, team, &note).await, "one two");
        assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    };
    let first = scene
        .alice
        .newcomer_snapshot(&team, scene.admitting)
        .await
        .unwrap();
    let carols = scene
        .carol
        .newcomer_snapshot(&team, scene.admitting)
        .await
        .unwrap();
    assert_eq!(
        scene
            .bob
            .take_fresh_states(team, &carols.signed, carols.parts())
            .await
            .unwrap(),
        0
    );
    unchanged().await;

    let offer = SyncMessage {
        space: team,
        message: Message::SnapshotOffer {
            snapshot: first.signed.clone(),
        },
    };
    let from_alice = Acknowledger::Member(scene.alice.device_id().0);
    // A session on which Bob asked for nothing.
    let mut quiet = SyncSession::new(team);
    scene
        .bob
        .sync_receive(&mut quiet, from_alice, offer.clone())
        .await
        .unwrap();
    unchanged().await;
    // A session that asked, once Alice's `Heads` showed her holding all
    // Bob holds, and Alice's offer on a connection that identified Gus.
    let mut asking = SyncSession::new(team);
    let mut alices = SyncSession::new(team);
    scene.bob.sync_start(&mut asking).await.unwrap();
    let mut start = Vec::new();
    for message in scene.alice.sync_start(&mut alices).await.unwrap() {
        start.extend(
            scene
                .bob
                .sync_receive(&mut asking, from_alice, message)
                .await
                .unwrap(),
        );
    }
    assert_eq!(asked(&start), vec![vec![note.stream()]]);
    scene
        .bob
        .sync_receive(
            &mut asking,
            Acknowledger::Member(scene.gus.device_id().0),
            offer,
        )
        .await
        .unwrap();
    unchanged().await;

    // Carol, removed: a snapshot she made since is not taken once Bob's
    // view shows her gone.
    exchange(team, &[&scene.alice, &scene.gus, &scene.carol]).await;
    let carols = scene
        .carol
        .newcomer_snapshot(&team, scene.admitting)
        .await
        .unwrap();
    scene
        .alice
        .remove(team, MemberRef::device(scene.carol.device_id()))
        .await
        .unwrap();
    carry(&scene.alice, &scene.bob, team).await;
    assert!(
        scene
            .bob
            .take_fresh_states(team, &carols.signed, carols.parts())
            .await
            .is_err()
    );
    unchanged().await;

    // Alice's, taken directly from her, covers it.
    let fresh = scene
        .alice
        .newcomer_snapshot(&team, scene.admitting)
        .await
        .unwrap();
    assert_eq!(
        scene
            .bob
            .take_fresh_states(team, &fresh.signed, fresh.parts())
            .await
            .unwrap(),
        1
    );
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two");
}

/// While his note stands behind its base, Bob, an administrator, signs no
/// state of it: no compaction, no space snapshot for a newcomer, no grant
/// "from now on". Once he took a fresh state he does all three, and a
/// newcomer he admits reads the whole note.
#[tokio::test]
async fn a_device_behind_its_base_signs_no_state_of_the_document() {
    let scene = Scene::new(Level::Administer).await;
    let (team, note) = (scene.team, scene.note.clone());
    scene.deliver().await;
    let (erin, ..) = device(41, &scene.clock).await;
    assert!(scene.bob.compact(team, note.stream()).await.is_err());
    assert!(
        scene
            .bob
            .newcomer_snapshot(&team, scene.admitting)
            .await
            .is_err()
    );
    assert!(
        scene
            .bob
            .grant_device(
                team,
                erin.public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .is_err()
    );
    // Nor does he answer a member's `SnapshotWant` with a snapshot.
    let mut bobs = SyncSession::new(team);
    let answer = scene
        .bob
        .sync_receive(
            &mut bobs,
            Acknowledger::Member(scene.alice.device_id().0),
            SyncMessage {
                space: team,
                message: Message::SnapshotWant {
                    streams: vec![note.stream()],
                },
            },
        )
        .await
        .unwrap();
    assert!(
        !answer
            .iter()
            .any(|m| matches!(m.message, Message::SnapshotOffer { .. })),
        "{answer:?}"
    );

    session(&scene.bob, &scene.alice, team).await;
    assert!(behind(&scene.bob, team).await.is_empty());
    let admitting = grant(
        &scene.bob,
        &erin,
        team,
        Level::Write,
        HistoryMode::FromNowOn,
    )
    .await;
    let snapshot = scene.bob.newcomer_snapshot(&team, admitting).await.unwrap();
    erin.follow(team).await;
    erin.adopt_snapshot(team, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    exchange(team, &[&scene.alice, &scene.bob, &erin]).await;
    assert_eq!(text(&erin, team, &note).await, "gus one two");
    assert!(behind(&erin, team).await.is_empty());
    scene.bob.compact(team, note.stream()).await.unwrap();
}

/// A store already short before the device knew to ask: with the rule
/// withheld, Bob syncs with Alice and stays short. Opened again with the
/// rule, the note is found behind its base before any session, and the
/// first session with a member mends it, for good.
#[tokio::test]
async fn a_store_already_short_is_found_at_open_and_mended() {
    let mut scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    WITHHOLD_FRESH_STATES.with(|withhold| withhold.set(true));
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert!(asked(&sent).is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "one two");
    WITHHOLD_FRESH_STATES.with(|withhold| withhold.set(false));

    scene.restart_bob().await;
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    assert_eq!(outcome(&scene.bob, team, scene.gus_unit).await, waiting());
    assert_eq!(text(&scene.bob, team, &note).await, "one two");
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two");
    scene.restart_bob().await;
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two");
}

/// Gus holds the whole past and Alice's note is not behind: neither asks a
/// member for anything, and neither takes a fresh state handed to it.
/// Neither does Bob for a note that is not behind.
#[tokio::test]
async fn a_device_without_a_base_or_a_document_not_behind_is_untouched() {
    let scene = Scene::new(Level::Write).await;
    let team = scene.team;
    let note = scene.note.clone();
    let fresh = scene
        .alice
        .newcomer_snapshot(&team, scene.admitting)
        .await
        .unwrap();
    assert!(asked(&session(&scene.gus, &scene.alice, team).await).is_empty());
    let before = text(&scene.gus, team, &note).await;
    assert_eq!(
        scene
            .gus
            .take_fresh_states(team, &fresh.signed, fresh.parts())
            .await
            .unwrap(),
        0
    );
    assert_eq!(text(&scene.gus, team, &note).await, before);
    assert!(behind(&scene.gus, team).await.is_empty());
    // Bob, before Gus's unit reaches him.
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(
        scene
            .bob
            .take_fresh_states(team, &fresh.signed, fresh.parts())
            .await
            .unwrap(),
        0
    );
    assert_eq!(text(&scene.bob, team, &note).await, "one two");
}

/// Edits written after the mend rest on what the fresh state brought:
/// over the adopted snapshot's state alone they wait as Gus's unit does.
/// Opened again, Bob takes the fresh state he stored, whose cover holds
/// Gus's unit and not those edits, hands them over after it, and reads
/// what he read before he closed.
#[tokio::test]
async fn edits_after_the_mend_show_when_the_device_opens_again() {
    let mut scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    session(&scene.bob, &scene.alice, team).await;
    write(&scene.alice, team, &note, " later").await;
    exchange(team, &[&scene.alice, &scene.gus, &scene.bob]).await;
    write(&scene.bob, team, &note, " bob").await;
    exchange(team, &[&scene.alice, &scene.gus, &scene.bob]).await;
    scene.everyone_reads("gus one two later bob").await;
    scene.restart_bob().await;
    assert!(behind(&scene.bob, team).await.is_empty());
    scene.everyone_reads("gus one two later bob").await;
    assert!(asked(&session(&scene.bob, &scene.alice, team).await).is_empty());
}

/// A second unit beside the base reaches Bob after the mend, and he
/// closes before another session: opened again, he takes the fresh state
/// he stored, which holds Gus's unit and not Carol's, reads what he read
/// before, his note still behind for Carol's, and the next session mends
/// it.
#[tokio::test]
async fn a_stored_fresh_state_that_holds_part_is_taken_at_open() {
    let mut scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    write(&scene.alice, team, &note, " three").await;
    session(&scene.bob, &scene.alice, team).await;
    let carols = write_first(&scene.carol, team, &note, "carol ").await;
    exchange(team, &[&scene.alice, &scene.carol]).await;
    carry(&scene.alice, &scene.bob, team).await;
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two three");
    scene.restart_bob().await;
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two three");
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    assert_eq!(outcome(&scene.bob, team, carols).await, waiting());
    assert_eq!(outcome(&scene.bob, team, scene.gus_unit).await, None);
    session(&scene.bob, &scene.alice, team).await;
    assert!(behind(&scene.bob, team).await.is_empty());
    let alices = text(&scene.alice, team, &note).await;
    assert_eq!(text(&scene.bob, team, &note).await, alices);
    scene.restart_bob().await;
    assert_eq!(text(&scene.bob, team, &note).await, alices);
}

/// Gus, who mended Bob's note, is removed. Bob took the fresh state while
/// his view granted Gus, and Gus's edit stays valid: opened again, Bob
/// takes it again and reads the whole note.
#[tokio::test]
async fn a_fresh_state_is_taken_again_after_its_sender_is_removed() {
    let mut scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    session(&scene.bob, &scene.gus, team).await;
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two");
    scene
        .alice
        .remove(team, MemberRef::device(scene.gus.device_id()))
        .await
        .unwrap();
    carry(&scene.alice, &scene.bob, team).await;
    carry(&scene.alice, &scene.bob, team).await;
    let gus = scene.gus.device_id();
    assert_eq!(
        scene.bob.read(&team, |r| r.level_of(&gus)).await.unwrap(),
        None
    );
    scene.restart_bob().await;
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two");
}

/// A fresh state is taken only from a member at `write` or above: Fay,
/// who reads the whole note at `read`, offers one, and Bob refuses it and
/// reads as before. Once Alice raises Fay to `write`, Bob takes the same
/// offer.
#[tokio::test]
async fn a_fresh_state_is_taken_only_from_a_writer() {
    let scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    scene.deliver().await;
    let (fay, ..) = device(51, &scene.clock).await;
    grant(
        &scene.alice,
        &fay,
        team,
        Level::Read,
        HistoryMode::WithHistory,
    )
    .await;
    exchange(team, &[&scene.alice, &fay]).await;
    assert_eq!(text(&fay, team, &note).await, "gus one two");
    let offer = fay.newcomer_snapshot(&team, scene.admitting).await.unwrap();
    carry(&scene.alice, &scene.bob, team).await;
    assert!(
        scene
            .bob
            .take_fresh_states(team, &offer.signed, offer.parts())
            .await
            .is_err()
    );
    assert_eq!(text(&scene.bob, team, &note).await, "one two");
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    assert_eq!(outcome(&scene.bob, team, scene.gus_unit).await, waiting());

    scene
        .alice
        .set_level(team, MemberRef::device(fay.device_id()), Level::Write)
        .await
        .unwrap();
    carry(&scene.alice, &scene.bob, team).await;
    assert_eq!(
        scene
            .bob
            .take_fresh_states(team, &offer.signed, offer.parts())
            .await
            .unwrap(),
        1
    );
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two");
}

/// A sync session as [`session`], where `b` answers `a`'s `SnapshotWant`
/// with `answer` and its objects in place of the snapshot it makes.
async fn session_answering(
    a: &Engine,
    b: &Engine,
    space: EventId,
    answer: &crate::snapshots::NewcomerSnapshot,
) -> Vec<SyncMessage> {
    let mut a_session = SyncSession::new(space);
    let mut b_session = SyncSession::new(space);
    let mut to_b = a.sync_start(&mut a_session).await.unwrap();
    let mut to_a = b.sync_start(&mut b_session).await.unwrap();
    let mut sent = to_b.clone();
    for _ in 0..64 {
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
        for message in std::mem::take(&mut to_b) {
            let out = b
                .sync_receive(
                    &mut b_session,
                    Acknowledger::Member(a.device_id().0),
                    message,
                )
                .await
                .unwrap();
            if out
                .iter()
                .any(|m| matches!(m.message, Message::SnapshotOffer { .. }))
            {
                to_a.extend(out.into_iter().filter(|m| {
                    !matches!(
                        m.message,
                        Message::SnapshotOffer { .. } | Message::ObjectChunks { .. }
                    )
                }));
                to_a.push(SyncMessage {
                    space,
                    message: Message::SnapshotOffer {
                        snapshot: answer.signed.clone(),
                    },
                });
                to_a.extend(
                    answer
                        .parts()
                        .into_iter()
                        .map(|part| crate::device::chunk_message(space, part)),
                );
            } else {
                to_a.extend(out);
            }
        }
        for message in std::mem::take(&mut to_a) {
            let out = a
                .sync_receive(
                    &mut a_session,
                    Acknowledger::Member(b.device_id().0),
                    message,
                )
                .await
                .unwrap();
            sent.extend(out.iter().cloned());
            to_b.extend(out);
        }
    }
    sent
}

/// Alice answers Bob's ask with a fresh state cut before she held his own
/// edit, which does not load. Bob stores neither her snapshot nor its
/// object, and asks her no more while he runs: over six sessions the
/// objects he stores do not grow. Gus is still asked, and mends the note.
#[tokio::test]
async fn an_answer_that_does_not_load_is_not_stored_nor_asked_for_again() {
    let scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    scene.deliver().await;
    write(&scene.alice, team, &note, " later").await;
    write(&scene.bob, team, &note, " bob").await;
    carry(&scene.alice, &scene.bob, team).await;
    let stale = scene
        .alice
        .newcomer_snapshot(&team, scene.admitting)
        .await
        .unwrap();
    let before = text(&scene.bob, team, &note).await;
    let stored = async || {
        scene
            .bob
            .read(&team, |replica| replica.stored_object_bytes().len())
            .await
            .unwrap()
    };
    let objects = stored().await;
    for round in 0..6 {
        let sent = session_answering(&scene.bob, &scene.alice, team, &stale).await;
        let asks = asked(&sent);
        assert_eq!(asks.len(), usize::from(round == 0), "round {round}");
        assert_eq!(text(&scene.bob, team, &note).await, before);
        assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
        assert_eq!(stored().await, objects, "round {round}");
    }
    exchange(team, &[&scene.alice, &scene.gus]).await;
    let sent = session(&scene.bob, &scene.gus, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(
        text(&scene.bob, team, &note).await,
        text(&scene.gus, team, &note).await
    );
}

/// A member at `read` is not asked: Fay holds the whole note and all Bob
/// holds, and Bob sends her no `SnapshotWant`. Alice, a writer, is asked
/// in her session and mends the note.
#[tokio::test]
async fn a_member_below_write_is_not_asked() {
    let scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    scene.deliver().await;
    let (fay, ..) = device(51, &scene.clock).await;
    grant(
        &scene.alice,
        &fay,
        team,
        Level::Read,
        HistoryMode::WithHistory,
    )
    .await;
    exchange(team, &[&scene.alice, &fay]).await;
    assert_eq!(text(&fay, team, &note).await, "gus one two");
    carry(&scene.alice, &scene.bob, team).await;
    let sent = session(&scene.bob, &fay, team).await;
    assert!(asked(&sent).is_empty());
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two");
}

/// The stream entry of a note in a signed space snapshot.
fn entry_of(
    signed: &[u8],
    space: EventId,
    stream: StreamId,
) -> frasil_units::snapshot::StreamEntry {
    frasil_units::snapshot::SpaceSnapshot::read(signed, &space, &())
        .unwrap()
        .into_unverified()
        .streams
        .into_iter()
        .find(|entry| entry.stream == stream)
        .unwrap()
}

/// An offered entry whose cover holds Gus's unit names, as its object, the
/// state Bob's note already stands on: what a member behind as well, that
/// answers all the same, hands over, since its export is the one it
/// started from. The entry does not load, and the object stays: Bob reads
/// the note as before when he opens again.
#[tokio::test]
async fn a_refused_entry_that_names_the_state_in_use_leaves_its_object() {
    let mut scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    scene.deliver().await;
    let base = entry_of(&scene.bobs_start.signed, team, note.stream());
    let fresh = scene
        .alice
        .newcomer_snapshot(&team, scene.admitting)
        .await
        .unwrap();
    let mut entry = entry_of(&fresh.signed, team, note.stream());
    entry.object = base.object;
    entry.key.clone_from(&base.key);
    let (me, alice) = (scene.bob.device_id(), scene.alice.device_id());
    {
        let mut state = scene.bob.lock().await;
        let replica = state.replicas.get_mut(&team).unwrap();
        let offer = crate::replica::FreshOffer {
            signed: fresh.signed.clone(),
            sender: alice.0,
            answer: false,
        };
        assert_eq!(
            replica.keep_fresh_entries(&me, &alice, vec![entry], Some(offer)),
            1
        );
        let reading = scene.bob.read_timeline(&mut state).await.unwrap();
        Box::pin(scene.bob.settle(&mut state, team, Vec::new(), reading))
            .await
            .unwrap();
    }
    let held = scene
        .bob
        .read(&team, |replica| replica.object_stored(&base.object))
        .await
        .unwrap();
    assert!(held.is_some());
    assert_eq!(text(&scene.bob, team, &note).await, "one two");
    scene.restart_bob().await;
    assert_eq!(text(&scene.bob, team, &note).await, "one two");
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
}

/// Alice removes Gus, who does not learn of it and adds ` late`. Bob takes
/// Gus's unit beside his base from Gus, his note stands behind its base,
/// and Gus's fresh state, which includes ` late`, mends it. Once Bob learns
/// of the removal, ` late` is refused inside that state: he builds the
/// note again as he does at open, over the state he started from, where
/// Gus's first unit is behind it, and does not take Gus's state again. He
/// asks Alice, and reads what she reads, also after he opens again.
#[tokio::test]
async fn a_fresh_state_dropped_for_a_refusal_inside_it_falls_back_to_the_entry() {
    let mut scene = Scene::new(Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    scene
        .alice
        .remove(team, MemberRef::device(scene.gus.device_id()))
        .await
        .unwrap();
    let late = write(&scene.gus, team, &note, " late").await;
    let sent = session(&scene.bob, &scene.gus, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two late");

    // Bob learns of the removal from Alice outside a session.
    for _ in 0..2 {
        carry(&scene.alice, &scene.bob, team).await;
    }
    scene.clock.advance(3_600);
    let _ = scene.alice.top_up(team).await;
    for _ in 0..2 {
        carry(&scene.alice, &scene.bob, team).await;
    }
    assert_eq!(
        outcome(&scene.bob, team, late).await,
        Some(ContentOutcome::Counted)
    );
    assert_eq!(outcome(&scene.bob, team, scene.gus_unit).await, waiting());
    assert_eq!(text(&scene.bob, team, &note).await, "one two");
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.alice, team, &note).await, "gus one two");
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two");

    scene.restart_bob().await;
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "gus one two");
    assert!(asked(&session(&scene.bob, &scene.alice, team).await).is_empty());
}

/// Whether a device uses a snapshot unit's state, and whether it found it
/// `BadCompaction`.
async fn uses(device: &Engine, space: EventId, snapshot: EventId) -> (bool, bool) {
    device
        .read(&space, |replica| {
            (
                replica.used_snapshots().contains(&snapshot),
                replica.bad_compactions().contains(&snapshot),
            )
        })
        .await
        .unwrap()
}

/// Alice admits `newcomer` "from now on", and it starts from her snapshot.
async fn admit(alice: &Engine, newcomer: &Engine, space: EventId) {
    let admitting = grant(alice, newcomer, space, Level::Write, HistoryMode::FromNowOn).await;
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    newcomer.follow(space).await;
    newcomer
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(alice, newcomer, space).await;
}

/// Bob and Dave both join "from now on", and Alice removes Bob, who does
/// not learn of it and compacts the note. Dave holds none of the
/// compaction's cover and loads it in place of the state he started from.
/// Once he learns of the removal, the compaction is refused: he builds the
/// note again as he does at open, over the state he started from, and
/// reads what Alice reads at once and after he opens again.
#[tokio::test]
async fn a_newcomer_over_a_compaction_refused_later_reads_as_it_does_after_a_reopen() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let (alice, ..) = device(1, &clock).await;
    let (bob, ..) = device(4, &clock).await;
    let (dave, platform, sealed) = device(31, &clock).await;
    let team = alice.create_space().await.unwrap();
    let note = alice.new_document().unwrap();
    write(&alice, team, &note, "a").await;
    admit(&alice, &bob, team).await;
    write(&bob, team, &note, "b").await;
    exchange(team, &[&alice, &bob]).await;
    admit(&alice, &dave, team).await;
    exchange(team, &[&alice, &bob, &dave]).await;
    alice
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let compaction = bob.compact(team, note.stream()).await.unwrap();
    carry(&bob, &dave, team).await;
    carry(&bob, &dave, team).await;
    assert_eq!(uses(&dave, team, compaction).await, (true, false));
    assert_eq!(text(&dave, team, &note).await, "ab");

    exchange(team, &[&alice, &dave]).await;
    clock.advance(3_600);
    let _ = alice.top_up(team).await;
    exchange(team, &[&alice, &dave]).await;
    assert!(!uses(&dave, team, compaction).await.0);
    assert_eq!(text(&alice, team, &note).await, "ab");
    assert_eq!(text(&dave, team, &note).await, "ab");
    assert!(behind(&dave, team).await.is_empty());
    write(&alice, team, &note, "z").await;
    exchange(team, &[&alice, &dave]).await;
    assert_eq!(text(&dave, team, &note).await, "abz");

    drop(dave);
    let dave = Engine::open(
        platform,
        &sealed,
        &[31; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    assert_eq!(text(&dave, team, &note).await, "abz");
    assert!(behind(&dave, team).await.is_empty());
}

/// Carol's suggestion of `words` at the end of the note.
async fn suggest(device: &Engine, space: EventId, doc: &Opening, words: &str) -> EventId {
    let fork = device.document(&space, &doc.stream()).await.unwrap();
    let before = fork.oplog_vv();
    let body = fork.get_text("body");
    body.insert(body.len_unicode(), words).unwrap();
    fork.commit();
    let update = fork.export(loro::ExportMode::updates(&before)).unwrap();
    device
        .suggest_document(space, doc, &update)
        .await
        .expect("a suggestion")
}

/// An accept, or a dismiss, of these suggestions.
async fn close(
    device: &Engine,
    space: EventId,
    doc: &Opening,
    accept: bool,
    targets: &[EventId],
) -> EventId {
    let targets = targets.iter().map(|target| target.0);
    let content = if accept {
        frasil_adapter_loro::Content::accept(targets)
    } else {
        frasil_adapter_loro::Content::dismiss(targets)
    };
    device
        .write_document_content(space, doc, content)
        .await
        .expect("an accept or a dismiss")
}

/// The note's suggestions at a device, and where each stands.
async fn layer(
    device: &Engine,
    space: EventId,
    doc: &Opening,
) -> Vec<(EventId, frasil_adapter_loro::Standing)> {
    device
        .read(&space, |replica| {
            crate::documents::loro_state(replica, &doc.stream())
                .map(|state| {
                    state
                        .layer()
                        .iter()
                        .map(|(id, (_, standing))| (EventId(*id), *standing))
                        .collect()
                })
                .unwrap_or_default()
        })
        .await
        .unwrap()
}

/// Alice and Carol hold a note that reads `a`, and Carol suggests `!`
/// after it. With `tip` unset she then writes `c`, so that the suggestion
/// is not her last unit of the note. Alice admits Bob "from now on": his
/// note starts from her history-free state, which keeps no suggestion.
struct Suggested {
    clock: Arc<ManualClock>,
    alice: Engine,
    carol: Engine,
    bob: Engine,
    bobs: (Platform, Vec<u8>),
    team: EventId,
    note: Opening,
    suggestion: EventId,
}

impl Suggested {
    async fn new(tip: bool, bob_level: Level) -> Self {
        let scene = Self::before_the_admission(tip).await;
        scene.admit(&scene.bob, bob_level).await;
        assert!(layer(&scene.bob, scene.team, &scene.note).await.is_empty());
        assert!(behind(&scene.bob, scene.team).await.is_empty());
        scene
    }

    /// The scene before Alice admits Bob.
    async fn before_the_admission(tip: bool) -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let (alice, ..) = device(1, &clock).await;
        let (carol, ..) = device(21, &clock).await;
        let (bob, platform, sealed) = device(4, &clock).await;
        let team = alice.create_space().await.unwrap();
        let note = alice.new_document().unwrap();
        grant(&alice, &carol, team, Level::Write, HistoryMode::WithHistory).await;
        exchange(team, &[&alice, &carol]).await;
        write(&alice, team, &note, "a").await;
        exchange(team, &[&alice, &carol]).await;
        let suggestion = suggest(&carol, team, &note, "!").await;
        if !tip {
            write(&carol, team, &note, "c").await;
        }
        exchange(team, &[&alice, &carol]).await;
        Self {
            clock,
            alice,
            carol,
            bob,
            bobs: (platform, sealed),
            team,
            note,
            suggestion,
        }
    }

    /// Alice admits `newcomer` "from now on", and it starts from her
    /// snapshot.
    async fn admit(&self, newcomer: &Engine, level: Level) {
        let admitting = grant(
            &self.alice,
            newcomer,
            self.team,
            level,
            HistoryMode::FromNowOn,
        )
        .await;
        let snapshot = self
            .alice
            .newcomer_snapshot(&self.team, admitting)
            .await
            .unwrap();
        newcomer.follow(self.team).await;
        newcomer
            .adopt_snapshot(self.team, &snapshot.signed, snapshot.parts())
            .await
            .unwrap();
        carry(&self.alice, newcomer, self.team).await;
        carry(&self.alice, &self.carol, self.team).await;
    }

    /// Bob receives what Alice holds, outside any sync session.
    async fn deliver(&self) {
        exchange(self.team, &[&self.alice, &self.carol]).await;
        carry(&self.alice, &self.bob, self.team).await;
        carry(&self.alice, &self.bob, self.team).await;
    }

    async fn restart_bob(&mut self) {
        let (platform, sealed) = self.bobs.clone();
        let (stand_in, ..) = device(40, &Arc::new(ManualClock::new(1_000, None))).await;
        drop(std::mem::replace(&mut self.bob, stand_in));
        self.bob = Engine::open(
            platform,
            &sealed,
            &[4; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
    }

    /// What Alice reads, which Carol and Bob read too.
    async fn everyone_reads_as_alice(&self) -> String {
        let alices = text(&self.alice, self.team, &self.note).await;
        for device in [&self.carol, &self.bob] {
            assert_eq!(text(device, self.team, &self.note).await, alices);
        }
        alices
    }
}

/// An accept, after Bob's base, of a suggestion made before it
/// (adapter-loro.md, 3.5 Compaction and history-free export): the state
/// he started from kept no suggestion, so his note cannot take the accept
/// in, whoever wrote it and whether or not his base's cover names the
/// suggestion. The note stands behind its base with the accept and with
/// every edit written over the accepted text; he signs no state of it,
/// asks a member for a fresh one, and then reads what everyone reads, for
/// good.
#[tokio::test]
async fn an_accept_of_a_suggestion_from_before_the_base_is_mended_over_a_session() {
    for (tip, by_author, level) in [
        (true, false, Level::Write),
        (true, true, Level::Write),
        (false, false, Level::Write),
        (true, false, Level::Read),
    ] {
        let case = format!("tip {tip}, by the author {by_author}, {level:?}");
        let mut scene = Suggested::new(tip, level).await;
        let (team, note) = (scene.team, scene.note.clone());
        let accepter = if by_author {
            &scene.carol
        } else {
            &scene.alice
        };
        let accept = close(accepter, team, &note, true, &[scene.suggestion]).await;
        scene.deliver().await;
        let before = text(&scene.bob, team, &note).await;
        assert!(!before.contains('!'), "{case}");
        assert_eq!(
            behind(&scene.bob, team).await,
            vec![note.stream()],
            "{case}"
        );
        assert_eq!(outcome(&scene.bob, team, accept).await, waiting(), "{case}");
        if level >= Level::Write {
            assert!(scene.bob.compact(team, note.stream()).await.is_err());
        }
        // An edit over the accepted text waits with it.
        let later = write(&scene.alice, team, &note, "z").await;
        scene.deliver().await;
        assert_eq!(text(&scene.bob, team, &note).await, before, "{case}");
        assert_eq!(outcome(&scene.bob, team, later).await, waiting(), "{case}");

        let sent = session(&scene.bob, &scene.alice, team).await;
        assert_eq!(asked(&sent), vec![vec![note.stream()]], "{case}");
        assert!(behind(&scene.bob, team).await.is_empty(), "{case}");
        let mended = scene.everyone_reads_as_alice().await;
        assert!(mended.contains('!') && mended.contains('z'), "{case}");
        assert!(asked(&session(&scene.bob, &scene.alice, team).await).is_empty());

        scene.restart_bob().await;
        assert!(behind(&scene.bob, team).await.is_empty(), "{case}");
        assert_eq!(scene.everyone_reads_as_alice().await, mended, "{case}");
        write(&scene.carol, team, &note, "y").await;
        if level >= Level::Write {
            write(&scene.bob, team, &note, "b").await;
        }
        exchange(team, &[&scene.alice, &scene.carol, &scene.bob]).await;
        assert!(
            scene.everyone_reads_as_alice().await.contains('y'),
            "{case}"
        );
    }
}

/// A dismiss of a suggestion made before Bob's base names no content his
/// note lacks: nothing is behind, nothing is asked for, and later edits
/// reach him.
#[tokio::test]
async fn a_dismiss_of_a_suggestion_from_before_the_base_holds_nothing_back() {
    for tip in [true, false] {
        let scene = Suggested::new(tip, Level::Write).await;
        let (team, note) = (scene.team, scene.note.clone());
        close(&scene.alice, team, &note, false, &[scene.suggestion]).await;
        write(&scene.alice, team, &note, "z").await;
        scene.deliver().await;
        assert!(behind(&scene.bob, team).await.is_empty());
        assert!(asked(&session(&scene.bob, &scene.alice, team).await).is_empty());
        scene.everyone_reads_as_alice().await;
    }
}

/// A newcomer admitted after the accept starts from a state that holds
/// the accepted text, and one admitted before it who is mended reads the
/// same. Several suggestions accepted by one unit, one of them made
/// after Bob's base, are mended together.
#[tokio::test]
async fn several_suggestions_and_a_second_newcomer_read_alike() {
    let scene = Suggested::new(true, Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    let second = suggest(&scene.carol, team, &note, "?").await;
    scene.deliver().await;
    assert_eq!(
        layer(&scene.bob, team, &note).await,
        vec![(second, frasil_adapter_loro::Standing::Open)]
    );
    let accept = close(&scene.alice, team, &note, true, &[scene.suggestion, second]).await;
    scene.deliver().await;
    // Neither shows before the fresh state: the accept waits whole.
    assert_eq!(text(&scene.bob, team, &note).await, "a");
    assert_eq!(outcome(&scene.bob, team, accept).await, waiting());
    let (dave, ..) = device(31, &scene.clock).await;
    scene.admit(&dave, Level::Write).await;
    assert!(behind(&dave, team).await.is_empty());
    session(&scene.bob, &scene.alice, team).await;
    let read = scene.everyone_reads_as_alice().await;
    assert!(read.contains('!') && read.contains('?'), "{read:?}");
    assert_eq!(text(&dave, team, &note).await, read);
}

/// A suggestion Bob holds open is inside the cut of the fresh state he
/// takes, which keeps no suggestion. An accept of it afterwards puts the
/// note behind that state, and the next session mends it again.
#[tokio::test]
async fn an_accept_of_a_suggestion_a_fresh_state_dropped_is_mended_again() {
    let scene = Suggested::new(true, Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    let second = suggest(&scene.carol, team, &note, "?").await;
    close(&scene.alice, team, &note, true, &[scene.suggestion]).await;
    scene.deliver().await;
    session(&scene.bob, &scene.alice, team).await;
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(scene.everyone_reads_as_alice().await, "a!");
    assert!(layer(&scene.bob, team, &note).await.is_empty());
    close(&scene.carol, team, &note, true, &[second]).await;
    scene.deliver().await;
    assert_eq!(text(&scene.bob, team, &note).await, "a!");
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    let read = scene.everyone_reads_as_alice().await;
    assert!(read.contains('!') && read.contains('?'), "{read:?}");
}

/// Alice and Carol each accept the suggestion without the other's accept,
/// and Alice admits Bob once hers is in her note: his state holds the
/// accepted text. Carol's accept reaches him afterwards, and he opens it
/// once Alice hands its key. His state does not say which suggestions of
/// its cover it holds, so the note stands behind its base until one ask
/// brings a state whose cover holds that accept; what he reads does not
/// change.
#[tokio::test]
async fn a_second_accept_of_a_suggestion_the_base_holds_costs_one_ask() {
    let scene = Suggested::before_the_admission(true).await;
    let (team, note) = (scene.team, scene.note.clone());
    close(&scene.alice, team, &note, true, &[scene.suggestion]).await;
    let second = close(&scene.carol, team, &note, true, &[scene.suggestion]).await;
    scene.admit(&scene.bob, Level::Write).await;
    assert_eq!(text(&scene.bob, team, &note).await, "a!");
    scene.deliver().await;
    scene.clock.advance(3_600);
    scene.alice.top_up(team).await.unwrap();
    scene.deliver().await;
    assert_eq!(outcome(&scene.bob, team, second).await, waiting());
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    assert_eq!(text(&scene.bob, team, &note).await, "a!");
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(outcome(&scene.bob, team, second).await, None);
    assert_eq!(scene.everyone_reads_as_alice().await, "a!");
    // It settles: no later session, with either member, asks again, nor
    // does one after Bob opens again.
    for member in [&scene.alice, &scene.carol, &scene.alice] {
        assert!(asked(&session(&scene.bob, member, team).await).is_empty());
    }
    let mut scene = scene;
    scene.restart_bob().await;
    assert!(behind(&scene.bob, team).await.is_empty());
    assert!(asked(&session(&scene.bob, &scene.carol, team).await).is_empty());
    assert_eq!(scene.everyone_reads_as_alice().await, "a!");
}

/// Bob joins "from now on", and Carol then suggests `!`. Alice and Carol
/// each accept it without the other's accept; Carol goes offline. Bob
/// compacts the note over his history-free state, and Alice, who holds
/// the whole past, checks his compaction and comes to stand on it once it
/// settles. The suggestion is from after his base, so his state held it,
/// and his compaction, made after Alice's accept, holds what that accept
/// brought in: Carol's accept, when it reaches Alice, names a suggestion
/// accepted inside the compaction's cover. It applies, the note is not
/// behind its base, and Alice still compacts it. The same holds where
/// Alice started from a space snapshot in another space: a replica is a
/// space's, and this one holds the whole past.
#[tokio::test]
async fn a_member_over_a_newcomers_compaction_takes_a_second_accept_in() {
    for elsewhere in [false, true] {
        over_a_newcomers_compaction(elsewhere).await;
    }
}

async fn over_a_newcomers_compaction(elsewhere: bool) {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let (alice, ..) = device(1, &clock).await;
    let (carol, ..) = device(21, &clock).await;
    let (bob, ..) = device(4, &clock).await;
    if elsewhere {
        let (erin, ..) = device(51, &clock).await;
        let other = erin.create_space().await.unwrap();
        let doc = erin.new_document().unwrap();
        write(&erin, other, &doc, "e").await;
        let admitting = grant(&erin, &alice, other, Level::Write, HistoryMode::FromNowOn).await;
        let snapshot = erin.newcomer_snapshot(&other, admitting).await.unwrap();
        alice.follow(other).await;
        alice
            .adopt_snapshot(other, &snapshot.signed, snapshot.parts())
            .await
            .unwrap();
        carry(&erin, &alice, other).await;
        assert_eq!(text(&alice, other, &doc).await, "e");
    }
    let team = alice.create_space().await.unwrap();
    let note = alice.new_document().unwrap();
    grant(&alice, &carol, team, Level::Write, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &carol]).await;
    write(&alice, team, &note, "a").await;
    exchange(team, &[&alice, &carol]).await;
    let admitting = grant(&alice, &bob, team, Level::Write, HistoryMode::FromNowOn).await;
    let snapshot = alice.newcomer_snapshot(&team, admitting).await.unwrap();
    bob.follow(team).await;
    bob.adopt_snapshot(team, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    exchange(team, &[&alice, &carol, &bob]).await;
    let suggestion = suggest(&carol, team, &note, "!").await;
    exchange(team, &[&alice, &carol, &bob]).await;
    close(&alice, team, &note, true, &[suggestion]).await;
    let second = close(&carol, team, &note, true, &[suggestion]).await;
    exchange(team, &[&alice, &bob]).await;
    write(&bob, team, &note, "b").await;
    let compaction = bob.compact(team, note.stream()).await.unwrap();
    exchange(team, &[&alice, &bob]).await;
    clock.advance(8 * 86_400);
    alice.collect(team).await.unwrap();
    assert_eq!(uses(&alice, team, compaction).await, (true, false));
    let stream = note.stream();
    let over_history_free = alice
        .read(&team, |replica| {
            crate::documents::loro_state(replica, &stream)
                .map(frasil_adapter_loro::State::is_history_free)
        })
        .await
        .unwrap();
    assert_eq!(over_history_free, Some(true));

    exchange(team, &[&alice, &carol, &bob]).await;
    clock.advance(3_600);
    alice.top_up(team).await.unwrap();
    exchange(team, &[&alice, &carol, &bob]).await;
    assert_eq!(
        outcome(&alice, team, second).await,
        Some(ContentOutcome::Applied)
    );
    for device in [&alice, &carol, &bob] {
        assert!(behind(device, team).await.is_empty());
        assert_eq!(text(device, team, &note).await, "a!b");
    }
    for (a, b) in [(&alice, &carol), (&alice, &bob), (&carol, &bob)] {
        assert!(asked(&session(a, b, team).await).is_empty());
        assert!(asked(&session(b, a, team).await).is_empty());
    }
    alice.compact(team, note.stream()).await.unwrap();
    write(&carol, team, &note, "y").await;
    exchange(team, &[&alice, &carol, &bob]).await;
    for device in [&alice, &carol, &bob] {
        assert_eq!(text(device, team, &note).await, "a!by");
    }
}

/// A compaction made after Bob's base, by Bob or by Alice, while the
/// suggestion from before it is open. Bob's state keeps no such
/// suggestion, so neither does his compaction, and Alice and Carol, who
/// hold it open, report the compaction bad; Alice's keeps it, and Bob,
/// who holds the units it covers, builds the note from them. Either way
/// Bob's note stands on the state he started from when the accept
/// arrives, and one ask mends it.
#[tokio::test]
async fn an_accept_after_a_compaction_made_since_the_base_is_mended() {
    for (tip, by_bob) in [(true, true), (false, true), (true, false), (false, false)] {
        let case = format!("tip {tip}, compacted by Bob {by_bob}");
        let scene = Suggested::new(tip, Level::Write).await;
        let (team, note) = (scene.team, scene.note.clone());
        let all = [&scene.alice, &scene.carol, &scene.bob];
        let compactor = if by_bob { &scene.bob } else { &scene.alice };
        write(compactor, team, &note, "z").await;
        exchange(team, &all).await;
        let compaction = compactor.compact(team, note.stream()).await.unwrap();
        exchange(team, &all).await;
        scene.clock.advance(8 * 86_400);
        for device in all {
            device.collect(team).await.unwrap();
        }
        exchange(team, &all).await;
        assert!(!uses(&scene.bob, team, compaction).await.0, "{case}");
        if by_bob {
            for member in [&scene.alice, &scene.carol] {
                assert_eq!(
                    uses(member, team, compaction).await,
                    (false, true),
                    "{case}"
                );
            }
        }
        let accept = close(&scene.alice, team, &note, true, &[scene.suggestion]).await;
        scene.deliver().await;
        assert!(!text(&scene.bob, team, &note).await.contains('!'), "{case}");
        assert_eq!(outcome(&scene.bob, team, accept).await, waiting(), "{case}");
        assert_eq!(
            behind(&scene.bob, team).await,
            vec![note.stream()],
            "{case}"
        );
        let sent = session(&scene.bob, &scene.alice, team).await;
        assert_eq!(asked(&sent), vec![vec![note.stream()]], "{case}");
        assert!(behind(&scene.bob, team).await.is_empty(), "{case}");
        let read = scene.everyone_reads_as_alice().await;
        assert!(read.contains('!') && read.contains('z'), "{case}: {read:?}");
    }
}

/// Bob opens again while his note is behind its base for an accept of a
/// suggestion from before it: the note is found behind again at open,
/// the accept and the edit over it still wait, and the next session
/// mends it.
#[tokio::test]
async fn a_newcomer_that_opens_again_while_behind_for_an_accept_is_mended() {
    for tip in [true, false] {
        let mut scene = Suggested::new(tip, Level::Write).await;
        let (team, note) = (scene.team, scene.note.clone());
        let accept = close(&scene.carol, team, &note, true, &[scene.suggestion]).await;
        exchange(team, &[&scene.alice, &scene.carol]).await;
        let later = write(&scene.alice, team, &note, "z").await;
        scene.deliver().await;
        let before = text(&scene.bob, team, &note).await;
        assert!(!before.contains('!') && !before.contains('z'), "{before:?}");
        assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
        assert_eq!(outcome(&scene.bob, team, later).await, waiting());
        scene.restart_bob().await;
        assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
        assert_eq!(text(&scene.bob, team, &note).await, before);
        assert_eq!(outcome(&scene.bob, team, accept).await, waiting());
        assert_eq!(outcome(&scene.bob, team, later).await, waiting());
        assert!(scene.bob.compact(team, note.stream()).await.is_err());
        let sent = session(&scene.bob, &scene.alice, team).await;
        assert_eq!(asked(&sent), vec![vec![note.stream()]]);
        assert!(behind(&scene.bob, team).await.is_empty());
        let read = scene.everyone_reads_as_alice().await;
        assert!(read.contains('!') && read.contains('z'), "{read:?}");
    }
}

/// The same fault in a restricted space (ext-restricted-spaces.md): its
/// documents are a space's own, and a member admitted to it "from now on"
/// starts them from a history-free state too. An accept there of a
/// suggestion made before Bob's admission to it puts his note behind its
/// base, and one ask, in the restricted space, mends it.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn an_accept_in_a_restricted_space_of_a_suggestion_from_before_the_base_is_mended() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let (alice, ..) = device(1, &clock).await;
    let (carol, ..) = device(21, &clock).await;
    let (bob, ..) = device(4, &clock).await;
    let parent = alice.create_space().await.unwrap();
    for other in [&carol, &bob] {
        grant(
            &alice,
            other,
            parent,
            Level::Write,
            HistoryMode::WithHistory,
        )
        .await;
    }
    exchange(parent, &[&alice, &carol, &bob]).await;
    let room = alice.create_restricted(parent).await.unwrap();
    grant(&alice, &carol, room, Level::Write, HistoryMode::WithHistory).await;
    exchange(room, &[&alice, &carol]).await;
    let note = alice.new_document().unwrap();
    write(&alice, room, &note, "a").await;
    exchange(room, &[&alice, &carol]).await;
    let suggestion = suggest(&carol, room, &note, "!").await;
    exchange(room, &[&alice, &carol]).await;
    let admitting = grant(&alice, &bob, room, Level::Write, HistoryMode::FromNowOn).await;
    let snapshot = alice.newcomer_snapshot(&room, admitting).await.unwrap();
    bob.follow(room).await;
    bob.adopt_snapshot(room, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    exchange(room, &[&alice, &carol, &bob]).await;
    assert_eq!(text(&bob, room, &note).await, "a");
    assert!(behind(&bob, room).await.is_empty());

    let accept = close(&carol, room, &note, true, &[suggestion]).await;
    exchange(room, &[&alice, &carol]).await;
    let later = write(&alice, room, &note, "z").await;
    exchange(room, &[&alice, &carol]).await;
    carry(&alice, &bob, room).await;
    carry(&alice, &bob, room).await;
    assert_eq!(text(&bob, room, &note).await, "a");
    assert_eq!(outcome(&bob, room, accept).await, waiting());
    assert_eq!(outcome(&bob, room, later).await, waiting());
    assert_eq!(behind(&bob, room).await, vec![note.stream()]);
    let sent = session(&bob, &alice, room).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&bob, room).await.is_empty());
    for device in [&alice, &carol, &bob] {
        assert_eq!(text(device, room, &note).await, "a!z");
    }
}

/// An accept that names a target no member holds: a unit that is not of
/// the note, or one that never was. Bob's state cannot tell it from an
/// accept of a suggestion his export left out, so the note stands behind
/// its base and he asks once. Alice holds the accept and not its target:
/// her fresh state's cover holds the accept and excludes it, which says
/// that her export left nothing of it out. Bob takes that state, the
/// accept waits for its target as it does at Alice, and the note is no
/// longer behind: he compacts it, asks no one again, and an accept of the
/// suggestion from before his base is mended in the same run.
#[tokio::test]
async fn an_accept_of_a_target_no_member_holds_settles_with_one_ask() {
    let target_not_held = Some(ContentOutcome::Waiting("TargetNotHeld"));
    let mut scene = Suggested::new(true, Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    write(&scene.bob, team, &note, "b").await;
    exchange(team, &[&scene.alice, &scene.carol, &scene.bob]).await;
    let stray = close(&scene.carol, team, &note, true, &[EventId([200; 32])]).await;
    scene.deliver().await;
    assert_eq!(outcome(&scene.alice, team, stray).await, target_not_held);
    assert_eq!(outcome(&scene.bob, team, stray).await, waiting());
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);

    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(outcome(&scene.bob, team, stray).await, target_not_held);
    assert_eq!(scene.everyone_reads_as_alice().await, "ab");
    for member in [&scene.alice, &scene.carol] {
        assert!(asked(&session(&scene.bob, member, team).await).is_empty());
    }
    scene.bob.compact(team, note.stream()).await.unwrap();
    exchange(team, &[&scene.alice, &scene.carol, &scene.bob]).await;

    // The suggestion from before his base, accepted in the same run.
    close(&scene.alice, team, &note, true, &[scene.suggestion]).await;
    write(&scene.alice, team, &note, "z").await;
    scene.deliver().await;
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    let read = scene.everyone_reads_as_alice().await;
    assert!(read.contains('!') && read.contains('z'), "{read:?}");

    scene.restart_bob().await;
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(outcome(&scene.bob, team, stray).await, target_not_held);
    assert!(asked(&session(&scene.bob, &scene.carol, team).await).is_empty());
    assert_eq!(scene.everyone_reads_as_alice().await, read);
}

/// Bob and Dave both join "from now on" while the suggestion is open, and
/// Bob compacts the note before anyone writes to it again. His state
/// holds no suggestion from before his base, so neither does his
/// compaction, and its cover is what Dave's export covers. Dave holds
/// none of that cover and loads the compaction in place of his export. A
/// replica that started from a space snapshot treats a history-free
/// compaction as the export it was made over: the accept finds Dave's
/// note behind its base, and one ask mends it, as it mends Bob's.
#[tokio::test]
async fn a_newcomer_over_another_newcomers_compaction_is_mended() {
    for tip in [true, false] {
        let scene = Suggested::new(tip, Level::Write).await;
        let (team, note) = (scene.team, scene.note.clone());
        write(&scene.bob, team, &note, "b").await;
        exchange(team, &[&scene.alice, &scene.carol, &scene.bob]).await;
        let (dave, platform, sealed) = device(31, &scene.clock).await;
        scene.admit(&dave, Level::Write).await;
        exchange(team, &[&scene.alice, &scene.carol, &scene.bob, &dave]).await;
        let compaction = scene.bob.compact(team, note.stream()).await.unwrap();
        exchange(team, &[&scene.alice, &scene.carol, &scene.bob, &dave]).await;
        assert_eq!(uses(&dave, team, compaction).await, (true, false));

        let accept = close(&scene.alice, team, &note, true, &[scene.suggestion]).await;
        let later = write(&scene.alice, team, &note, "z").await;
        exchange(team, &[&scene.alice, &scene.carol, &scene.bob, &dave]).await;
        // Dave opens again over the compaction: the note is found behind
        // again.
        drop(dave);
        let dave = Engine::open(
            platform,
            &sealed,
            &[31; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        for newcomer in [&scene.bob, &dave] {
            assert_eq!(
                outcome(newcomer, team, accept).await,
                waiting(),
                "tip {tip}"
            );
            assert_eq!(outcome(newcomer, team, later).await, waiting(), "tip {tip}");
            assert_eq!(behind(newcomer, team).await, vec![note.stream()]);
            let sent = session(newcomer, &scene.alice, team).await;
            assert_eq!(asked(&sent), vec![vec![note.stream()]], "tip {tip}");
            assert!(behind(newcomer, team).await.is_empty(), "tip {tip}");
        }
        let read = scene.everyone_reads_as_alice().await;
        assert!(read.contains('!') && read.contains('z'), "{read:?}");
        assert_eq!(text(&dave, team, &note).await, read);
    }
}

/// Alice removes Carol, who does not learn of it and accepts the
/// suggestion. Bob takes the accept from Carol, his note stands behind its
/// base, and Carol's fresh state mends it. He then learns of the removal:
/// the accept is refused, and the state he took includes it. He builds the
/// note again as he does at open, over the state he started from, and
/// reads what Alice reads at once, after her later edits, and after he
/// opens again, asking no one.
#[tokio::test]
async fn an_accept_refused_after_the_mend_reads_as_it_does_after_a_reopen() {
    let mut scene = Suggested::new(true, Level::Write).await;
    let (team, note) = (scene.team, scene.note.clone());
    scene
        .alice
        .remove(team, MemberRef::device(scene.carol.device_id()))
        .await
        .unwrap();
    let accept = close(&scene.carol, team, &note, true, &[scene.suggestion]).await;
    carry(&scene.carol, &scene.bob, team).await;
    carry(&scene.carol, &scene.bob, team).await;
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    let sent = session(&scene.bob, &scene.carol, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "a!");

    exchange(team, &[&scene.alice, &scene.bob]).await;
    scene.clock.advance(3_600);
    let _ = scene.alice.top_up(team).await;
    exchange(team, &[&scene.alice, &scene.bob]).await;
    assert_eq!(
        outcome(&scene.bob, team, accept).await,
        Some(ContentOutcome::Counted)
    );
    assert_eq!(text(&scene.alice, team, &note).await, "a");
    assert_eq!(text(&scene.bob, team, &note).await, "a");
    assert!(behind(&scene.bob, team).await.is_empty());
    assert!(asked(&session(&scene.bob, &scene.alice, team).await).is_empty());
    write(&scene.alice, team, &note, "z").await;
    exchange(team, &[&scene.alice, &scene.bob]).await;
    assert_eq!(text(&scene.bob, team, &note).await, "az");

    scene.restart_bob().await;
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "az");
    assert!(asked(&session(&scene.bob, &scene.alice, team).await).is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, "az");
}

/// Alice suggests `?` beside Carol's `!` before Bob joins, and accepts her
/// own suggestion after; Carol holds that accept. Alice then removes
/// Carol, who does not learn of it and accepts hers. Carol's fresh state
/// mends Bob's note with both. Once Bob learns of the removal, Carol's
/// accept is refused inside that state: he builds the note again over the
/// state he started from, where Alice's accept is behind it, and he does
/// not take Carol's state again, which includes a unit he refuses. He
/// asks Alice, and reads what she reads, also after he opens again.
#[tokio::test]
async fn a_fresh_state_dropped_for_a_refusal_inside_it_is_asked_for_again() {
    let mut scene = Suggested::before_the_admission(true).await;
    let (team, note) = (scene.team, scene.note.clone());
    let own = suggest(&scene.alice, team, &note, "?").await;
    exchange(team, &[&scene.alice, &scene.carol]).await;
    scene.admit(&scene.bob, Level::Write).await;
    assert_eq!(text(&scene.bob, team, &note).await, "a");
    let alices = close(&scene.alice, team, &note, true, &[own]).await;
    exchange(team, &[&scene.alice, &scene.carol]).await;
    scene
        .alice
        .remove(team, MemberRef::device(scene.carol.device_id()))
        .await
        .unwrap();
    let carols = close(&scene.carol, team, &note, true, &[scene.suggestion]).await;
    carry(&scene.carol, &scene.bob, team).await;
    carry(&scene.carol, &scene.bob, team).await;
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    let sent = session(&scene.bob, &scene.carol, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    let mended = text(&scene.bob, team, &note).await;
    assert!(mended.contains('!') && mended.contains('?'), "{mended:?}");

    // Bob learns of the removal from Alice outside a session.
    for _ in 0..2 {
        carry(&scene.alice, &scene.bob, team).await;
    }
    scene.clock.advance(3_600);
    let _ = scene.alice.top_up(team).await;
    for _ in 0..2 {
        carry(&scene.alice, &scene.bob, team).await;
    }
    assert_eq!(
        outcome(&scene.bob, team, carols).await,
        Some(ContentOutcome::Counted)
    );
    assert_eq!(outcome(&scene.bob, team, alices).await, waiting());
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    assert_eq!(text(&scene.bob, team, &note).await, "a");
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    let alice_reads = text(&scene.alice, team, &note).await;
    assert!(
        alice_reads.contains('?') && !alice_reads.contains('!'),
        "{alice_reads:?}"
    );
    assert_eq!(text(&scene.bob, team, &note).await, alice_reads);

    scene.restart_bob().await;
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, alice_reads);
    assert!(asked(&session(&scene.bob, &scene.alice, team).await).is_empty());
}

/// Bob takes two fresh states in turn: Alice's, for her accept of her own
/// suggestion from before his base, then Carol's, for her accept of hers,
/// written after Alice removed her without her knowing. Carol's holds all
/// Alice's held, so Bob keeps only the state he started from to fall back
/// on. Once he learns of the removal, with a third accept by Alice of a
/// suggestion from before his base, Carol's state includes a unit he
/// refuses: he builds the note again over the state he started from, and
/// does not take Carol's again. The note is behind its base for Alice's
/// accepts, he asks Alice, and reads what she reads, as he does once he
/// opens again.
#[tokio::test]
async fn of_two_fresh_states_the_later_dropped_falls_back_to_the_entry() {
    let mut scene = Suggested::before_the_admission(true).await;
    let (team, note) = (scene.team, scene.note.clone());
    let own = suggest(&scene.alice, team, &note, "?").await;
    let third = suggest(&scene.alice, team, &note, "#").await;
    exchange(team, &[&scene.alice, &scene.carol]).await;
    scene.admit(&scene.bob, Level::Write).await;
    close(&scene.alice, team, &note, true, &[own]).await;
    exchange(team, &[&scene.alice, &scene.carol]).await;
    for _ in 0..2 {
        carry(&scene.alice, &scene.bob, team).await;
    }
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert_eq!(text(&scene.bob, team, &note).await, "a?");

    scene
        .alice
        .remove(team, MemberRef::device(scene.carol.device_id()))
        .await
        .unwrap();
    let carols = close(&scene.carol, team, &note, true, &[scene.suggestion]).await;
    for _ in 0..2 {
        carry(&scene.carol, &scene.bob, team).await;
    }
    let sent = session(&scene.bob, &scene.carol, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    let both = text(&scene.bob, team, &note).await;
    assert!(both.contains('!') && both.contains('?'), "{both:?}");

    let alices = close(&scene.alice, team, &note, true, &[third]).await;
    for _ in 0..2 {
        carry(&scene.alice, &scene.bob, team).await;
    }
    scene.clock.advance(3_600);
    let _ = scene.alice.top_up(team).await;
    for _ in 0..2 {
        carry(&scene.alice, &scene.bob, team).await;
    }
    assert_eq!(
        outcome(&scene.bob, team, carols).await,
        Some(ContentOutcome::Counted)
    );
    assert_eq!(outcome(&scene.bob, team, alices).await, waiting());
    assert_eq!(text(&scene.bob, team, &note).await, "a");
    assert_eq!(behind(&scene.bob, team).await, vec![note.stream()]);
    let sent = session(&scene.bob, &scene.alice, team).await;
    assert_eq!(asked(&sent), vec![vec![note.stream()]]);
    assert!(behind(&scene.bob, team).await.is_empty());
    let alice_reads = text(&scene.alice, team, &note).await;
    assert!(
        alice_reads.contains('#') && alice_reads.contains('?') && !alice_reads.contains('!'),
        "{alice_reads:?}"
    );
    assert_eq!(text(&scene.bob, team, &note).await, alice_reads);

    scene.restart_bob().await;
    assert!(behind(&scene.bob, team).await.is_empty());
    assert_eq!(text(&scene.bob, team, &note).await, alice_reads);
    assert!(asked(&session(&scene.bob, &scene.alice, team).await).is_empty());
}
