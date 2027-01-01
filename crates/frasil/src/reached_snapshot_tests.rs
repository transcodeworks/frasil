//! A device that a space reaches through a granted team, which admitted
//! it "from now on", holds the key of the space's response that broke for
//! it and no key of the space's past: it asks members for a space snapshot
//! of the space, and a member answers a device the space reaches through a
//! granted space in its own view (admission.md, 3.11 The newcomer's
//! snapshot; keys.md, 3.10 Cascades).

use crate::advanced::{
    Acknowledger, AdapterRegistry, Clock, Engine, ManualClock, MemorySlot, MemoryStore, Platform,
};
use crate::checkpoints::CheckpointPolicy;
use crate::sync::SyncSession;
use crate::write_state_tests::agrees;
use crate::{WriteState, WriteWait};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_store::{DeviceBoundSlot, Store};
use frasil_units::messages::{Message, SyncMessage};
use frasil_units::snapshot::SpaceSnapshot;
use frasil_units::stream::Opening;
use std::sync::Arc;

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_000, Some(1_800_000_000)))
}

/// A device on a store of its own, which it can be opened from again.
struct Device {
    engine: Engine,
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

impl Device {
    async fn create(key: u8, clock: &Arc<ManualClock>) -> Self {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
        let platform = Platform::new(store, slot).with_clock(clock.clone() as Arc<dyn Clock>);
        let (engine, sealed) = Engine::create(
            platform.clone(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("a device");
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        Self {
            engine,
            platform,
            sealed: sealed.to_vec(),
            key,
        }
    }

    async fn open_again(self) -> Self {
        let Self {
            engine,
            platform,
            sealed,
            key,
        } = self;
        drop(engine);
        let engine = Engine::open(
            platform.clone(),
            &sealed,
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("opened again");
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        Self {
            engine,
            platform,
            sealed,
            key,
        }
    }
}

async fn grant(by: &Engine, to: &Engine, space: EventId, history: HistoryMode) -> EventId {
    by.grant_device(
        space,
        to.public_keys().clone(),
        Level::Write,
        history,
        Via::Code,
    )
    .await
    .expect("a grant")
}

/// What `from` holds of a space, events and objects, handed to `to`.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let _ = to.ingest(space, from.events(&space).await).await;
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &stored).await;
        }
    }
}

async fn write(device: &Engine, space: EventId, doc: &Opening, words: &str) -> crate::Result<()> {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), words).unwrap();
        })
        .await
        .map(|_| ())
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    device
        .document(&space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_default()
}

/// The name of a sync message's type.
fn kind(message: &SyncMessage) -> String {
    let name = format!("{:?}", message.message);
    name.split([' ', '{', '(']).next().unwrap_or("").to_owned()
}

/// How many messages of a type a list of names holds.
fn count(said: &[String], name: &str) -> usize {
    said.iter().filter(|n| n.as_str() == name).count()
}

/// One sync session each between two members, carried until neither has
/// more to send: the names of the messages each sent, `a`'s first. With
/// `b_answers` false, `b` answers no `SnapshotWant`, as a device that
/// makes no snapshot for a device reached through a granted space.
async fn sync(
    a: &Engine,
    b: &Engine,
    space: EventId,
    b_answers: bool,
) -> (Vec<String>, Vec<String>) {
    let mut a_session = SyncSession::new(space);
    let mut b_session = SyncSession::new(space);
    let to_b = a.sync_start(&mut a_session).await.unwrap();
    let to_a = b.sync_start(&mut b_session).await.unwrap();
    carry_sessions(
        (a, &mut a_session, to_b),
        (b, &mut b_session, to_a),
        b_answers,
    )
    .await
}

/// A device, its session, and what it has to send.
type Side<'a> = (&'a Engine, &'a mut SyncSession, Vec<SyncMessage>);

async fn carry_sessions(
    (a, a_session, mut to_b): Side<'_>,
    (b, b_session, mut to_a): Side<'_>,
    b_answers: bool,
) -> (Vec<String>, Vec<String>) {
    let mut a_said = Vec::new();
    let mut b_said = Vec::new();
    for _ in 0..64 {
        if !b_answers {
            to_a.retain(|m| {
                !matches!(
                    m.message,
                    Message::SnapshotOffer { .. } | Message::ObjectChunks { .. }
                )
            });
        }
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
        for message in std::mem::take(&mut to_b) {
            a_said.push(kind(&message));
            to_a.extend(
                b.sync_receive(b_session, Acknowledger::Member(a.device_id().0), message)
                    .await
                    .unwrap(),
            );
        }
        if !b_answers {
            to_a.retain(|m| {
                !matches!(
                    m.message,
                    Message::SnapshotOffer { .. } | Message::ObjectChunks { .. }
                )
            });
        }
        for message in std::mem::take(&mut to_a) {
            b_said.push(kind(&message));
            to_b.extend(
                a.sync_receive(a_session, Acknowledger::Member(b.device_id().0), message)
                    .await
                    .unwrap(),
            );
        }
    }
    (a_said, b_said)
}

/// Whether `device` holds the content key of the space's first rotation,
/// its genesis: the space's past before the response that broke for it.
async fn holds_genesis_key(device: &Engine, space: EventId) -> bool {
    device
        .read(&space, |r| r.secrets_held(&space))
        .await
        .unwrap_or(false)
}

/// Whether `device` holds nothing of the space pending, and judges every
/// event it places valid.
async fn judged_whole(device: &Engine, space: EventId) -> bool {
    device
        .read(&space, |r| {
            let log = r.log().unwrap();
            log.pending_count() == 0
                && log
                    .canonical()
                    .iter()
                    .all(|id| r.status(id).is_some_and(|s| s.class().is_none()))
        })
        .await
        .unwrap()
}

/// Alice runs upkeep in `spaces` until `space` holds one more rotation
/// whose key she holds, as the clock moves on; returns it.
async fn rotated(scene: &Scene, space: EventId, spaces: &[EventId]) -> EventId {
    let held = |device: &Engine| {
        let device = device.clone();
        async move {
            device
                .read(&space, |r| {
                    r.log()
                        .unwrap()
                        .canonical()
                        .into_iter()
                        .filter(|id| r.secrets_held(id))
                        .collect::<Vec<_>>()
                })
                .await
                .unwrap()
        }
    };
    let before = held(&scene.alice).await;
    for _ in 0..4_000 {
        for s in spaces {
            let _ = scene.alice.maintain(*s).await;
        }
        let now = held(&scene.alice).await;
        if let Some(new) = now.iter().find(|id| !before.contains(id)) {
            return *new;
        }
        scene.clock.advance(1);
    }
    panic!("the space answers");
}

/// A team and a project that grants it. Alice is in both, Frank is in the
/// team with history, and the project has a note.
struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    frank: Engine,
    team: EventId,
    project: EventId,
    note: Opening,
}

impl Scene {
    async fn new() -> Self {
        let clock = clock();
        let alice = Device::create(1, &clock).await.engine;
        let frank = Device::create(2, &clock).await.engine;
        let team = alice.create_space().await.unwrap();
        grant(&alice, &frank, team, HistoryMode::WithHistory).await;
        let project = alice.create_space().await.unwrap();
        alice
            .grant_space(project, team, Level::Write)
            .await
            .unwrap();
        let note = alice.new_document().unwrap();
        write(&alice, project, &note, "start").await.unwrap();
        for space in [team, project] {
            carry(&alice, &frank, space).await;
        }
        Self {
            clock,
            alice,
            frank,
            team,
            project,
            note,
        }
    }

    /// Admits `device` to the team, started from Alice's snapshot when
    /// "from now on", and gives it the team's events.
    async fn join_team(&self, device: &Engine, history: HistoryMode) {
        let admitting = grant(&self.alice, device, self.team, history).await;
        device.follow(self.team).await;
        if history == HistoryMode::FromNowOn {
            let snapshot = self
                .alice
                .newcomer_snapshot(&self.team, admitting)
                .await
                .unwrap();
            device
                .adopt_snapshot(self.team, &snapshot.signed, snapshot.parts())
                .await
                .unwrap();
        }
        carry(&self.alice, device, self.team).await;
        carry(&self.alice, &self.frank, self.team).await;
    }

    /// Alice signs the project's response to the team's change, then
    /// writes " later" in the note, and Frank takes both.
    async fn answer(&self) -> EventId {
        let answer = rotated(self, self.project, &[self.project]).await;
        write(&self.alice, self.project, &self.note, " later")
            .await
            .unwrap();
        carry(&self.alice, &self.frank, self.project).await;
        answer
    }
}

/// Erin, admitted to the team "from now on", follows the project and syncs
/// it with Alice: she asks for a snapshot, takes Alice's, reads what was
/// written there after the response that broke for her, and writes.
#[tokio::test]
async fn a_newcomer_reached_through_a_team_asks_and_then_reads_and_writes() {
    let scene = Scene::new().await;
    let erin = Device::create(3, &scene.clock).await.engine;
    scene.join_team(&erin, HistoryMode::FromNowOn).await;
    let answer = scene.answer().await;
    erin.follow(scene.project).await;
    let (erin_said, alice_said) = sync(&erin, &scene.alice, scene.project, true).await;
    assert_eq!(
        text(&erin, scene.project, &scene.note).await,
        "start later",
        "Erin reads the project"
    );
    assert_eq!(count(&erin_said, "SnapshotWant"), 1, "{erin_said:?}");
    assert_eq!(count(&alice_said, "SnapshotOffer"), 1, "{alice_said:?}");
    // She holds the response's key, and none of the project's past.
    assert!(
        erin.read(&scene.project, |r| r.secrets_held(&answer))
            .await
            .unwrap()
    );
    assert!(!holds_genesis_key(&erin, scene.project).await);
    write(&erin, scene.project, &scene.note, " erin")
        .await
        .expect("Erin writes in the project");
    sync(&erin, &scene.alice, scene.project, true).await;
    assert_eq!(
        text(&scene.alice, scene.project, &scene.note).await,
        "start later erin"
    );
    // A later session asks no more.
    let (erin_said, _) = sync(&erin, &scene.alice, scene.project, true).await;
    assert_eq!(count(&erin_said, "SnapshotWant"), 0);
}

/// The same, with the project's log handed to Erin whole before any
/// member answers: the units she placed and cannot open give way to the
/// snapshot's stubs once she takes it.
#[tokio::test]
async fn a_newcomer_that_placed_the_log_first_reads_once_answered() {
    let scene = Scene::new().await;
    let erin = Device::create(3, &scene.clock).await.engine;
    scene.join_team(&erin, HistoryMode::FromNowOn).await;
    scene.answer().await;
    carry(&scene.alice, &erin, scene.project).await;
    assert_eq!(text(&erin, scene.project, &scene.note).await, "");
    let (erin_said, _) = sync(&erin, &scene.alice, scene.project, true).await;
    assert_eq!(count(&erin_said, "SnapshotWant"), 1);
    assert_eq!(text(&erin, scene.project, &scene.note).await, "start later");
    write(&erin, scene.project, &scene.note, " erin")
        .await
        .expect("Erin writes in the project");
    let judged = erin
        .read(&scene.project, |r| {
            r.log()
                .unwrap()
                .canonical()
                .iter()
                .all(|id| r.status(id).is_some_and(|s| s.class().is_none()))
        })
        .await
        .unwrap();
    assert!(judged, "every event Erin places in the project is valid");
}

/// A member of the team with history, where the project never broke for
/// anyone, opens the project from its genesis: it never asks, and reads
/// the project as before.
#[tokio::test]
async fn a_member_with_history_of_a_project_that_never_broke_asks_nothing() {
    let scene = Scene::new().await;
    let grace = Device::create(4, &scene.clock).await.engine;
    scene.join_team(&grace, HistoryMode::WithHistory).await;
    // An admission with history breaks nothing; the project answers with a
    // delivery or not at all.
    for _ in 0..200 {
        let _ = scene.alice.maintain(scene.project).await;
        scene.clock.advance(1);
    }
    write(&scene.alice, scene.project, &scene.note, " later")
        .await
        .unwrap();
    grace.follow(scene.project).await;
    let (grace_said, alice_said) = sync(&grace, &scene.alice, scene.project, true).await;
    assert_eq!(count(&grace_said, "SnapshotWant"), 0, "{grace_said:?}");
    assert_eq!(count(&alice_said, "SnapshotOffer"), 0);
    assert_eq!(
        text(&grace, scene.project, &scene.note).await,
        "start later"
    );
    assert!(holds_genesis_key(&grace, scene.project).await);
    // Frank, in the team with history from before the project's grant.
    let (frank_said, _) = sync(&scene.frank, &scene.alice, scene.project, true).await;
    assert_eq!(count(&frank_said, "SnapshotWant"), 0);
    assert_eq!(
        text(&scene.frank, scene.project, &scene.note).await,
        "start later"
    );
}

/// A member answers a `SnapshotWant` only from a device the space reaches
/// in its own view: a device in neither space, and Erin once the team has
/// removed her, are answered with nothing.
#[tokio::test]
async fn a_device_the_space_does_not_reach_is_answered_with_nothing() {
    let scene = Scene::new().await;
    let erin = Device::create(3, &scene.clock).await.engine;
    scene.join_team(&erin, HistoryMode::FromNowOn).await;
    scene.answer().await;
    let asked = async |by: &Engine| {
        let mut session = SyncSession::new(scene.project);
        let want = SyncMessage {
            space: scene.project,
            message: Message::SnapshotWant {
                streams: vec![[0; 16]],
            },
        };
        scene
            .alice
            .sync_receive(&mut session, Acknowledger::Member(by.device_id().0), want)
            .await
            .unwrap()
            .iter()
            .any(|m| matches!(m.message, Message::SnapshotOffer { .. }))
    };
    assert!(asked(&erin).await, "reached through the team: answered");
    let outsider = Device::create(9, &scene.clock).await.engine;
    assert!(!asked(&outsider).await, "in neither space: not answered");
    scene
        .alice
        .remove(scene.team, MemberRef::device(erin.device_id()))
        .await
        .unwrap();
    assert_eq!(
        scene
            .alice
            .read(&scene.project, |r| r.level_of(&erin.device_id()))
            .await
            .unwrap(),
        None
    );
    assert!(!asked(&erin).await, "removed from the team: not answered");
}

/// A member that has not yet received the project's response to Erin's
/// admission holds no state of the project that she can open: it answers
/// her with nothing, she keeps asking, and a member that holds the
/// response answers her.
#[tokio::test]
async fn a_member_that_lacks_the_response_answers_nothing() {
    let scene = Scene::new().await;
    let erin = Device::create(3, &scene.clock).await.engine;
    scene.join_team(&erin, HistoryMode::FromNowOn).await;
    // Alice answers and writes; Frank has received neither.
    rotated(&scene, scene.project, &[scene.project]).await;
    write(&scene.alice, scene.project, &scene.note, " later")
        .await
        .unwrap();
    carry(&scene.alice, &erin, scene.project).await;
    let mut session = SyncSession::new(scene.project);
    let want = SyncMessage {
        space: scene.project,
        message: Message::SnapshotWant {
            streams: vec![[0; 16]],
        },
    };
    let answered = scene
        .frank
        .sync_receive(&mut session, Acknowledger::Member(erin.device_id().0), want)
        .await
        .unwrap();
    assert!(
        answered.is_empty(),
        "Frank lacks the response: {:?}",
        answered.iter().map(kind).collect::<Vec<_>>()
    );
    // A whole session with Frank leaves her asking, and he learns of the
    // response from her.
    let (erin_said, frank_said) = sync(&erin, &scene.frank, scene.project, true).await;
    assert_eq!(count(&erin_said, "SnapshotWant"), 1);
    assert_eq!(count(&frank_said, "SnapshotOffer"), 0, "{frank_said:?}");
    assert_eq!(text(&erin, scene.project, &scene.note).await, "");
    // Until a member's snapshot arrives, her edits wait for it.
    let waiting = agrees(
        &erin,
        scene.project,
        write(&erin, scene.project, &scene.note, " erin"),
    )
    .await;
    assert_eq!(waiting, WriteState::Waiting(WriteWait::Opening));
    let (erin_said, alice_said) = sync(&erin, &scene.alice, scene.project, true).await;
    assert_eq!(count(&erin_said, "SnapshotWant"), 1);
    assert_eq!(count(&alice_said, "SnapshotOffer"), 1);
    assert_eq!(text(&erin, scene.project, &scene.note).await, "start later");
    let ready = agrees(
        &erin,
        scene.project,
        write(&erin, scene.project, &scene.note, " erin"),
    )
    .await;
    assert_eq!(ready, WriteState::Ready, "Erin writes in the project");
}

/// No member answers: Erin syncs on, placing what arrives, asks once per
/// session, reads nothing of the project and cannot write there, and the
/// hold of roster.md, 3.18 does not hold her back. The ask ends when she
/// can judge the log without a snapshot: here Alice grants her the
/// project itself, with history.
#[tokio::test]
async fn when_no_member_answers_the_newcomer_syncs_on_and_the_ask_can_end_without_one() {
    let scene = Scene::new().await;
    let erin = Device::create(3, &scene.clock).await.engine;
    scene.join_team(&erin, HistoryMode::FromNowOn).await;
    scene.answer().await;
    erin.follow(scene.project).await;
    for round in 0..3 {
        let (erin_said, _) = sync(&erin, &scene.alice, scene.project, false).await;
        assert_eq!(count(&erin_said, "SnapshotWant"), 1, "round {round}");
        assert!(
            count(&erin_said, "Heads") >= 1,
            "she syncs on: {erin_said:?}"
        );
    }
    assert_eq!(
        erin.events(&scene.project).await.len(),
        scene.alice.events(&scene.project).await.len(),
        "she places what arrives"
    );
    assert_eq!(text(&erin, scene.project, &scene.note).await, "");
    // She cannot open the project yet: every edit fails, and she is told
    // that it waits, not that it is refused.
    let opening = agrees(
        &erin,
        scene.project,
        write(&erin, scene.project, &scene.note, " erin"),
    )
    .await;
    assert_eq!(opening, WriteState::Waiting(WriteWait::Opening));
    assert!(!erin.may_write(&scene.project).await);
    assert!(!erin.view_waits(&scene.project).await);
    assert!(!erin.view_waits(&scene.team).await);
    // A grant of the project itself, with history: she opens the genesis,
    // reads, and asks no more.
    grant(&scene.alice, &erin, scene.project, HistoryMode::WithHistory).await;
    sync(&erin, &scene.alice, scene.project, false).await;
    assert_eq!(text(&erin, scene.project, &scene.note).await, "start later");
    assert!(holds_genesis_key(&erin, scene.project).await);
    let (erin_said, _) = sync(&erin, &scene.alice, scene.project, false).await;
    assert_eq!(count(&erin_said, "SnapshotWant"), 0);
    assert!(erin.may_write(&scene.project).await);
    let ready = agrees(
        &erin,
        scene.project,
        write(&erin, scene.project, &scene.note, " erin"),
    )
    .await;
    assert_eq!(ready, WriteState::Ready);
}

/// Erin restarts before any member answered: no record keeps the ask, and
/// her replica asks again from what it holds.
#[tokio::test]
async fn a_newcomer_that_restarts_before_an_answer_asks_again() {
    let scene = Scene::new().await;
    let erin = Device::create(3, &scene.clock).await;
    scene.join_team(&erin.engine, HistoryMode::FromNowOn).await;
    scene.answer().await;
    erin.engine.follow(scene.project).await;
    let (said, _) = sync(&erin.engine, &scene.alice, scene.project, false).await;
    assert_eq!(count(&said, "SnapshotWant"), 1);
    let erin = erin.open_again().await;
    let (said, _) = sync(&erin.engine, &scene.alice, scene.project, true).await;
    assert_eq!(count(&said, "SnapshotWant"), 1);
    assert_eq!(
        text(&erin.engine, scene.project, &scene.note).await,
        "start later"
    );
    // Once more after the snapshot: it was kept, and nothing is asked.
    let erin = erin.open_again().await;
    let (said, _) = sync(&erin.engine, &scene.alice, scene.project, true).await;
    assert_eq!(count(&said, "SnapshotWant"), 0);
    assert_eq!(
        text(&erin.engine, scene.project, &scene.note).await,
        "start later"
    );
    write(&erin.engine, scene.project, &scene.note, " erin")
        .await
        .expect("Erin writes after a restart");
}

/// Erin asks Alice and Frank on two sessions at once, and both answer: she
/// takes the first offer, and the second changes nothing.
#[tokio::test]
async fn two_members_answer_and_the_first_offer_is_taken() {
    let scene = Scene::new().await;
    let erin = Device::create(3, &scene.clock).await.engine;
    scene.join_team(&erin, HistoryMode::FromNowOn).await;
    scene.answer().await;
    // The log first, so that both sessions ask as they start.
    carry(&scene.alice, &erin, scene.project).await;
    let mut with_alice = SyncSession::new(scene.project);
    let mut with_frank = SyncSession::new(scene.project);
    let to_alice = erin.sync_start(&mut with_alice).await.unwrap();
    let to_frank = erin.sync_start(&mut with_frank).await.unwrap();
    assert_eq!(
        to_alice
            .iter()
            .chain(&to_frank)
            .filter(|m| matches!(m.message, Message::SnapshotWant { .. }))
            .count(),
        2
    );
    let mut alice_session = SyncSession::new(scene.project);
    let mut frank_session = SyncSession::new(scene.project);
    let from_alice = scene.alice.sync_start(&mut alice_session).await.unwrap();
    let from_frank = scene.frank.sync_start(&mut frank_session).await.unwrap();
    let (_, alice_said) = carry_sessions(
        (&erin, &mut with_alice, to_alice),
        (&scene.alice, &mut alice_session, from_alice),
        true,
    )
    .await;
    assert_eq!(text(&erin, scene.project, &scene.note).await, "start later");
    let (_, frank_said) = carry_sessions(
        (&erin, &mut with_frank, to_frank),
        (&scene.frank, &mut frank_session, from_frank),
        true,
    )
    .await;
    assert_eq!(count(&alice_said, "SnapshotOffer"), 1);
    assert_eq!(count(&frank_said, "SnapshotOffer"), 1);
    assert_eq!(text(&erin, scene.project, &scene.note).await, "start later");
    write(&erin, scene.project, &scene.note, " erin")
        .await
        .expect("Erin writes in the project");
}

/// A project grants a team that grants a group; Erin joins the group "from
/// now on". The team and the project both break for her, and she asks
/// Alice for a snapshot of each, which Alice answers as a device each
/// reaches through the space it grants.
#[tokio::test]
async fn a_newcomer_two_grants_away_asks_each_space_that_broke() {
    let scene = Scene::new().await;
    let group = scene.alice.create_space().await.unwrap();
    scene
        .alice
        .grant_space(scene.team, group, Level::Write)
        .await
        .unwrap();
    carry(&scene.alice, &scene.frank, scene.team).await;
    // The team's grant of the group costs the project nothing; whatever it
    // answers comes before Erin.
    for _ in 0..200 {
        let _ = scene.alice.maintain(scene.project).await;
        scene.clock.advance(1);
    }
    let erin = Device::create(3, &scene.clock).await.engine;
    let admitting = grant(&scene.alice, &erin, group, HistoryMode::FromNowOn).await;
    erin.follow(group).await;
    let snapshot = scene
        .alice
        .newcomer_snapshot(&group, admitting)
        .await
        .unwrap();
    erin.adopt_snapshot(group, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(&scene.alice, &erin, group).await;
    // The team breaks for her, and then the project.
    let spaces = [group, scene.team, scene.project];
    let team_before = scene.alice.events(&scene.team).await.len();
    rotated(&scene, scene.project, &spaces).await;
    assert!(scene.alice.events(&scene.team).await.len() > team_before);
    write(&scene.alice, scene.project, &scene.note, " later")
        .await
        .unwrap();
    for space in [scene.team, scene.project] {
        erin.follow(space).await;
        let (said, _) = sync(&erin, &scene.alice, space, true).await;
        assert_eq!(count(&said, "SnapshotWant"), 1, "{said:?}");
    }
    assert_eq!(text(&erin, scene.project, &scene.note).await, "start later");
    assert!(!holds_genesis_key(&erin, scene.project).await);
    write(&erin, scene.project, &scene.note, " erin")
        .await
        .expect("Erin writes in the project");
}

/// A member admitted to the team with history after the project broke
/// for an earlier newcomer cannot open the project from its genesis: it
/// holds the key of the response that broke, so it asks, as a newcomer
/// "from now on" does, and reads and writes from the snapshot on, without
/// the project's earlier history.
#[tokio::test]
async fn a_member_with_history_after_an_earlier_break_reads_from_the_snapshot_on() {
    let scene = Scene::new().await;
    let erin = Device::create(3, &scene.clock).await.engine;
    scene.join_team(&erin, HistoryMode::FromNowOn).await;
    scene.answer().await;
    let grace = Device::create(4, &scene.clock).await.engine;
    scene.join_team(&grace, HistoryMode::WithHistory).await;
    for _ in 0..200 {
        let _ = scene.alice.maintain(scene.project).await;
        scene.clock.advance(1);
    }
    grace.follow(scene.project).await;
    let (grace_said, alice_said) = sync(&grace, &scene.alice, scene.project, true).await;
    assert_eq!(count(&grace_said, "SnapshotWant"), 1, "{grace_said:?}");
    assert_eq!(count(&alice_said, "SnapshotOffer"), 1);
    assert_eq!(
        text(&grace, scene.project, &scene.note).await,
        "start later"
    );
    assert!(!holds_genesis_key(&grace, scene.project).await);
    write(&grace, scene.project, &scene.note, " grace")
        .await
        .expect("Grace writes in the project");
}

/// Mallory, a member of the project removed since, signs a snapshot of
/// the project for Erin with its body keys left out, and Erin, who asked
/// her, takes it: she can judge none of the project's log, so her view
/// never grants her. The base is not in use, she asks again once she holds
/// what a member's heads name, and the honest snapshot Alice answers with
/// takes its place, also when Erin restarts between the two.
#[tokio::test]
async fn a_base_whose_body_keys_were_left_out_gives_way_to_an_honest_answer() {
    for restart in [false, true] {
        let scene = Scene::new().await;
        let mallory = Device::create(5, &scene.clock).await.engine;
        grant(
            &scene.alice,
            &mallory,
            scene.project,
            HistoryMode::WithHistory,
        )
        .await;
        carry(&scene.alice, &mallory, scene.project).await;
        let erin = Device::create(3, &scene.clock).await;
        scene.join_team(&erin.engine, HistoryMode::FromNowOn).await;
        let answer = scene.answer().await;
        carry(&scene.alice, &mallory, scene.project).await;
        let made = mallory
            .newcomer_snapshot(&scene.project, answer)
            .await
            .unwrap();
        let mut snapshot = SpaceSnapshot::read(&made.signed, &scene.project, &())
            .unwrap()
            .into_unverified();
        assert!(!snapshot.body_keys.is_empty());
        snapshot.body_keys.clear();
        let signed = snapshot.sign(mallory.signer()).unwrap();
        scene
            .alice
            .remove(scene.project, MemberRef::device(mallory.device_id()))
            .await
            .unwrap();
        for _ in 0..50 {
            let _ = scene.alice.maintain(scene.project).await;
            scene.clock.advance(1);
        }
        write(&scene.alice, scene.project, &scene.note, " more")
            .await
            .unwrap();
        carry(&scene.alice, &erin.engine, scene.project).await;
        let mut session = SyncSession::new(scene.project);
        let start = erin.engine.sync_start(&mut session).await.unwrap();
        assert_eq!(
            start.iter().filter(|m| kind(m) == "SnapshotWant").count(),
            1
        );
        let offer = SyncMessage {
            space: scene.project,
            message: Message::SnapshotOffer { snapshot: signed },
        };
        erin.engine
            .sync_receive(
                &mut session,
                Acknowledger::Member(mallory.device_id().0),
                offer,
            )
            .await
            .unwrap();
        // Whether she holds a base, and whether it is not in use.
        let held = async |device: &Engine| {
            device
                .read(&scene.project, |r| (r.has_base(), r.snapshot_unconfirmed()))
                .await
                .unwrap()
        };
        assert_eq!(held(&erin.engine).await, (true, true), "restart {restart}");
        assert_eq!(text(&erin.engine, scene.project, &scene.note).await, "");
        let erin = if restart {
            let erin = erin.open_again().await;
            assert_eq!(
                held(&erin.engine).await,
                (true, true),
                "after a restart the base is still not in use"
            );
            erin
        } else {
            erin
        };
        let (erin_said, alice_said) = sync(&erin.engine, &scene.alice, scene.project, true).await;
        assert_eq!(count(&erin_said, "SnapshotWant"), 1, "{erin_said:?}");
        assert_eq!(count(&alice_said, "SnapshotOffer"), 1);
        assert_eq!(
            text(&erin.engine, scene.project, &scene.note).await,
            "start later more",
            "restart {restart}"
        );
        assert_eq!(held(&erin.engine).await, (true, false));
        assert!(!holds_genesis_key(&erin.engine, scene.project).await);
        assert!(judged_whole(&erin.engine, scene.project).await);
        write(&erin.engine, scene.project, &scene.note, " erin")
            .await
            .expect("Erin writes in the project");
        // The base Alice gave is in use, and stays so after a restart.
        let erin = erin.open_again().await;
        assert_eq!(held(&erin.engine).await, (true, false));
        assert!(judged_whole(&erin.engine, scene.project).await);
        let (erin_said, _) = sync(&erin.engine, &scene.alice, scene.project, true).await;
        assert_eq!(count(&erin_said, "SnapshotWant"), 0);
        assert_eq!(
            text(&scene.alice, scene.project, &scene.note).await,
            "start later more erin"
        );
    }
}

/// The same on the ordinary welcome path: Erin, admitted to the project
/// itself "from now on", restarts before she used her snapshot and asks
/// Frank for one. Frank answers with the body keys left out; she takes it
/// and restarts again. Alice's snapshot then takes its place.
#[tokio::test]
async fn a_newcomer_from_a_welcome_replaces_a_base_whose_body_keys_were_left_out() {
    let scene = Scene::new().await;
    let erin = Device::create(3, &scene.clock).await;
    let admitting = grant(
        &scene.alice,
        &erin.engine,
        scene.project,
        HistoryMode::FromNowOn,
    )
    .await;
    write(&scene.alice, scene.project, &scene.note, " later")
        .await
        .unwrap();
    carry(&scene.alice, &scene.frank, scene.project).await;
    // Her welcome's snapshot is lost: she holds the project's space
    // events, which rest on units she does not hold.
    erin.engine.follow(scene.project).await;
    let spaces: Vec<_> = scene
        .alice
        .events(&scene.project)
        .await
        .into_iter()
        .filter(|signed| {
            frasil_events::decode(signed).is_ok_and(|e| e.kind() != frasil_events::kind::UNIT)
        })
        .collect();
    let _ = erin.engine.ingest(scene.project, spaces).await;
    let erin = erin.open_again().await;
    assert!(
        erin.engine
            .read(&scene.project, |r| r.wants_snapshot())
            .await
            .unwrap()
    );
    let made = scene
        .frank
        .newcomer_snapshot(&scene.project, admitting)
        .await
        .unwrap();
    let mut snapshot = SpaceSnapshot::read(&made.signed, &scene.project, &())
        .unwrap()
        .into_unverified();
    assert!(!snapshot.body_keys.is_empty());
    snapshot.body_keys.clear();
    let signed = snapshot.sign(scene.frank.signer()).unwrap();
    let mut session = SyncSession::new(scene.project);
    let start = erin.engine.sync_start(&mut session).await.unwrap();
    assert_eq!(start.iter().map(kind).collect::<Vec<_>>(), ["SnapshotWant"]);
    erin.engine
        .sync_receive(
            &mut session,
            Acknowledger::Member(scene.frank.device_id().0),
            SyncMessage {
                space: scene.project,
                message: Message::SnapshotOffer { snapshot: signed },
            },
        )
        .await
        .unwrap();
    // A base not in use.
    let replaceable = async |device: &Engine| {
        device
            .read(&scene.project, |r| r.has_base() && r.snapshot_unconfirmed())
            .await
            .unwrap()
    };
    assert!(replaceable(&erin.engine).await);
    let erin = erin.open_again().await;
    assert!(replaceable(&erin.engine).await, "after a restart too");
    assert_eq!(text(&erin.engine, scene.project, &scene.note).await, "");
    let (erin_said, alice_said) = sync(&erin.engine, &scene.alice, scene.project, true).await;
    assert_eq!(count(&erin_said, "SnapshotWant"), 1, "{erin_said:?}");
    assert_eq!(count(&alice_said, "SnapshotOffer"), 1);
    assert_eq!(
        text(&erin.engine, scene.project, &scene.note).await,
        "start later"
    );
    assert!(!replaceable(&erin.engine).await);
    assert!(judged_whole(&erin.engine, scene.project).await);
    write(&erin.engine, scene.project, &scene.note, " erin")
        .await
        .expect("Erin writes in the project");
}

/// Mallory, removed from the project, offers Erin the snapshot she made
/// before her removal, unaltered. Erin holds the removal: she judges the
/// log, finds the sender out, and discards the base. She does not wait
/// with nothing placed: she syncs on, and the next member she asks
/// answers.
#[tokio::test]
async fn a_snapshot_of_a_removed_member_is_discarded_and_a_member_answers_after_it() {
    let scene = Scene::new().await;
    let mallory = Device::create(5, &scene.clock).await.engine;
    grant(
        &scene.alice,
        &mallory,
        scene.project,
        HistoryMode::WithHistory,
    )
    .await;
    carry(&scene.alice, &mallory, scene.project).await;
    let erin = Device::create(3, &scene.clock).await.engine;
    scene.join_team(&erin, HistoryMode::FromNowOn).await;
    let answer = scene.answer().await;
    carry(&scene.alice, &mallory, scene.project).await;
    let made = mallory
        .newcomer_snapshot(&scene.project, answer)
        .await
        .unwrap();
    scene
        .alice
        .remove(scene.project, MemberRef::device(mallory.device_id()))
        .await
        .unwrap();
    for _ in 0..50 {
        let _ = scene.alice.maintain(scene.project).await;
        scene.clock.advance(1);
    }
    carry(&scene.alice, &erin, scene.project).await;
    let mut session = SyncSession::new(scene.project);
    erin.sync_start(&mut session).await.unwrap();
    let mut said = Vec::new();
    let offer = std::iter::once(SyncMessage {
        space: scene.project,
        message: Message::SnapshotOffer {
            snapshot: made.signed.clone(),
        },
    })
    .chain(
        made.parts()
            .into_iter()
            .map(|part| crate::device::chunk_message(scene.project, part)),
    );
    for message in offer {
        said.extend(
            erin.sync_receive(
                &mut session,
                Acknowledger::Member(mallory.device_id().0),
                message,
            )
            .await
            .unwrap()
            .iter()
            .map(kind),
        );
    }
    assert_eq!(count(&said, "SnapshotWant"), 0, "not asked again: {said:?}");
    let state = erin
        .read(&scene.project, |r| (r.has_base(), r.wants_snapshot()))
        .await
        .unwrap();
    assert_eq!(state, (false, false), "discarded, and no wait");
    let (erin_said, alice_said) = sync(&erin, &scene.alice, scene.project, true).await;
    assert_eq!(count(&erin_said, "SnapshotWant"), 1, "{erin_said:?}");
    assert!(count(&erin_said, "Heads") >= 1);
    assert_eq!(count(&alice_said, "SnapshotOffer"), 1);
    assert_eq!(text(&erin, scene.project, &scene.note).await, "start later");
    write(&erin, scene.project, &scene.note, " erin")
        .await
        .expect("Erin writes in the project");
}

/// A member makes one snapshot per session: a second `SnapshotWant` on the
/// same session is answered with nothing, and a new session is answered
/// again.
#[tokio::test]
async fn a_member_answers_one_ask_per_session() {
    let scene = Scene::new().await;
    let erin = Device::create(3, &scene.clock).await.engine;
    scene.join_team(&erin, HistoryMode::FromNowOn).await;
    scene.answer().await;
    let want = || SyncMessage {
        space: scene.project,
        message: Message::SnapshotWant {
            streams: vec![[0; 16]],
        },
    };
    let offers = async |session: &mut SyncSession| {
        scene
            .alice
            .sync_receive(session, Acknowledger::Member(erin.device_id().0), want())
            .await
            .unwrap()
            .iter()
            .filter(|m| matches!(m.message, Message::SnapshotOffer { .. }))
            .count()
    };
    let mut session = SyncSession::new(scene.project);
    assert_eq!(offers(&mut session).await, 1);
    assert_eq!(offers(&mut session).await, 0, "the same session");
    assert_eq!(offers(&mut session).await, 0, "the same session");
    let mut next = SyncSession::new(scene.project);
    assert_eq!(offers(&mut next).await, 1, "a new session");
}

/// A stub of Alice's snapshot that differs from a unit Erin placed, in its
/// height or in its `seq`, takes the unit's place as an agreeing stub
/// does. A differing `seq` is reported against the sender; a height
/// cannot be checked below a base, and is not. What Erin holds, and what
/// is reported, is the same after a restart.
#[tokio::test]
async fn a_stub_that_differs_from_a_placed_unit_takes_its_place_before_and_after_a_restart() {
    for (what, reported) in [("height", 0), ("seq", 1)] {
        let scene = Scene::new().await;
        let erin = Device::create(3, &scene.clock).await;
        scene.join_team(&erin.engine, HistoryMode::FromNowOn).await;
        let answer = scene.answer().await;
        carry(&scene.alice, &erin.engine, scene.project).await;
        let made = scene
            .alice
            .newcomer_snapshot(&scene.project, answer)
            .await
            .unwrap();
        let mut snapshot = SpaceSnapshot::read(&made.signed, &scene.project, &())
            .unwrap()
            .into_unverified();
        let changed = snapshot.stubs[0].id;
        match what {
            "height" => snapshot.stubs[0].height += 1,
            _ => snapshot.stubs[0].seq += 1,
        }
        let signed = snapshot.sign(scene.alice.signer()).unwrap();
        erin.engine
            .adopt_snapshot(scene.project, &signed, made.parts())
            .await
            .unwrap();
        let held = async |device: &Engine| {
            device
                .read(&scene.project, |r| {
                    let log = r.log().unwrap();
                    (
                        log.canonical(),
                        log.event(changed).is_some(),
                        log.stub(changed).map(|s| s.height),
                        r.contradicted_base().len(),
                    )
                })
                .await
                .unwrap()
        };
        let before = held(&erin.engine).await;
        assert!(!before.1, "{what}: the unit gave way");
        assert!(before.2.is_some(), "{what}: its stub stands");
        assert_eq!(before.3, reported, "{what}");
        assert_eq!(
            text(&erin.engine, scene.project, &scene.note).await,
            "start later"
        );
        let erin = erin.open_again().await;
        assert_eq!(
            held(&erin.engine).await,
            before,
            "{what}: the same after a restart"
        );
        assert_eq!(
            text(&erin.engine, scene.project, &scene.note).await,
            "start later"
        );
        write(&erin.engine, scene.project, &scene.note, " erin")
            .await
            .expect("Erin writes in the project");
    }
}

/// A newcomer from a welcome takes a base before it holds any key of the
/// project, here one whose stubs were left out, so that the event that
/// admitted her stays pending, and restarts. The key arrives with the
/// units she then fetches from Alice: the base is not in use, she asks
/// once she holds what Alice's heads name, and Alice's snapshot takes its
/// place, without another restart.
#[tokio::test]
async fn a_base_taken_before_a_key_is_held_gives_way_once_the_key_arrives() {
    let scene = Scene::new().await;
    let erin = Device::create(3, &scene.clock).await;
    let admitting = grant(
        &scene.alice,
        &erin.engine,
        scene.project,
        HistoryMode::FromNowOn,
    )
    .await;
    write(&scene.alice, scene.project, &scene.note, " later")
        .await
        .unwrap();
    carry(&scene.alice, &scene.frank, scene.project).await;
    erin.engine.follow(scene.project).await;
    let spaces: Vec<_> = scene
        .alice
        .events(&scene.project)
        .await
        .into_iter()
        .filter(|signed| {
            frasil_events::decode(signed).is_ok_and(|e| e.kind() != frasil_events::kind::UNIT)
        })
        .collect();
    let _ = erin.engine.ingest(scene.project, spaces).await;
    let erin = erin.open_again().await;
    let made = scene
        .frank
        .newcomer_snapshot(&scene.project, admitting)
        .await
        .unwrap();
    let mut snapshot = SpaceSnapshot::read(&made.signed, &scene.project, &())
        .unwrap()
        .into_unverified();
    assert!(!snapshot.stubs.is_empty());
    snapshot.stubs.clear();
    let signed = snapshot.sign(scene.frank.signer()).unwrap();
    let mut session = SyncSession::new(scene.project);
    erin.engine.sync_start(&mut session).await.unwrap();
    erin.engine
        .sync_receive(
            &mut session,
            Acknowledger::Member(scene.frank.device_id().0),
            SyncMessage {
                space: scene.project,
                message: Message::SnapshotOffer { snapshot: signed },
            },
        )
        .await
        .unwrap();
    // She holds a base, and no key of the project yet.
    let keys = async |device: &Engine| {
        device
            .read(&scene.project, |r| {
                let log = r.log().unwrap();
                log.canonical()
                    .into_iter()
                    .filter(|id| r.secrets_held(id))
                    .count()
            })
            .await
            .unwrap()
    };
    assert!(
        erin.engine
            .read(&scene.project, |r| r.has_base())
            .await
            .unwrap()
    );
    assert_eq!(keys(&erin.engine).await, 0);
    let erin = erin.open_again().await;
    let (erin_said, alice_said) = sync(&erin.engine, &scene.alice, scene.project, true).await;
    assert_eq!(count(&erin_said, "SnapshotWant"), 1, "{erin_said:?}");
    assert_eq!(count(&alice_said, "SnapshotOffer"), 1);
    assert_eq!(
        text(&erin.engine, scene.project, &scene.note).await,
        "start later"
    );
    assert!(judged_whole(&erin.engine, scene.project).await);
    write(&erin.engine, scene.project, &scene.note, " erin")
        .await
        .expect("Erin writes in the project");
}
