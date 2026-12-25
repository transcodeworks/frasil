//! What a device takes from a granted copy (units.md, 3.11 "Granted
//! copies"; admission.md, 3.13; roster.md, 3.11 "A granted space at a device
//! outside it"). A space A grants a team T. A device of A that is no member
//! of T builds its replica of T from the signed events and body keys that
//! `frasil:granted` units of A carry, whatever those units' verdicts, and
//! judges A's events that name events of T as a member of both does. A
//! member of T takes the signed events it lacks, and nothing else.
//!
//! Names: Alice founds T and A and administers both. Carol and d write in
//! T, and reach A through it. Erin writes in A directly and is in no team.
//! d is removed from T, and A answers.

use crate::advanced::{AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use crate::maintenance::Maintained;
use frasil_events::{Event, EventId, kind};
use frasil_space::{HistoryMode, Level, MemberRef, Status, Via};
use frasil_store::tables::{KeyKind, Table};
use frasil_units::granted::{CopyEntry, GrantedCopy, granted_copy_content};
use frasil_units::stream::Opening;
use frasil_units::types;
use std::collections::BTreeSet;
use std::sync::Arc;

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_000, Some(1_800_000_000)))
}

/// A device, and what opens it again from its store.
struct Kept {
    engine: Engine,
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

impl Kept {
    async fn new(clock: &Arc<ManualClock>, key: u8) -> Self {
        let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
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

    /// The device opened again on its store.
    async fn reopen(&mut self) {
        let engine = Engine::open(
            self.platform.clone(),
            &self.sealed,
            &[self.key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("opened again");
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        self.engine = engine;
    }
}

/// `to` takes every event and object of `space` that `from` holds.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let _ = to.ingest(space, from.events(&space).await).await;
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &object).await;
        }
    }
}

async fn grant(by: &Engine, to: &Engine, space: EventId) -> EventId {
    by.grant_device(
        space,
        to.public_keys().clone(),
        Level::Write,
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .expect("a grant")
}

async fn write(device: &Engine, space: EventId, doc: &Opening, words: &str) -> bool {
    device
        .edit_document(space, doc, |d| {
            d.get_text("body").insert(0, words).unwrap();
        })
        .await
        .is_ok()
}

async fn reads(device: &Engine, space: EventId, doc: &Opening) -> String {
    device
        .document(&space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_default()
}

async fn status(device: &Engine, space: EventId, id: EventId) -> Option<Status> {
    device
        .read(&space, |r| r.status(&id).cloned())
        .await
        .ok()
        .flatten()
}

fn is_valid(status: &Option<Status>) -> bool {
    status.as_ref().is_some_and(Status::is_valid)
}

fn class_of(status: &Option<Status>) -> Option<&'static str> {
    status
        .as_ref()
        .and_then(Status::class)
        .map(frasil_base::errors::Class::name)
}

async fn current(device: &Engine, space: EventId) -> Vec<EventId> {
    device
        .read(&space, |r| {
            r.current().map(|s| s.ids().to_vec()).unwrap_or_default()
        })
        .await
        .unwrap_or_default()
}

/// Whether `device` holds the secrets of every rotation of `state`.
async fn holds_state(device: &Engine, space: EventId, state: &[EventId]) -> bool {
    let mut holds = !state.is_empty();
    for id in state {
        holds &= device
            .read(&space, |r| r.secrets_held(id))
            .await
            .unwrap_or(false);
    }
    holds
}

/// What a copy of `granted` carries as `source` holds it: its frame (every
/// event of its log but units, in canonical order), the body keys of its
/// space events, and the stubs of the units the frame names as parents.
async fn entry_of(source: &Engine, granted: EventId) -> CopyEntry {
    let state = source.lock().await;
    let replica = state.replicas.get(&granted).expect("a replica");
    let log = replica.log().expect("a log");
    let frame: Vec<EventId> = log
        .canonical()
        .into_iter()
        .filter(|id| log.event(*id).is_some_and(|e| e.kind() != kind::UNIT))
        .collect();
    let mut units = BTreeSet::new();
    for id in &frame {
        let event = log.event(*id).expect("placed");
        units.extend(
            event
                .parents()
                .iter()
                .copied()
                .filter(|p| log.event(*p).is_some_and(|e| e.kind() == kind::UNIT)),
        );
    }
    let stubs = units
        .into_iter()
        .filter_map(|id| {
            let event = log.event(id)?;
            let unit = frasil_units::Unit::from_event(event.clone()).ok()?;
            Some(frasil_units::Stub {
                id,
                author: *event.author(),
                seq: event.seq(),
                height: log.height(id)?,
                kind: kind::UNIT,
                stream: Some(unit.body.stream),
                cuts: frasil_events::Cuts::of(event),
            })
        })
        .collect();
    let mut body_keys: Vec<(EventId, [u8; 32])> = frame
        .iter()
        .filter(|id| log.event(**id).is_some_and(|e| e.kind() == kind::SPACE))
        .filter_map(|id| replica.body_key(id).map(|key| (*id, *key)))
        .collect();
    body_keys.sort_unstable();
    CopyEntry {
        events: frame
            .iter()
            .filter_map(|id| log.event(*id).map(Event::signed))
            .collect(),
        stubs,
        body_keys,
        ..CopyEntry::default()
    }
}

fn content(granted: EventId, entry: CopyEntry) -> Vec<u8> {
    granted_copy_content(&GrantedCopy {
        space: granted,
        entry: Some(entry),
        parts: Vec::new(),
    })
    .expect("a copy")
}

/// The signed events of `space` that `device` holds, by ID.
async fn signed_of(device: &Engine, space: EventId) -> Vec<(EventId, Vec<u8>)> {
    device
        .events(&space)
        .await
        .into_iter()
        .map(|signed| (frasil_events::decode(&signed).unwrap().id(), signed))
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Holds {
    /// Erin holds A alone.
    A,
    /// Erin follows T too, and is handed what its members hold of it.
    Both,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Admitted {
    Before,
    After,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Signer {
    Alice,
    Carol,
}

/// The scene up to A's answer to d's removal from T.
struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    carol: Engine,
    gone: Engine,
    erin: Kept,
    t: EventId,
    a: EventId,
    doc: Opening,
    holds: Holds,
    removal: EventId,
    response: EventId,
}

impl Scene {
    async fn new(holds: Holds, admitted: Admitted, signer: Signer) -> Self {
        let clock = clock();
        let alice = Kept::new(&clock, 61).await.engine;
        let carol = Kept::new(&clock, 62).await.engine;
        let gone = Kept::new(&clock, 63).await.engine;
        let erin = Kept::new(&clock, 64).await;
        let t = alice.create_space().await.unwrap();
        let a = alice.create_space().await.unwrap();
        grant(&alice, &carol, t).await;
        grant(&alice, &gone, t).await;
        if admitted == Admitted::Before {
            grant(&alice, &erin.engine, a).await;
        }
        alice.grant_space(a, t, Level::Write).await.unwrap();
        if admitted == Admitted::After {
            grant(&alice, &erin.engine, a).await;
        }
        let doc = alice.new_document().unwrap();
        assert!(write(&alice, a, &doc, "before. ").await);
        for other in [&carol, &gone] {
            other.follow(t).await;
            other.follow(a).await;
        }
        erin.engine.follow(a).await;
        if holds == Holds::Both {
            erin.engine.follow(t).await;
        }
        let mut scene = Self {
            clock,
            alice,
            carol,
            gone,
            erin,
            t,
            a,
            doc,
            holds,
            removal: EventId([0; 32]),
            response: EventId([0; 32]),
        };
        scene.exchange().await;
        for space in [t, a] {
            carry(&scene.alice, &scene.gone, space).await;
        }
        // d leaves T, and T rotates with the removal.
        scene.removal = scene
            .alice
            .remove(t, MemberRef::device(scene.gone.device_id()))
            .await
            .unwrap();
        scene.exchange().await;
        // A's answer.
        let by = match signer {
            Signer::Alice => scene.alice.clone(),
            Signer::Carol => scene.carol.clone(),
        };
        let mut response = None;
        for _ in 0..600 {
            let done = by.maintain(a).await.unwrap();
            if done != Maintained::default() {
                response = done.rotation;
                break;
            }
            scene.clock.advance(1);
        }
        scene.response = response.expect("an answer that rotates");
        scene.exchange().await;
        scene
    }

    /// Alice, Carol and Erin hand each other what they hold of A, and of T
    /// where both hold it, twice over.
    async fn exchange(&self) {
        let members = [&self.alice, &self.carol, &self.erin.engine];
        for _ in 0..2 {
            for (n, from) in members.iter().enumerate() {
                for (m, to) in members.iter().enumerate() {
                    if n == m {
                        continue;
                    }
                    carry(from, to, self.a).await;
                    if (n != 2 && m != 2) || self.holds == Holds::Both {
                        carry(from, to, self.t).await;
                    }
                }
            }
        }
    }

    fn erin(&self) -> &Engine {
        &self.erin.engine
    }

    /// Alice writes a copy of T, as she holds it and changed by `change`,
    /// in A's system stream, and everyone exchanges.
    async fn copy(&self, change: impl FnOnce(&mut CopyEntry)) -> EventId {
        let mut entry = entry_of(&self.alice, self.t).await;
        change(&mut entry);
        let unit = self
            .alice
            .write_system(self.a, types::GRANTED, content(self.t, entry))
            .await
            .expect("a copy written");
        self.exchange().await;
        unit
    }

    async fn verdict(&self) -> Option<Status> {
        status(self.erin(), self.a, self.response).await
    }

    /// What follows at Erin: she and Carol write, she keeps A up alone,
    /// writes again, and d is handed every log.
    async fn follow_on(&self) -> FollowOn {
        let erin = self.erin();
        let verdict = self.verdict().await;
        let erin_state = current(erin, self.a).await;
        assert!(write(erin, self.a, &self.doc, "erin-after. ").await);
        assert!(write(&self.carol, self.a, &self.doc, "carol-after. ").await);
        self.exchange().await;
        let mut erin_signed = Vec::new();
        for _ in 0..400 {
            let done = erin.maintain(self.a).await.unwrap();
            if done != Maintained::default() {
                erin_signed.push(done);
                self.exchange().await;
            }
            self.clock.advance(2);
        }
        assert!(write(erin, self.a, &self.doc, "erin-later. ").await);
        self.exchange().await;
        for from in [&self.alice, &self.carol, erin] {
            carry(from, &self.gone, self.a).await;
        }
        for from in [&self.alice, &self.carol] {
            carry(from, &self.gone, self.t).await;
        }
        let erin_later = current(erin, self.a).await;
        FollowOn {
            verdict,
            erin_state,
            carol_state: current(&self.carol, self.a).await,
            alice_state: current(&self.alice, self.a).await,
            erin_later: erin_later.clone(),
            d_holds_erin_state: holds_state(&self.gone, self.a, &erin_later).await,
            d_reads_erin: reads(&self.gone, self.a, &self.doc)
                .await
                .contains("erin-later. "),
            carol_reads_erin: reads(&self.carol, self.a, &self.doc)
                .await
                .contains("erin-later. "),
            alice_reads_erin: reads(&self.alice, self.a, &self.doc)
                .await
                .contains("erin-later. "),
            erin_reads_carol: reads(erin, self.a, &self.doc)
                .await
                .contains("carol-after. "),
            erin_signed,
        }
    }

    /// The devices keep A and T up until 300 s pass with nothing signed:
    /// what each signed.
    async fn keep_up(&self) -> Vec<(&'static str, Maintained)> {
        let mut signed = Vec::new();
        let (mut idle, mut spent) = (0, 0);
        while idle < 300 && spent < 3_000 {
            let mut any = false;
            for (name, device) in [
                ("alice", &self.alice),
                ("carol", &self.carol),
                ("erin", self.erin()),
            ] {
                for space in [self.a, self.t] {
                    if name == "erin" && space == self.t {
                        continue;
                    }
                    let done = device.maintain(space).await.unwrap();
                    if done != Maintained::default() {
                        any = true;
                        signed.push((name, done));
                    }
                }
            }
            if any {
                self.exchange().await;
            }
            self.clock.advance(2);
            spent += 2;
            idle = if any { 0 } else { idle + 2 };
        }
        signed
    }
}

/// What Erin made of the answer, and what followed.
#[derive(Debug)]
struct FollowOn {
    verdict: Option<Status>,
    erin_state: Vec<EventId>,
    carol_state: Vec<EventId>,
    alice_state: Vec<EventId>,
    erin_later: Vec<EventId>,
    d_holds_erin_state: bool,
    d_reads_erin: bool,
    carol_reads_erin: bool,
    alice_reads_erin: bool,
    erin_reads_carol: bool,
    erin_signed: Vec<Maintained>,
}

impl FollowOn {
    /// Erin follows the answer: it is valid at her, she writes under
    /// Carol's and Alice's state, which d does not hold, and her later
    /// line is read by them and not by d.
    fn assert_followed(&self, case: &str) {
        assert!(
            is_valid(&self.verdict),
            "{case}: the answer is valid at Erin: {self:?}"
        );
        assert_eq!(
            self.erin_state, self.carol_state,
            "{case}: Erin's state is Carol's"
        );
        assert_eq!(
            self.erin_later, self.alice_state,
            "{case}: Erin's state is Alice's"
        );
        assert!(
            !self.d_holds_erin_state,
            "{case}: d holds no secret of Erin's state"
        );
        assert!(!self.d_reads_erin, "{case}: d does not read Erin's line");
        assert!(self.carol_reads_erin, "{case}: Carol reads Erin's line");
        assert!(self.alice_reads_erin, "{case}: Alice reads Erin's line");
        assert!(self.erin_reads_carol, "{case}: Erin reads Carol's line");
    }
}

#[tokio::test]
async fn a_device_outside_a_granted_space_follows_the_answer_to_a_change_there() {
    for (holds, admitted) in [
        (Holds::A, Admitted::After),
        (Holds::A, Admitted::Before),
        (Holds::Both, Admitted::After),
        (Holds::Both, Admitted::Before),
    ] {
        let case = format!("Erin holds {holds:?}, admitted {admitted:?} the grant");
        let scene = Scene::new(holds, admitted, Signer::Alice).await;
        scene.copy(|_| {}).await;
        let seen = scene.follow_on().await;
        seen.assert_followed(&case);
        assert!(seen.erin_signed.is_empty(), "{case}: Erin signs nothing");
    }
}

#[tokio::test]
async fn a_device_outside_a_granted_space_follows_the_answer_when_a_device_that_reaches_it_only_through_the_granted_space_answers()
 {
    for holds in [Holds::A, Holds::Both] {
        let case = format!("Erin holds {holds:?}");
        let scene = Scene::new(holds, Admitted::After, Signer::Carol).await;
        scene.copy(|_| {}).await;
        let seen = scene.follow_on().await;
        seen.assert_followed(&case);
        assert!(seen.erin_signed.is_empty(), "{case}: Erin signs nothing");
        let signed = scene.keep_up().await;
        assert!(signed.is_empty(), "{case}: nothing follows: {signed:?}");
        assert_eq!(
            current(scene.erin(), scene.a).await,
            current(&scene.carol, scene.a).await,
            "{case}: Erin's state is Carol's"
        );
    }
}

#[tokio::test]
async fn a_device_outside_a_granted_space_reads_what_its_members_write() {
    let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    scene.copy(|_| {}).await;
    assert!(write(&scene.carol, scene.a, &scene.doc, "carol-after. ").await);
    scene.exchange().await;
    assert!(
        reads(scene.erin(), scene.a, &scene.doc)
            .await
            .contains("carol-after. "),
        "Erin reads Carol's line"
    );
}

#[tokio::test]
async fn a_copy_that_arrives_late_ends_writing_under_the_earlier_state() {
    let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    let before = scene.follow_on().await;
    // Until the copy, as without one.
    assert!(!is_valid(&before.verdict), "the answer waits: {before:?}");
    assert!(
        before.d_reads_erin,
        "without a copy d reads Erin's line: {before:?}"
    );
    scene.copy(|_| {}).await;
    scene.exchange().await;
    assert!(
        is_valid(&scene.verdict().await),
        "the answer is valid at Erin"
    );
    assert_eq!(
        current(scene.erin(), scene.a).await,
        current(&scene.carol, scene.a).await,
        "Erin's state is Carol's"
    );
    assert!(write(scene.erin(), scene.a, &scene.doc, "erin-last. ").await);
    scene.exchange().await;
    for from in [&scene.alice, &scene.carol, scene.erin()] {
        carry(from, &scene.gone, scene.a).await;
    }
    let now = current(scene.erin(), scene.a).await;
    assert!(
        !holds_state(&scene.gone, scene.a, &now).await,
        "d does not hold the state Erin writes under"
    );
    assert!(
        !reads(&scene.gone, scene.a, &scene.doc)
            .await
            .contains("erin-last. "),
        "d does not read Erin's line after the copy"
    );
    assert!(
        reads(&scene.carol, scene.a, &scene.doc)
            .await
            .contains("erin-last. "),
        "Carol reads it"
    );
}

#[tokio::test]
async fn a_copy_is_read_while_its_unit_waits() {
    let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    assert!(!is_valid(&scene.verdict().await), "the answer waits");
    // The copy follows the answer, which Erin holds pending: its unit waits
    // with it, and is never handed to its stream before it turns valid.
    let unit = scene.copy(|_| {}).await;
    assert!(
        status(scene.erin(), scene.t, scene.removal)
            .await
            .as_ref()
            .is_some_and(Status::is_valid),
        "Erin's replica of T holds the removal"
    );
    assert!(
        is_valid(&status(scene.erin(), scene.a, unit).await),
        "the copy's unit is valid afterwards"
    );
    assert!(is_valid(&scene.verdict().await), "and so is the answer");
}

#[tokio::test]
async fn a_copy_without_body_keys_leaves_the_answer_waiting() {
    for holds in [Holds::A, Holds::Both] {
        let scene = Scene::new(holds, Admitted::After, Signer::Alice).await;
        let unit = scene.copy(|entry| entry.body_keys.clear()).await;
        let seen = scene.follow_on().await;
        assert!(
            !is_valid(&seen.verdict),
            "Erin holding {holds:?}: events alone do not count: {seen:?}"
        );
        assert!(
            !is_valid(&status(scene.erin(), scene.a, unit).await),
            "its unit waits with the answer"
        );
    }
    // A wrong body key fails its event's commitment, and counts for
    // nothing.
    let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    scene
        .copy(|entry| {
            for (_, key) in &mut entry.body_keys {
                key[0] ^= 1;
            }
        })
        .await;
    assert!(
        !is_valid(&scene.verdict().await),
        "wrong body keys leave the answer waiting"
    );
    let kept = scene
        .erin()
        .lock()
        .await
        .vault
        .scan(&scene.t.0, Table::Key)
        .await
        .unwrap_or_default()
        .len();
    assert_eq!(kept, 0, "no wrong body key is stored");
}

/// Carol, in T and in A through it, after Alice admitted Zed to T.
async fn a_member_and_a_change() -> (Engine, Engine, Engine, EventId, EventId, EventId) {
    let clock = clock();
    let alice = Kept::new(&clock, 71).await.engine;
    let carol = Kept::new(&clock, 72).await.engine;
    let zed = Kept::new(&clock, 73).await.engine;
    let t = alice.create_space().await.unwrap();
    let a = alice.create_space().await.unwrap();
    grant(&alice, &carol, t).await;
    alice.grant_space(a, t, Level::Write).await.unwrap();
    for _ in 0..2 {
        carry(&alice, &carol, t).await;
        carry(&alice, &carol, a).await;
    }
    let admission = grant(&alice, &zed, t).await;
    (alice, carol, zed, t, a, admission)
}

#[tokio::test]
async fn a_member_takes_a_granted_spaces_signed_events_from_a_copy() {
    let (alice, carol, zed, t, a, admission) = a_member_and_a_change().await;
    let entry = entry_of(&alice, t).await;
    alice
        .write_system(a, types::GRANTED, content(t, entry))
        .await
        .unwrap();
    assert!(!is_valid(&status(&carol, t, admission).await));
    // Carol is handed A's log alone.
    carry(&alice, &carol, a).await;
    carry(&alice, &carol, a).await;
    assert!(
        is_valid(&status(&carol, t, admission).await),
        "Carol holds Alice's admission of Zed"
    );
    assert_eq!(
        carol
            .read(&t, |r| r.level_of(&zed.device_id()))
            .await
            .unwrap(),
        Some(Level::Write)
    );
}

/// What a member holds of T besides its events: the body keys stored for
/// it, and its stubs.
async fn besides_events(device: &Engine, t: EventId) -> (usize, Vec<EventId>) {
    let state = device.lock().await;
    let keys = state
        .vault
        .scan(&t.0, Table::Key)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|(item, _)| item.first() == Some(&KeyKind::BodyKey.code()))
        .count();
    let replica = state.replicas.get(&t).expect("a replica");
    let log = replica.log().expect("a log");
    let stubs = log
        .canonical()
        .into_iter()
        .filter(|id| log.stub(*id).is_some())
        .collect();
    (keys, stubs)
}

#[tokio::test]
async fn a_member_takes_nothing_but_events_from_a_copy() {
    let (alice, carol, _zed, t, a, admission) = a_member_and_a_change().await;
    let note = alice.new_document().unwrap();
    assert!(write(&alice, t, &note, "team. ").await);
    let more = grant(&alice, &Kept::new(&clock(), 74).await.engine, t).await;
    let entry = entry_of(&alice, t).await;
    assert!(!entry.stubs.is_empty() && !entry.body_keys.is_empty());
    let before = besides_events(&carol, t).await;
    alice
        .write_system(a, types::GRANTED, content(t, entry))
        .await
        .unwrap();
    carry(&alice, &carol, a).await;
    carry(&alice, &carol, a).await;
    assert!(is_valid(&status(&carol, t, admission).await));
    assert_eq!(
        besides_events(&carol, t).await,
        before,
        "neither Carol's stored body keys nor her stubs change"
    );
    // The roster event whose parent is a unit of T waits for that unit.
    assert!(!is_valid(&status(&carol, t, more).await));
}

#[tokio::test]
async fn a_copy_for_a_space_the_roster_does_not_name_is_ignored() {
    let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    // A space of Alice's alone, which A does not grant.
    let other = scene.alice.create_space().await.unwrap();
    let entry = entry_of(&scene.alice, other).await;
    scene
        .alice
        .write_system(scene.a, types::GRANTED, content(other, entry))
        .await
        .unwrap();
    scene.exchange().await;
    assert!(
        !scene.erin().spaces().await.contains(&other),
        "no replica is made"
    );
    assert!(scene.erin().read(&other, |_| ()).await.is_err());
}

#[tokio::test]
async fn no_copy_is_taken_under_a_welcome_check() {
    let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    scene.erin().check_followed(scene.a).await;
    scene.copy(|_| {}).await;
    assert!(
        scene.erin().read(&scene.t, |_| ()).await.is_err(),
        "nothing is taken while A is followed for a check"
    );
    assert!(!is_valid(&scene.verdict().await));
    scene.erin().lock().await.checking.remove(&scene.a);
    // The next change to A settles it.
    assert!(write(&scene.alice, scene.a, &scene.doc, "next. ").await);
    scene.exchange().await;
    assert!(
        is_valid(&status(scene.erin(), scene.t, scene.removal).await),
        "taken once the check ended"
    );
    assert!(is_valid(&scene.verdict().await));
}

/// The length of a scheme-2 signature, and of its Ed25519 half, which
/// comes first (crypto.md, "Signature schemes").
const SIGNATURE: usize = 3_373;
const ED25519_HALF: usize = 64;

#[tokio::test]
async fn an_event_that_fails_its_checks_is_dropped_from_a_copy_alone() {
    // The removal's signature broken, in either half: the events before it
    // are taken, it and what needs it are not, and a copy that carries it
    // whole turns the answer.
    for (case, at_byte) in [("Ed25519", 1), ("ML-DSA-65", ED25519_HALF + 1)] {
        let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
        let entry = entry_of(&scene.alice, scene.t).await;
        let at = entry
            .events
            .iter()
            .position(|signed| frasil_events::decode(signed).unwrap().id() == scene.removal)
            .expect("the removal is carried");
        let mut broken = entry.clone();
        let len = broken.events[at].len();
        broken.events[at][len - SIGNATURE + at_byte] ^= 1;
        scene
            .alice
            .write_system(scene.a, types::GRANTED, content(scene.t, broken))
            .await
            .unwrap();
        scene.exchange().await;
        assert!(
            !is_valid(&status(scene.erin(), scene.t, scene.removal).await),
            "{case}: the broken event is not taken as valid"
        );
        let held: BTreeSet<EventId> = signed_of(scene.erin(), scene.t)
            .await
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        for signed in &entry.events[..at] {
            let id = frasil_events::decode(signed).unwrap().id();
            assert!(
                held.contains(&id) && is_valid(&status(scene.erin(), scene.t, id).await),
                "{case}: every event before it is taken"
            );
        }
        scene.copy(|_| {}).await;
        assert!(
            is_valid(&status(scene.erin(), scene.t, scene.removal).await),
            "{case}: a copy that carries it whole is taken"
        );
        assert!(
            is_valid(&scene.verdict().await),
            "{case}: a copy that carries it whole turns the answer"
        );
    }
}

#[tokio::test]
async fn an_event_whose_half_fails_gives_way_to_its_signed_copy() {
    // Carol administers T. Erin, in A alone, holds none of her keys until a
    // copy brings T's roster: the first copy carries Carol's grant of Zed
    // with its ML-DSA-65 half forged, a later one carries it whole.
    let clock = clock();
    let alice = Kept::new(&clock, 81).await.engine;
    let carol = Kept::new(&clock, 82).await.engine;
    let erin = Kept::new(&clock, 83).await.engine;
    let zed = Kept::new(&clock, 84).await.engine;
    let t = alice.create_space().await.unwrap();
    let a = alice.create_space().await.unwrap();
    alice
        .grant_administrator(
            t,
            carol.public_keys().clone(),
            10,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice.grant_space(a, t, Level::Write).await.unwrap();
    grant(&alice, &erin, a).await;
    carry(&alice, &carol, t).await;
    let admission = grant(&carol, &zed, t).await;
    carry(&carol, &alice, t).await;
    carry(&alice, &erin, a).await;
    let entry = entry_of(&alice, t).await;
    let at = entry
        .events
        .iter()
        .position(|signed| frasil_events::decode(signed).unwrap().id() == admission)
        .expect("the admission is carried");
    let mut forged = entry.clone();
    let len = forged.events[at].len();
    forged.events[at][len - SIGNATURE + ED25519_HALF + 1] ^= 1;
    alice
        .write_system(a, types::GRANTED, content(t, forged))
        .await
        .unwrap();
    carry(&alice, &erin, a).await;
    assert!(
        !is_valid(&status(&erin, t, admission).await),
        "the forged copy is not valid"
    );
    assert_eq!(
        erin.read(&t, |r| r.level_of(&zed.device_id()))
            .await
            .unwrap(),
        None
    );
    alice
        .write_system(a, types::GRANTED, content(t, entry))
        .await
        .unwrap();
    carry(&alice, &erin, a).await;
    assert!(
        is_valid(&status(&erin, t, admission).await),
        "the copy Carol signed takes its place"
    );
    assert_eq!(
        erin.read(&t, |r| r.level_of(&zed.device_id()))
            .await
            .unwrap(),
        Some(Level::Write)
    );
}

#[tokio::test]
async fn an_event_whose_half_fails_gives_way_to_a_copy_that_brings_its_authors_keys() {
    // As above, but the forged copy leaves out the body key of the event
    // that names Carol, so Erin holds none of Carol's keys when the copy
    // Carol signed arrives with that body key: the forged half fails only
    // once that copy is taken, and gives way then.
    let clock = clock();
    let alice = Kept::new(&clock, 81).await.engine;
    let carol = Kept::new(&clock, 82).await.engine;
    let erin = Kept::new(&clock, 83).await.engine;
    let zed = Kept::new(&clock, 84).await.engine;
    let t = alice.create_space().await.unwrap();
    let a = alice.create_space().await.unwrap();
    let named = alice
        .grant_administrator(
            t,
            carol.public_keys().clone(),
            10,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice.grant_space(a, t, Level::Write).await.unwrap();
    grant(&alice, &erin, a).await;
    carry(&alice, &carol, t).await;
    let admission = grant(&carol, &zed, t).await;
    carry(&carol, &alice, t).await;
    carry(&alice, &erin, a).await;
    let entry = entry_of(&alice, t).await;
    let at = entry
        .events
        .iter()
        .position(|signed| frasil_events::decode(signed).unwrap().id() == admission)
        .expect("the admission is carried");
    let mut forged = entry.clone();
    let len = forged.events[at].len();
    forged.events[at][len - SIGNATURE + ED25519_HALF + 1] ^= 1;
    forged.body_keys.retain(|(id, _)| *id != named);
    alice
        .write_system(a, types::GRANTED, content(t, forged))
        .await
        .unwrap();
    carry(&alice, &erin, a).await;
    assert_eq!(
        class_of(&status(&erin, t, admission).await),
        Some("NoHybridKey"),
        "Erin holds none of Carol's keys"
    );
    alice
        .write_system(a, types::GRANTED, content(t, entry))
        .await
        .unwrap();
    carry(&alice, &erin, a).await;
    assert!(
        is_valid(&status(&erin, t, admission).await),
        "the copy Carol signed takes its place"
    );
    assert_eq!(
        erin.read(&t, |r| r.level_of(&zed.device_id()))
            .await
            .unwrap(),
        Some(Level::Write)
    );
}

#[tokio::test]
async fn an_event_of_another_log_is_dropped_from_a_copy() {
    let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    let third = scene.alice.create_space().await.unwrap();
    let note = scene.alice.new_document().unwrap();
    assert!(write(&scene.alice, third, &note, "third. ").await);
    let foreign: Vec<(EventId, Vec<u8>)> = signed_of(&scene.alice, third)
        .await
        .into_iter()
        .chain(signed_of(&scene.alice, scene.a).await)
        .collect();
    let held_a = signed_of(scene.erin(), scene.a).await.len();
    scene
        .copy(|entry| {
            entry
                .events
                .extend(foreign.iter().map(|(_, signed)| signed.clone()));
        })
        .await;
    assert!(
        scene.erin().read(&third, |_| ()).await.is_err(),
        "no replica of the third space"
    );
    let held_t: BTreeSet<EventId> = signed_of(scene.erin(), scene.t)
        .await
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert!(
        foreign.iter().all(|(id, _)| !held_t.contains(id)),
        "no event of another log is placed in T"
    );
    assert!(is_valid(&scene.verdict().await), "T's own events are taken");
    // A's own events in the copy place nothing in A beyond what A's sync
    // brought: the copy's unit, written after them, is all that is new.
    assert_eq!(signed_of(scene.erin(), scene.a).await.len(), held_a + 1);
}

#[tokio::test]
async fn a_copy_is_taken_again_after_a_restart_and_changes_nothing() {
    let mut scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    scene.copy(|_| {}).await;
    let seen = |erin: Engine, t: EventId, a: EventId, response: EventId| async move {
        let roster = erin
            .read(&t, |r| {
                let mut levels: Vec<_> = r
                    .roster()
                    .members_in()
                    .map(|(member, entry)| (format!("{member:?}"), format!("{entry:?}")))
                    .collect();
                levels.sort();
                levels
            })
            .await
            .unwrap();
        let keys = erin
            .lock()
            .await
            .vault
            .scan(&t.0, Table::Key)
            .await
            .unwrap()
            .len();
        let events = signed_of(&erin, t).await;
        let ids: BTreeSet<EventId> = events.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids.len(), events.len(), "no event is stored twice");
        let verdicts = (status(&erin, a, response).await, status(&erin, t, t).await);
        (roster, keys, ids, format!("{verdicts:?}"))
    };
    let before = seen(scene.erin().clone(), scene.t, scene.a, scene.response).await;
    assert!(before.1 > 0, "body keys are stored");
    scene.erin.reopen().await;
    let reopened = seen(scene.erin().clone(), scene.t, scene.a, scene.response).await;
    assert_eq!(reopened, before, "as before, from the store alone");
    // Nothing is taken as the device opens: the copy is read again at the
    // first refresh after it that resolves A in full, as a space event of A
    // makes it do.
    {
        let state = scene.erin().lock().await;
        assert!(state.copies.is_empty());
        assert!(state.replicas[&scene.a].copies_handed().is_empty());
    }
    let newcomer = Kept::new(&scene.clock, 88).await.engine;
    grant(&scene.alice, &newcomer, scene.a).await;
    scene.exchange().await;
    assert_eq!(
        scene.erin().lock().await.replicas[&scene.a]
            .copies_handed()
            .len(),
        1,
        "the copy is taken again"
    );
    let again = seen(scene.erin().clone(), scene.t, scene.a, scene.response).await;
    assert_eq!(again, before, "which changes nothing");
}

#[tokio::test]
async fn an_event_whose_parent_is_a_unit_waits_without_its_stub() {
    let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    scene.copy(|_| {}).await;
    assert!(is_valid(&scene.verdict().await));
    // T gains a unit, then a roster event that cites it.
    let note = scene.alice.new_document().unwrap();
    assert!(write(&scene.alice, scene.t, &note, "team. ").await);
    let zed = Kept::new(&scene.clock, 75).await.engine;
    let admission = grant(&scene.alice, &zed, scene.t).await;
    scene.exchange().await;
    let unit = scene.copy(|_| {}).await;
    assert!(is_valid(&status(scene.erin(), scene.a, unit).await));
    assert!(
        status(scene.erin(), scene.t, admission).await.is_none()
            || !is_valid(&status(scene.erin(), scene.t, admission).await),
        "the roster event is not placed"
    );
    assert_eq!(
        scene
            .erin()
            .read(&scene.t, |r| r.level_of(&zed.device_id()))
            .await
            .unwrap(),
        None,
        "the device it admits has no level in T at Erin"
    );
}

#[tokio::test]
async fn a_device_outside_a_granted_space_computes_what_a_member_computes() {
    let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    scene.copy(|_| {}).await;
    let devices = [
        scene.alice.device_id(),
        scene.carol.device_id(),
        scene.gone.device_id(),
        scene.erin().device_id(),
    ];
    let levels = |device: Engine| async move {
        device
            .read(&scene.t, |r| {
                devices.iter().map(|d| r.level_of(d)).collect::<Vec<_>>()
            })
            .await
            .unwrap()
    };
    assert_eq!(
        levels(scene.erin().clone()).await,
        levels(scene.alice.clone()).await,
        "T's effective members"
    );
    let principals = |device: Engine| async move {
        device
            .read(&scene.a, |r| {
                r.principals()
                    .iter()
                    .map(|(space, rotation, _, level)| (*space, *rotation, *level))
                    .collect::<Vec<_>>()
            })
            .await
            .unwrap()
    };
    let at_erin = principals(scene.erin().clone()).await;
    assert!(!at_erin.is_empty(), "a principal of T is in force at Erin");
    assert_eq!(at_erin, principals(scene.alice.clone()).await);
    let owed = |device: Engine| async move {
        let state = device.lock().await;
        format!("{:?}", device.owed(&state, &scene.a))
    };
    assert_eq!(
        owed(scene.erin().clone()).await,
        owed(scene.alice.clone()).await,
        "what A owes"
    );
}

#[tokio::test]
async fn a_copy_with_a_body_key_missing_keeps_the_principal_out_of_force() {
    let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    let removal = scene.removal;
    scene
        .copy(|entry| entry.body_keys.retain(|(id, _)| *id != removal))
        .await;
    assert!(
        is_valid(&scene.verdict().await),
        "the answer is valid at Erin"
    );
    let principals = scene
        .erin()
        .read(&scene.a, |r| r.principals().len())
        .await
        .unwrap();
    assert_eq!(principals, 0, "no principal of T is in force at Erin");
}

/// How many times Erin judged T against the other logs once a scene's
/// answer is followed by `copies` copies of T, all handed in one sync.
async fn judged_for(copies: usize) -> (usize, bool) {
    let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    let entry = entry_of(&scene.alice, scene.t).await;
    for _ in 0..copies {
        scene
            .alice
            .write_system(scene.a, types::GRANTED, content(scene.t, entry.clone()))
            .await
            .unwrap();
    }
    carry(&scene.alice, scene.erin(), scene.a).await;
    let judged = scene
        .erin()
        .read(&scene.t, crate::replica::Replica::judged)
        .await
        .unwrap();
    // Each copy was handed once, and none waits to be taken.
    let state = scene.erin().lock().await;
    let handed = state.replicas[&scene.a].copies_handed().len();
    assert_eq!(handed, copies, "each copy is handed once");
    assert!(state.copies.is_empty(), "every copy read is taken");
    drop(state);
    (judged, is_valid(&scene.verdict().await))
}

#[tokio::test]
async fn copies_of_one_pass_are_taken_with_one_settle() {
    let (one, valid) = judged_for(1).await;
    assert!(valid);
    let (six, valid) = judged_for(6).await;
    assert!(valid);
    assert_eq!(six, one, "T is judged as often for six copies as for one");
}

/// A chain of `count` anchors of `log` by a signer T never named, the
/// first resting on a parent no one holds.
fn strangers_anchors(log: EventId, count: u64) -> Vec<Vec<u8>> {
    let signer = frasil_crypto::schemes::Signer::from_seeds(&[91; 32], &[92; 32], None);
    let missing = EventId([93; 32]);
    let mut prev = None;
    let mut out = Vec::new();
    for seq in 1..=count {
        let signed = frasil_events::envelope::Envelope {
            kind: kind::ANCHOR,
            log: Some(log),
            ed: *signer.identity_key(),
            kc: *signer.kc(),
            seq,
            prev,
            parents: vec![prev.unwrap_or(missing)],
            cuts: Vec::new(),
            body: Vec::new(),
            scheme: frasil_crypto::schemes::Scheme::Hybrid,
        }
        .sign(&signer);
        prev = Some(frasil_events::decode(&signed).unwrap().id());
        out.push(signed);
    }
    out
}

#[tokio::test]
async fn a_strangers_events_in_a_copy_are_bounded_as_from_a_peer() {
    let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    let limit = crate::replica::MAX_PENDING_PER_AUTHOR;
    let chain = strangers_anchors(scene.t, limit as u64 + 16);
    // In several copies, each within the size of a unit.
    let first = chain.len() / 5 + 1;
    scene
        .copy(|entry| entry.events.extend(chain[..first].iter().cloned()))
        .await;
    for part in chain[first..].chunks(first) {
        let entry = CopyEntry {
            events: part.to_vec(),
            ..CopyEntry::default()
        };
        scene
            .alice
            .write_system(scene.a, types::GRANTED, content(scene.t, entry))
            .await
            .unwrap();
    }
    scene.exchange().await;
    assert!(is_valid(&scene.verdict().await), "T's own events are taken");
    let state = scene.erin().lock().await;
    let log = state.replicas[&scene.t].log().expect("a log");
    assert_eq!(
        log.pending_count(),
        limit,
        "the events that wait are within the limit for one author"
    );
    let held: BTreeSet<[u8; 32]> = state
        .vault
        .scan(&scene.t.0, Table::Event)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|(item, _)| <[u8; 32]>::try_from(item.as_slice()).ok())
        .collect();
    drop(state);
    let chain_ids: Vec<EventId> = chain
        .iter()
        .map(|signed| frasil_events::decode(signed).unwrap().id())
        .collect();
    assert!(
        chain_ids.iter().all(|id| !held.contains(&id.0)),
        "nothing of a stranger's is kept at rest"
    );
}

#[tokio::test]
async fn a_copy_over_its_bounds_is_refused_whole() {
    let scene = Scene::new(Holds::A, Admitted::After, Signer::Alice).await;
    let entry = entry_of(&scene.alice, scene.t).await;
    // More events than a copy may carry, its own whole among them: no
    // writer makes such a copy, and a reader refuses its content whole,
    // before it decodes any event.
    let mut events: Vec<frasil_base::cbor::Value> = entry
        .events
        .iter()
        .map(|signed| frasil_base::cbor::Value::from(signed.as_slice()))
        .collect();
    while events.len() <= 4_096 {
        events.push(frasil_base::cbor::Value::from([0u8].as_slice()));
    }
    let events = frasil_base::cbor::Value::Array(events);
    let entry_bytes =
        frasil_base::cbor::Value::Map(frasil_base::cbor::Map::from([(1, events)])).encode();
    let content = frasil_base::cbor::Value::Map(frasil_base::cbor::Map::from([
        (1, frasil_base::cbor::Value::from(scene.t.0)),
        (2, frasil_base::cbor::Value::from(entry_bytes.as_slice())),
    ]))
    .encode();
    let unit = scene
        .alice
        .write_system(scene.a, types::GRANTED, content)
        .await
        .unwrap();
    scene.exchange().await;
    assert!(
        scene.erin().read(&scene.t, |_| ()).await.is_err(),
        "nothing is taken"
    );
    assert!(!is_valid(&scene.verdict().await));
    // Its unit stays as it would without a copy: waiting with the answer
    // at Erin, valid at Alice with its content refused.
    assert!(is_valid(&status(&scene.alice, scene.a, unit).await));
    assert!(matches!(
        scene.alice.read(&scene.a, |r| r.content_outcome(&unit)).await.unwrap(),
        Some(crate::advanced::ContentOutcome::Refused(class)) if class == "Malformed"
    ));
}

#[tokio::test]
async fn a_copy_that_carries_a_checkpoint_of_the_granted_space_is_taken_as_events() {
    let clock = clock();
    let alice = Kept::new(&clock, 85).await.engine;
    let erin = Kept::new(&clock, 86).await.engine;
    let zed = Kept::new(&clock, 87).await.engine;
    let t = alice.create_space().await.unwrap();
    let a = alice.create_space().await.unwrap();
    alice.grant_space(a, t, Level::Write).await.unwrap();
    grant(&alice, &erin, a).await;
    let checkpoint = alice.propose_checkpoint(t).await.unwrap();
    alice.acknowledge_checkpoint(t).await.unwrap();
    assert!(
        alice
            .checkpoint_status(&t)
            .await
            .unwrap()
            .in_effect
            .is_some()
    );
    let after = grant(&alice, &zed, t).await;
    // A answers the checkpoint before anything more is written there.
    for _ in 0..600 {
        if alice.maintain(a).await.unwrap() != Maintained::default() {
            break;
        }
        clock.advance(1);
    }
    let entry = entry_of(&alice, t).await;
    alice
        .write_system(a, types::GRANTED, content(t, entry))
        .await
        .unwrap();
    carry(&alice, &erin, a).await;
    carry(&alice, &erin, a).await;
    // The replica holds the checkpoint as one it cannot open, and what
    // follows it as held: nothing of it is in effect there.
    assert_eq!(
        class_of(&status(&erin, t, checkpoint).await),
        Some("Sealed")
    );
    assert_eq!(class_of(&status(&erin, t, after).await), Some("Pending"));
    assert_eq!(
        erin.read(&t, |r| r.level_of(&zed.device_id()))
            .await
            .unwrap(),
        None
    );
    assert!(
        erin.checkpoint_status(&t)
            .await
            .unwrap()
            .in_effect
            .is_none()
    );
}
