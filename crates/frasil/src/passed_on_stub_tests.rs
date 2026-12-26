//! A space snapshot made by a device that itself started from one
//! (units.md, 3.10 The space snapshot, "Stubs of the sender's own base"): a
//! parent the sender holds only as a stub of the space's base is carried
//! in the space's stubs as the sender holds it, so that its newcomer
//! stands where one that started from the first sender's snapshot at the
//! same point stands. A stub that something the sender later held
//! contradicted is not passed on. A sender that holds every unit in full
//! carries the stubs it always did, in the space's stubs and in a carried
//! log's entry.

use crate::advanced::{AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use crate::snapshots::NewcomerSnapshot;
use frasil_events::{EventId, kind};
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::snapshot::SpaceSnapshot;
use frasil_units::stream::Opening;
use std::collections::BTreeSet;
use std::sync::Arc;

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_000, Some(1_800_000_000)))
}

/// A device of its own store, which it opens again with [`Kept::reopen`].
struct Kept {
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
    device: Engine,
}

impl Kept {
    async fn new(key: u8, clock: &Arc<ManualClock>) -> Self {
        let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
        let (device, sealed) = Engine::create(
            platform.clone(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("a device");
        device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        Self {
            platform,
            sealed: sealed.to_vec(),
            key,
            device,
        }
    }

    /// The device stops, and opens again from its store.
    async fn reopen(self) -> Self {
        let Self {
            platform,
            sealed,
            key,
            device,
        } = self;
        drop(device);
        let device = Engine::open(
            platform.clone(),
            &sealed,
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("the device opens again");
        device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        Self {
            platform,
            sealed,
            key,
            device,
        }
    }
}

async fn device(key: u8, clock: &Arc<ManualClock>) -> Engine {
    Kept::new(key, clock).await.device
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

async fn admin(by: &Engine, to: &Engine, space: EventId, history: HistoryMode) -> EventId {
    by.grant_administrator(space, to.public_keys().clone(), 10, history, Via::Code)
        .await
        .expect("an administrator's grant")
}

/// `by` admits `to` from now on, as an administrator with `administers`.
async fn admit(by: &Engine, to: &Engine, space: EventId, administers: bool) -> EventId {
    if administers {
        admin(by, to, space, HistoryMode::FromNowOn).await
    } else {
        grant(by, to, space, HistoryMode::FromNowOn).await
    }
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

/// What `from` holds of a space, events and objects, taken by `to`, but
/// the units `to` holds only as stubs of its base: a sync session sends
/// nothing from before a newcomer's base unasked, and such a unit, as it
/// arrives, is checked against its stub ([`reaches`]).
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let mut signed = Vec::new();
    for event in from.events(&space).await {
        let id = frasil_events::decode(&event).unwrap().id();
        let based = to
            .read(&space, |r| r.base_stubs(&id))
            .await
            .unwrap_or(false);
        if !based {
            signed.push(event);
        }
    }
    let _ = to.ingest(space, signed).await;
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &stored).await;
        }
    }
}

/// Every device of `devices` takes what each other one holds of `space`,
/// twice over.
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

/// `unit`, which `from` holds, reaches `device`, which holds it as a stub
/// of its base, and is checked against the stub as it arrives (units.md,
/// 3.9 "A base", "Provisional").
async fn reaches(from: &Engine, device: &Engine, space: EventId, unit: EventId) {
    let signed = from
        .read(&space, |r| r.log().unwrap().event(unit).unwrap().signed())
        .await
        .unwrap();
    let got = device.ingest(space, vec![signed]).await.unwrap();
    assert!(got.placed.is_empty() && got.refused.is_empty());
}

/// The snapshot `from` makes for `admitting`; with `lie`, its stub of
/// `told` is changed by it, and the snapshot signed again by `from`.
async fn snapshot(
    from: &Engine,
    space: EventId,
    admitting: EventId,
    lie: Option<(EventId, Lie)>,
) -> NewcomerSnapshot {
    let made = from
        .newcomer_snapshot(&space, admitting)
        .await
        .expect("a snapshot");
    let Some((told, lie)) = lie else {
        return made;
    };
    let mut snapshot = read(&made.signed, space);
    let stub = snapshot
        .stubs
        .iter_mut()
        .find(|stub| stub.id == told)
        .expect("a stub of the unit");
    lie(stub);
    NewcomerSnapshot {
        signed: snapshot.sign(from.signer()).expect("signed"),
        objects: made.objects,
    }
}

/// What a lying sender changes in a stub.
type Lie = fn(&mut frasil_units::Stub);

/// `to` starts from the snapshot `from` makes for `admitting`, with `lie`
/// told, and takes what `from` holds. Returns the snapshot as it reads.
async fn start_telling(
    from: &Engine,
    to: &Engine,
    space: EventId,
    admitting: EventId,
    lie: Option<(EventId, Lie)>,
) -> SpaceSnapshot {
    let snapshot = snapshot(from, space, admitting, lie).await;
    to.follow(space).await;
    to.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .expect("the snapshot is taken");
    carry(from, to, space).await;
    read(&snapshot.signed, space)
}

async fn start(from: &Engine, to: &Engine, space: EventId, admitting: EventId) -> SpaceSnapshot {
    start_telling(from, to, space, admitting, None).await
}

fn read(signed: &[u8], space: EventId) -> SpaceSnapshot {
    SpaceSnapshot::read(signed, &space, &())
        .expect("a snapshot")
        .into_unverified()
}

/// Where `device` stands in `space`: its level, how many events it holds
/// pending, and what it reads of `doc`.
async fn standing(
    device: &Engine,
    space: EventId,
    doc: &Opening,
) -> (Option<Level>, usize, Result<String, String>) {
    let (level, pending) = device
        .read(&space, |r| {
            (
                r.level_of(&device.device_id()),
                r.log().map_or(0, frasil_events::Log::pending_count),
            )
        })
        .await
        .unwrap();
    let text = device
        .document(&space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .map_err(|e| e.to_string());
    (level, pending, text)
}

/// Whether `device` holds `id` in `space` as a confirmed stub of its base,
/// not in full, and whether it reported that stub as contradicted.
async fn based_on(device: &Engine, space: EventId, id: EventId) -> (bool, bool) {
    device
        .read(&space, |r| {
            let log = r.log().expect("the log");
            (
                r.base_stubs(&id) && log.is_stub_confirmed(id) && !log.contains(id),
                r.contradicted_base().contains(&id),
            )
        })
        .await
        .unwrap()
}

/// The parents of `id` in `space` at `device`.
async fn parents(device: &Engine, space: EventId, id: EventId) -> Vec<EventId> {
    device
        .read(&space, |r| {
            r.log().unwrap().event(id).unwrap().parents().to_vec()
        })
        .await
        .unwrap()
}

fn stub_of(snapshot: &SpaceSnapshot, id: EventId) -> Option<frasil_units::Stub> {
    snapshot.stubs.iter().find(|stub| stub.id == id).copied()
}

/// Alice writes a unit and admits Frank with history, whose grant names
/// it; she admits Dana, an administrator, from now on, and writes again.
/// With a lie, Alice's snapshots tell it of the unit's stub.
struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    frank: Engine,
    dana: Engine,
    space: EventId,
    note: Opening,
    one: EventId,
    lie: Option<(EventId, Lie)>,
    /// Alice's snapshot for Dana.
    to_dana: SpaceSnapshot,
}

impl Scene {
    async fn new() -> Self {
        Self::telling(None).await
    }

    async fn telling(lie: Option<Lie>) -> Self {
        let clock = clock();
        let alice = device(1, &clock).await;
        let frank = device(6, &clock).await;
        let dana = device(9, &clock).await;
        let space = alice.create_space().await.unwrap();
        let note = alice.new_document().unwrap();
        let one = write(&alice, space, &note, "one").await;
        let franks = grant(&alice, &frank, space, HistoryMode::WithHistory).await;
        exchange(space, &[&alice, &frank]).await;
        assert!(
            parents(&alice, space, franks).await.contains(&one),
            "Frank's grant names the unit"
        );
        let lie = lie.map(|lie| (one, lie));
        let admitting = admin(&alice, &dana, space, HistoryMode::FromNowOn).await;
        let to_dana = start_telling(&alice, &dana, space, admitting, lie).await;
        dana.enrol(&space).await.unwrap();
        exchange(space, &[&alice, &frank, &dana]).await;
        write(&alice, space, &note, " two").await;
        exchange(space, &[&alice, &frank, &dana]).await;
        assert_eq!(based_on(&dana, space, one).await, (true, false));
        Self {
            clock,
            alice,
            frank,
            dana,
            space,
            note,
            one,
            lie,
            to_dana,
        }
    }

    /// `by` admits `newcomer` from now on, and it starts from `by`'s
    /// snapshot; then Alice admits `control` from now on, at the same
    /// point, and it starts from hers, with the scene's lie. Each is an
    /// administrator with `administers`. Returns the two snapshots.
    async fn admit_both(
        &self,
        by: &Engine,
        newcomer: &Engine,
        control: &Engine,
        administers: bool,
        others: &[&Engine],
    ) -> (SpaceSnapshot, SpaceSnapshot) {
        let admitting = admit(by, newcomer, self.space, administers).await;
        let passed = start(by, newcomer, self.space, admitting).await;
        exchange(self.space, others).await;
        let admitting = admit(&self.alice, control, self.space, administers).await;
        let direct = start_telling(&self.alice, control, self.space, admitting, self.lie).await;
        exchange(self.space, others).await;
        if administers {
            newcomer.enrol(&self.space).await.unwrap();
            control.enrol(&self.space).await.unwrap();
            exchange(self.space, others).await;
        }
        (passed, direct)
    }
}

/// The smallest scene: Dana started from Alice's snapshot and holds Alice's
/// first unit as a stub of her base, which Frank's grant names. Bob, whom
/// Dana admits from now on, starts from her snapshot, which carries that
/// stub as Dana holds it: he places Frank's grant on it, writes and reads
/// as Carol does, who starts from Alice's snapshot at the same point,
/// before and after a restart.
#[tokio::test]
async fn a_newcomer_of_a_newcomer_holds_the_stubs_of_its_senders_base() {
    let scene = Scene::new().await;
    let space = scene.space;
    let mut bob = Kept::new(4, &scene.clock).await;
    let mut carol = Kept::new(5, &scene.clock).await;
    let (alice, frank, dana) = (&scene.alice, &scene.frank, &scene.dana);
    let (passed, direct) = scene
        .admit_both(
            dana,
            &bob.device,
            &carol.device,
            false,
            &[alice, frank, dana],
        )
        .await;
    let held = stub_of(&scene.to_dana, scene.one).expect("Alice's stub for Dana");
    assert_eq!(stub_of(&passed, scene.one), Some(held), "as Dana holds it");
    assert_eq!(stub_of(&direct, scene.one), Some(held));
    exchange(space, &[alice, frank, dana, &bob.device, &carol.device]).await;
    for _ in 0..2 {
        assert_eq!(based_on(&bob.device, space, scene.one).await, (true, false));
        let at_bob = standing(&bob.device, space, &scene.note).await;
        let at_carol = standing(&carol.device, space, &scene.note).await;
        assert_eq!(at_bob, (Some(Level::Write), 0, Ok("one two".to_owned())));
        assert_eq!(at_bob, at_carol);
        bob = bob.reopen().await;
        carol = carol.reopen().await;
    }
    write(alice, space, &scene.note, " three").await;
    let everyone = [alice, frank, dana, &bob.device, &carol.device];
    exchange(space, &everyone).await;
    write(&bob.device, space, &scene.note, " bob").await;
    exchange(space, &everyone).await;
    let read = Ok("one two three bob".to_owned());
    for device in everyone {
        assert_eq!(standing(device, space, &scene.note).await.2, read);
    }
}

/// Three deep: Dana admits Erin, an administrator, from now on, and Erin
/// admits Bob from now on. Erin holds Alice's unit only as the stub Dana
/// passed on, and passes it on in turn: Bob stands as Carol does, who
/// starts from Alice's snapshot at the same point, before and after a
/// restart.
#[tokio::test]
async fn a_stub_of_a_base_passes_on_down_a_chain() {
    let scene = Scene::new().await;
    let space = scene.space;
    let erin = device(10, &scene.clock).await;
    let (alice, frank, dana) = (&scene.alice, &scene.frank, &scene.dana);
    let admitting = admin(dana, &erin, space, HistoryMode::FromNowOn).await;
    start(dana, &erin, space, admitting).await;
    erin.enrol(&space).await.unwrap();
    exchange(space, &[alice, frank, dana, &erin]).await;
    assert_eq!(based_on(&erin, space, scene.one).await, (true, false));
    let mut bob = Kept::new(4, &scene.clock).await;
    let mut carol = Kept::new(5, &scene.clock).await;
    let (passed, direct) = scene
        .admit_both(
            &erin,
            &bob.device,
            &carol.device,
            false,
            &[alice, frank, dana, &erin],
        )
        .await;
    let held = stub_of(&scene.to_dana, scene.one).expect("Alice's stub for Dana");
    assert_eq!(stub_of(&passed, scene.one), Some(held));
    assert_eq!(stub_of(&direct, scene.one), Some(held));
    exchange(
        space,
        &[alice, frank, dana, &erin, &bob.device, &carol.device],
    )
    .await;
    for _ in 0..2 {
        assert_eq!(based_on(&bob.device, space, scene.one).await, (true, false));
        let at_bob = standing(&bob.device, space, &scene.note).await;
        assert_eq!(at_bob, (Some(Level::Write), 0, Ok("one two".to_owned())));
        assert_eq!(at_bob, standing(&carol.device, space, &scene.note).await);
        bob = bob.reopen().await;
        carol = carol.reopen().await;
    }
}

/// Alice tells Dana, and Carol, a false stub of her first unit: `lie`
/// changes its author or its `seq`. Dana, who does not hold the unit,
/// passes the stub on to Bob as she holds it; Bob stands as Carol does.
/// Once the unit reaches them, each reports the stub against the sender of
/// its own snapshot (units.md, 3.9 "A base", "Provisional"): Dana and Carol
/// against Alice, Bob against Dana; Alice and Frank, who hold the unit in
/// full, have no base to report. Each keeps its base, and Bob still stands
/// as Carol does, before and after a restart, after which the unit reaches
/// them again. A snapshot Dana makes once she holds the stub contradicted
/// carries no stub of the unit.
async fn a_false_stub_passed_on(lie: Lie) {
    let scene = Scene::telling(Some(lie)).await;
    let (space, one) = (scene.space, scene.one);
    let (alice, frank, dana) = (&scene.alice, &scene.frank, &scene.dana);
    let mut bob = Kept::new(4, &scene.clock).await;
    let mut carol = Kept::new(5, &scene.clock).await;
    let (passed, direct) = scene
        .admit_both(
            dana,
            &bob.device,
            &carol.device,
            false,
            &[alice, frank, dana],
        )
        .await;
    let told = stub_of(&scene.to_dana, one).expect("Alice's stub for Dana");
    assert_eq!(stub_of(&passed, one), Some(told), "as Dana holds it");
    assert_eq!(stub_of(&direct, one), Some(told));
    exchange(space, &[alice, frank, dana, &bob.device, &carol.device]).await;
    let before = standing(&bob.device, space, &scene.note).await;
    assert_eq!(before, (Some(Level::Write), 0, Ok("one two".to_owned())));
    assert_eq!(before, standing(&carol.device, space, &scene.note).await);
    for device in [dana, &bob.device, &carol.device] {
        assert_eq!(based_on(device, space, one).await, (true, false));
        reaches(alice, device, space, one).await;
        assert_eq!(based_on(device, space, one).await, (true, true));
    }
    for device in [alice, frank] {
        let reported = device
            .read(&space, |r| {
                r.contradicted_base().is_empty() && !r.has_base()
            })
            .await
            .unwrap();
        assert!(reported, "a replica without a base reports nothing");
    }
    for _ in 0..2 {
        let at_bob = standing(&bob.device, space, &scene.note).await;
        assert_eq!(at_bob, before);
        assert_eq!(at_bob, standing(&carol.device, space, &scene.note).await);
        bob = bob.reopen().await;
        carol = carol.reopen().await;
        for device in [&bob.device, &carol.device] {
            carry(alice, device, space).await;
            reaches(alice, device, space, one).await;
            assert_eq!(based_on(device, space, one).await, (true, true));
        }
    }
    // Dana passes on no stub she holds contradicted.
    let erin = device(10, &scene.clock).await;
    let admitting = grant(dana, &erin, space, HistoryMode::FromNowOn).await;
    let later = snapshot(dana, space, admitting, None).await;
    assert_eq!(stub_of(&read(&later.signed, space), one), None);
}

#[tokio::test]
async fn a_stub_with_a_false_seq_passed_on_is_reported_against_its_sender() {
    a_false_stub_passed_on(|stub| stub.seq += 10).await;
}

#[tokio::test]
async fn a_stub_with_a_false_author_passed_on_is_reported_against_its_sender() {
    a_false_stub_passed_on(|stub| stub.author = frasil_crypto::device::DeviceId([3; 32])).await;
}

/// A team and a project that grants it. Alice writes in the team and
/// admits Frank there with history, whose grant names her unit; Frank
/// follows the project.
struct Team {
    clock: Arc<ManualClock>,
    alice: Engine,
    team: EventId,
    project: EventId,
}

impl Team {
    async fn new() -> Self {
        let clock = clock();
        let alice = device(1, &clock).await;
        let frank = device(6, &clock).await;
        let team = alice.create_space().await.unwrap();
        let project = alice.create_space().await.unwrap();
        let note = alice.new_document().unwrap();
        let one = write(&alice, team, &note, "team").await;
        let franks = grant(&alice, &frank, team, HistoryMode::WithHistory).await;
        exchange(team, &[&alice, &frank]).await;
        assert!(
            parents(&alice, team, franks).await.contains(&one),
            "Frank's grant names the unit"
        );
        alice
            .grant_space(project, team, Level::Write)
            .await
            .unwrap();
        exchange(project, &[&alice, &frank]).await;
        Self {
            clock,
            alice,
            team,
            project,
        }
    }
}

/// The stubs a sender that holds every unit in full carries, by the rule
/// it always followed: of every unit an event it holds names as a parent,
/// and of every unit among `heads`, each as the sender holds it.
fn stubs_in_full<'a>(
    log: &frasil_events::Log,
    events: impl Iterator<Item = &'a frasil_events::Event>,
    heads: &[EventId],
) -> Vec<frasil_units::Stub> {
    let unit = |id: &EventId| {
        log.event(*id)
            .filter(|e| e.kind() == kind::UNIT)
            .and_then(|e| frasil_units::Unit::from_event(e.clone()).ok())
    };
    let mut ids: BTreeSet<EventId> = BTreeSet::new();
    for event in events {
        ids.extend(event.parents().iter().filter(|p| unit(p).is_some()));
    }
    ids.extend(heads.iter().filter(|h| unit(h).is_some()));
    ids.into_iter()
        .map(|id| {
            let event = log.event(id).unwrap();
            frasil_units::Stub {
                id,
                author: *event.author(),
                seq: event.seq(),
                height: log.height(id).unwrap(),
                kind: kind::UNIT,
                stream: unit(&id).map(|u| u.body.stream),
                cuts: frasil_events::Cuts::of(event),
            }
        })
        .collect()
}

/// A sender with no base, which holds every unit in full, carries exactly
/// the stubs it carried before stubs of a base were passed on: in the
/// space's stubs and in a carried log's entry.
#[tokio::test]
async fn a_sender_that_holds_every_unit_in_full_carries_the_same_stubs() {
    let scene = Team::new().await;
    let (alice, team, project) = (&scene.alice, scene.team, scene.project);
    let note = alice.new_document().unwrap();
    write(alice, project, &note, "one").await;
    write(alice, project, &note, " two").await;
    let erin = device(10, &scene.clock).await;
    let admitting = grant(alice, &erin, project, HistoryMode::FromNowOn).await;
    let made = read(
        &snapshot(alice, project, admitting, None).await.signed,
        project,
    );
    let (no_base, space_stubs) = alice
        .read(&project, |r| {
            let log = r.log().unwrap();
            (!r.has_base(), stubs_in_full(log, log.events(), &made.base))
        })
        .await
        .unwrap();
    assert!(no_base);
    assert!(!space_stubs.is_empty());
    assert_eq!(made.stubs, space_stubs);
    let entry = made
        .logs
        .iter()
        .find(|entry| entry.space == team)
        .expect("the team's entry");
    let events: Vec<frasil_events::Event> = entry
        .events
        .iter()
        .map(|signed| frasil_events::decode(signed).unwrap())
        .collect();
    let (no_base, log_stubs) = alice
        .read(&team, |r| {
            (
                !r.has_base(),
                stubs_in_full(r.log().unwrap(), events.iter(), &[]),
            )
        })
        .await
        .unwrap();
    assert!(no_base);
    assert!(!log_stubs.is_empty());
    assert_eq!(entry.stubs, log_stubs);
}

/// A sender that started from a checkpoint: Alice's snapshot for Dana
/// names the checkpoint in effect at its base, which rests on Alice's
/// first unit; Frank's grant after it names her second. Dana's snapshot
/// for Bob names the same checkpoint and carries the stubs of her base
/// that events she holds name; Bob stands as Carol does, who starts from
/// Alice's snapshot at the same point, before and after a restart.
#[tokio::test]
async fn a_sender_that_started_from_a_checkpoint_passes_on_its_base_stubs() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let frank = device(6, &clock).await;
    let dana = device(9, &clock).await;
    let space = alice.create_space().await.unwrap();
    let note = alice.new_document().unwrap();
    let one = write(&alice, space, &note, "one").await;
    let checkpoint = alice.propose_checkpoint(space).await.unwrap();
    assert!(parents(&alice, space, checkpoint).await.contains(&one));
    let two = write(&alice, space, &note, " two").await;
    let franks = grant(&alice, &frank, space, HistoryMode::WithHistory).await;
    exchange(space, &[&alice, &frank]).await;
    assert!(parents(&alice, space, franks).await.contains(&two));
    let admitting = admin(&alice, &dana, space, HistoryMode::FromNowOn).await;
    let to_dana = start(&alice, &dana, space, admitting).await;
    dana.enrol(&space).await.unwrap();
    exchange(space, &[&alice, &frank, &dana]).await;
    assert_eq!(
        to_dana.checkpoint.as_ref().map(|c| c.checkpoint),
        Some(checkpoint)
    );
    assert_eq!(based_on(&dana, space, two).await, (true, false));
    let mut bob = Kept::new(4, &clock).await;
    let mut carol = Kept::new(5, &clock).await;
    let admitting = grant(&dana, &bob.device, space, HistoryMode::FromNowOn).await;
    let passed = start(&dana, &bob.device, space, admitting).await;
    exchange(space, &[&alice, &frank, &dana]).await;
    let admitting = grant(&alice, &carol.device, space, HistoryMode::FromNowOn).await;
    let direct = start(&alice, &carol.device, space, admitting).await;
    assert_eq!(
        passed.checkpoint.as_ref().map(|c| c.checkpoint),
        Some(checkpoint)
    );
    for id in [one, two] {
        let held = stub_of(&to_dana, id);
        assert!(held.is_some());
        assert_eq!(stub_of(&passed, id), held, "as Dana holds it");
        assert_eq!(stub_of(&direct, id), held);
    }
    exchange(space, &[&alice, &frank, &dana, &bob.device, &carol.device]).await;
    for _ in 0..2 {
        let at_bob = standing(&bob.device, space, &note).await;
        assert_eq!(at_bob, (Some(Level::Write), 0, Ok("one two".to_owned())));
        assert_eq!(at_bob, standing(&carol.device, space, &note).await);
        bob = bob.reopen().await;
        carol = carol.reopen().await;
    }
}
