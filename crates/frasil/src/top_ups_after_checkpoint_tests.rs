//! A top-up owed when a checkpoint takes effect stays owed after it
//! (admission.md, 3.12 Top-ups, "After a checkpoint"): a writer that holds
//! the event hands its body key in a body-keys unit of the checkpoint's
//! world, once, and the member that lacked it opens the event and judges
//! what follows it again.
//!
//! Names: Alice administers the space, and is its only administrator.
//! Frank, and Gina where a scene has a second writer, are members "with
//! history" from the start. Bob is admitted "from now on" while Frank (and
//! Gina) write a unit that has not seen his admission, so the unit is in
//! his top-up set. Ida is then admitted "with history", so that Bob, who
//! cannot open the unit, derives the checkpoint's record without her
//! admission.

use crate::advanced::{Acknowledger, AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::collections::BTreeMap;
use std::sync::Arc;

/// A device that can be opened again.
struct Device {
    engine: Engine,
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

impl Device {
    async fn new(key: u8, clock: &Arc<ManualClock>) -> Self {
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

/// `by` admits `to` "from now on", and `to` adopts its snapshot.
async fn admit_from_now_on(by: &Engine, to: &Engine, space: EventId) -> EventId {
    let admitting = grant(by, to, space, HistoryMode::FromNowOn).await;
    let snapshot = by.newcomer_snapshot(&space, admitting).await.unwrap();
    to.follow(space).await;
    to.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(by, to, space).await;
    admitting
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

/// The document's text as `device` reads it, or `None`.
async fn text(device: &Engine, space: EventId, doc: &Opening) -> Option<String> {
    device
        .document(&space, &doc.stream())
        .await
        .ok()
        .map(|d| d.get_text("body").to_string())
}

/// `to` takes every event and object of `space` that `from` holds.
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

/// The class `device` gives the event, `"Valid"` for none.
async fn class(device: &Engine, space: EventId, id: EventId) -> &'static str {
    device
        .read(&space, |r| match r.status(&id) {
            Some(status) => status
                .class()
                .map_or("Valid", frasil_base::errors::Class::name),
            None => "absent",
        })
        .await
        .unwrap_or("no replica")
}

/// Whether `device` holds the event's body key.
async fn holds_key(device: &Engine, space: EventId, id: EventId) -> bool {
    device
        .read(&space, |r| r.body_key(&id).is_some())
        .await
        .unwrap_or(false)
}

/// The top-ups `device` finds owed.
async fn owed(device: &Engine, space: EventId) -> Vec<EventId> {
    device
        .read(&space, |r| r.top_ups().to_vec())
        .await
        .unwrap_or_default()
}

/// A checkpoint of Alice's takes effect among `members`.
async fn checkpoint(space: EventId, members: &[&Engine]) -> EventId {
    let alice = members[0];
    exchange(space, members).await;
    let checkpoint = alice.propose_checkpoint(space).await.expect("a checkpoint");
    let _ = alice.acknowledge_checkpoint(space).await;
    exchange(space, members).await;
    for member in &members[1..] {
        let _ = member.acknowledge_checkpoint(space).await;
    }
    exchange(space, members).await;
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert!(status.in_effect.is_some(), "the checkpoint is in effect");
    checkpoint
}

/// A peer acknowledges what the device has yet to send.
async fn acknowledged(device: &Engine, space: EventId) {
    let pending = device.outbox(&space).await;
    let _ = device
        .acknowledge(space, Acknowledger::Peer([1; 32]), &pending)
        .await;
}

/// The device is asked to forget what came before the checkpoint in
/// effect. How many events it dropped.
async fn forget(device: &Engine, space: EventId) -> usize {
    acknowledged(device, space).await;
    device
        .forget_before_checkpoint(space)
        .await
        .expect("asked to forget")
}

/// How a scene is set up.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// Frank writes a unit concurrent with Bob's admission.
    One,
    /// Frank and Gina each write one, in documents of their own.
    Two,
    /// Frank writes his unit after he saw Bob's admission: nothing is
    /// owed.
    AfterTheAdmission,
}

/// The members of a scene and what they wrote, up to the checkpoint.
struct Scene {
    clock: Arc<ManualClock>,
    alice: Device,
    frank: Device,
    gina: Device,
    bob: Device,
    team: EventId,
    /// The documents written, each with its writer's unit.
    units: Vec<(Opening, EventId)>,
    /// Ida's admission "with history", after the units.
    admitted: EventId,
    shape: Shape,
}

impl Scene {
    /// Everything up to the checkpoint, which the scene then takes.
    async fn new(shape: Shape) -> Self {
        Self::build(shape, false).await
    }

    /// As [`Self::new`], with a checkpoint in effect before Bob's
    /// admission: his break is in its world.
    async fn after_a_checkpoint(shape: Shape) -> Self {
        Self::build(shape, true).await
    }

    async fn build(shape: Shape, checkpoint_first: bool) -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let alice = Device::new(1, &clock).await;
        let frank = Device::new(6, &clock).await;
        let gina = Device::new(7, &clock).await;
        let bob = Device::new(4, &clock).await;
        let ida = Device::new(9, &clock).await;
        let (a, f, g) = (&alice.engine, &frank.engine, &gina.engine);
        let team = a.create_space().await.unwrap();
        let note = a.new_document().unwrap();
        let memo = a.new_document().unwrap();
        grant(a, f, team, HistoryMode::WithHistory).await;
        let mut writers = vec![a, f];
        if shape == Shape::Two {
            grant(a, g, team, HistoryMode::WithHistory).await;
            writers.push(g);
        }
        exchange(team, &writers).await;
        if checkpoint_first {
            write(a, team, &note, "alice ").await;
            checkpoint(team, &writers).await;
        }
        admit_from_now_on(a, &bob.engine, team).await;
        if shape == Shape::AfterTheAdmission {
            exchange(team, &writers).await;
        }
        // Frank, and Gina, have not seen Bob's admission, unless the
        // shape says so.
        let mut units = vec![(note.clone(), write(f, team, &note, "frank").await)];
        if shape == Shape::Two {
            units.push((memo.clone(), write(g, team, &memo, "gina").await));
        }
        exchange(team, &writers).await;
        let admitted = grant(a, &ida.engine, team, HistoryMode::WithHistory).await;
        exchange(team, &writers).await;
        Self {
            clock,
            alice,
            frank,
            gina,
            bob,
            team,
            units,
            admitted,
            shape,
        }
    }

    fn writers(&self) -> Vec<&Engine> {
        let mut writers = vec![&self.alice.engine, &self.frank.engine];
        if self.shape == Shape::Two {
            writers.push(&self.gina.engine);
        }
        writers
    }

    /// A checkpoint takes effect among the writers, and Bob takes it.
    async fn checkpoint(&self) -> EventId {
        let id = checkpoint(self.team, &self.writers()).await;
        self.to_bob().await;
        id
    }

    /// Bob takes what each writer holds.
    async fn to_bob(&self) {
        for _ in 0..2 {
            for writer in self.writers() {
                carry(writer, &self.bob.engine, self.team).await;
            }
        }
    }

    /// Rounds of upkeep: each writer in turn tops up and maintains after
    /// the rank delay, the others take what it wrote, and Bob takes it
    /// all. The body-keys units each writer wrote.
    async fn upkeep(&self, rounds: usize) -> Vec<usize> {
        let writers = self.writers();
        let mut written = vec![0; writers.len()];
        for _ in 0..rounds {
            self.clock.advance(120);
            for (i, writer) in writers.iter().enumerate() {
                written[i] += writer.top_up(self.team).await.unwrap().len();
                let _ = writer.maintain(self.team).await;
                exchange(self.team, &writers).await;
            }
            let _ = self.bob.engine.maintain(self.team).await;
            self.to_bob().await;
        }
        written
    }

    /// Bob cannot open the units, and refuses the checkpoint: he derives
    /// its record without Ida's admission.
    async fn assert_refused(&self, checkpoint: EventId) {
        let (bob, team) = (&self.bob.engine, self.team);
        for (_, unit) in &self.units {
            assert_eq!(class(bob, team, *unit).await, "Sealed");
        }
        assert_eq!(class(bob, team, self.admitted).await, "Pending");
        assert_eq!(class(bob, team, checkpoint).await, "BadCheckpoint");
    }

    /// Bob opens the units, judges Ida's admission and the checkpoints
    /// valid, and reads what Frank reads.
    async fn assert_mended(&self, checkpoints: &[EventId]) {
        let (bob, team) = (&self.bob.engine, self.team);
        for (doc, unit) in &self.units {
            assert_eq!(class(bob, team, *unit).await, "Valid");
            let franks = text(&self.frank.engine, team, doc).await;
            assert!(franks.is_some());
            assert_eq!(text(bob, team, doc).await, franks);
        }
        assert_eq!(class(bob, team, self.admitted).await, "Valid");
        for checkpoint in checkpoints {
            assert_eq!(class(bob, team, *checkpoint).await, "Valid");
        }
    }

    /// No writer finds a top-up owed.
    async fn assert_nothing_owed(&self) {
        for writer in self.writers() {
            assert_eq!(owed(writer, self.team).await, Vec::new());
        }
    }

    /// Bob writes, and the writers take it.
    async fn assert_bobs_writes_taken(&self) {
        let (doc, _) = &self.units[0];
        let bobs = write(&self.bob.engine, self.team, doc, " bob").await;
        let mut all = self.writers();
        all.push(&self.bob.engine);
        exchange(self.team, &all).await;
        for writer in self.writers() {
            assert_eq!(class(writer, self.team, bobs).await, "Valid");
            assert_eq!(
                text(writer, self.team, doc).await,
                text(&self.bob.engine, self.team, doc).await,
            );
        }
        let franks = text(&self.frank.engine, self.team, doc).await.unwrap();
        assert!(franks.ends_with(" bob"), "Frank reads {franks:?}");
    }
}

/// The smallest scene: the checkpoint takes effect before any writer was
/// due to hand Bob the unit's body key. A writer hands it after the
/// checkpoint, in one body-keys unit, and Bob then judges the unit, Ida's
/// admission and the checkpoint, reads, and writes what the others take.
#[tokio::test]
async fn a_top_up_owed_at_a_checkpoint_is_handed_after_it() {
    let scene = Scene::new(Shape::One).await;
    let checkpoint = scene.checkpoint().await;
    scene.assert_refused(checkpoint).await;
    let written = scene.upkeep(4).await;
    assert_eq!(written.iter().sum::<usize>(), 1, "one body-keys unit");
    scene.assert_mended(&[checkpoint]).await;
    scene.assert_nothing_owed().await;
    scene.assert_bobs_writes_taken().await;
}

/// The key is handed once: once a body-keys unit of the checkpoint's world
/// carries it, no writer finds it owed, however many rounds of upkeep run.
#[tokio::test]
async fn a_top_up_across_a_checkpoint_is_handed_once() {
    let scene = Scene::new(Shape::One).await;
    scene.checkpoint().await;
    let mut written = Vec::new();
    for _ in 0..8 {
        written.push(scene.upkeep(1).await.iter().sum::<usize>());
    }
    assert_eq!(written.iter().sum::<usize>(), 1, "rounds {written:?}");
    scene.assert_nothing_owed().await;
    for writer in scene.writers() {
        assert_eq!(writer.top_up(scene.team).await.unwrap(), Vec::new());
    }
}

/// Bob refused the checkpoint and went on refusing it, in rounds of his
/// own and after he opened again, while no writer handed the key; the
/// writers open again, as a device updated in place does, and hand it.
/// Bob judges everything again, running, and keeps it after he opens
/// again.
#[tokio::test]
async fn a_member_that_refused_the_checkpoint_is_mended() {
    let mut scene = Scene::new(Shape::One).await;
    let checkpoint = scene.checkpoint().await;
    for _ in 0..3 {
        let _ = scene.bob.engine.maintain(scene.team).await;
        scene.to_bob().await;
    }
    scene.assert_refused(checkpoint).await;
    scene.bob.reopen().await;
    scene.to_bob().await;
    scene.assert_refused(checkpoint).await;
    scene.alice.reopen().await;
    scene.frank.reopen().await;
    let written = scene.upkeep(4).await;
    assert_eq!(written.iter().sum::<usize>(), 1);
    scene.assert_mended(&[checkpoint]).await;
    scene.bob.reopen().await;
    scene.assert_mended(&[checkpoint]).await;
    scene.assert_bobs_writes_taken().await;
}

/// Frank and Gina each wrote a unit concurrent with Bob's admission: both
/// keys are handed after the checkpoint, and nothing more once both are
/// carried.
#[tokio::test]
async fn two_units_by_two_writers_are_handed_after_a_checkpoint() {
    let scene = Scene::new(Shape::Two).await;
    let checkpoint = scene.checkpoint().await;
    scene.assert_refused(checkpoint).await;
    let written: usize = scene.upkeep(4).await.iter().sum();
    assert!((1..=2).contains(&written), "{written} body-keys units");
    scene.assert_mended(&[checkpoint]).await;
    scene.assert_nothing_owed().await;
    assert_eq!(scene.upkeep(4).await.iter().sum::<usize>(), 0);
    scene.assert_bobs_writes_taken().await;
}

/// A writer that holds the unit's body key does not forget what came
/// before the checkpoint while the key is owed (roster.md, 3.15.6): asked
/// to forget, Frank drops nothing and still finds the top-up owed. Once
/// Alice handed the key, he forgets.
#[tokio::test]
async fn a_writer_that_holds_an_owed_key_forgets_after_it_is_handed() {
    let scene = Scene::new(Shape::One).await;
    let (frank, team) = (&scene.frank.engine, scene.team);
    let checkpoint = scene.checkpoint().await;
    assert_eq!(forget(frank, team).await, 0);
    assert_eq!(
        owed(frank, team).await.len(),
        owed(&scene.alice.engine, team).await.len()
    );
    assert!(!owed(frank, team).await.is_empty());
    let written = scene.upkeep(4).await;
    assert_eq!(written.iter().sum::<usize>(), 1);
    scene.assert_mended(&[checkpoint]).await;
    scene.assert_nothing_owed().await;
    assert!(forget(frank, team).await > 0);
    assert_eq!(owed(frank, team).await, Vec::new());
}

/// Under a policy that forgets, with upkeep as an application runs it,
/// each writer keeps the past until the key is handed, then forgets, and
/// Bob is mended.
#[tokio::test]
async fn writers_that_forget_by_policy_hand_the_key_first() {
    let scene = Scene::new(Shape::One).await;
    let team = scene.team;
    for writer in scene.writers() {
        writer.set_checkpoint_policy(CheckpointPolicy::MANUAL);
    }
    let checkpoint = scene.checkpoint().await;
    scene.assert_refused(checkpoint).await;
    for _ in 0..4 {
        scene.clock.advance(120);
        for writer in scene.writers() {
            acknowledged(writer, team).await;
            let _ = writer.maintain_all().await;
            exchange(team, &scene.writers()).await;
        }
        scene.to_bob().await;
    }
    scene.assert_mended(&[checkpoint]).await;
    scene.assert_nothing_owed().await;
    for writer in scene.writers() {
        let status = writer.checkpoint_status(&team).await.unwrap();
        assert!(status.forgot, "the writer forgot once the key was handed");
    }
    scene.assert_bobs_writes_taken().await;
}

/// A member below `write` hands no key, so it does not wait: it forgets
/// while the top-up is owed, and the writers hand the key.
#[tokio::test]
async fn a_reader_forgets_while_a_top_up_is_owed() {
    let scene = Scene::new(Shape::One).await;
    let team = scene.team;
    let reader = Device::new(8, &scene.clock).await;
    let admitting = scene
        .alice
        .engine
        .grant_device(
            team,
            reader.engine.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .expect("a grant");
    let mut all = scene.writers();
    all.push(&reader.engine);
    exchange(team, &all).await;
    let checkpoint = checkpoint(team, &all).await;
    scene.to_bob().await;
    assert_eq!(class(&reader.engine, team, admitting).await, "Valid");
    assert!(forget(&reader.engine, team).await > 0);
    assert_eq!(scene.upkeep(4).await.iter().sum::<usize>(), 1);
    scene.assert_mended(&[checkpoint]).await;
}

/// Frank saw Bob's admission before he wrote: his unit is sealed under a
/// state Bob holds, nothing is owed before the checkpoint or after it, and
/// Bob judges the checkpoint valid at once.
#[tokio::test]
async fn without_a_concurrent_unit_nothing_more_is_owed() {
    let scene = Scene::new(Shape::AfterTheAdmission).await;
    scene.assert_nothing_owed().await;
    let checkpoint = scene.checkpoint().await;
    scene.assert_nothing_owed().await;
    scene.assert_mended(&[checkpoint]).await;
    assert_eq!(scene.upkeep(4).await, vec![0, 0]);
    scene.assert_bobs_writes_taken().await;
}

/// Two checkpoints take effect before any writer hands the key: it is
/// owed from the first stretch, under both, and handed once.
#[tokio::test]
async fn a_top_up_owed_across_two_checkpoints_is_handed_once() {
    let scene = Scene::new(Shape::One).await;
    let first = scene.checkpoint().await;
    let second = scene.checkpoint().await;
    let written = scene.upkeep(4).await;
    assert_eq!(written.iter().sum::<usize>(), 1);
    scene.assert_mended(&[first, second]).await;
    scene.assert_nothing_owed().await;
    scene.assert_bobs_writes_taken().await;
}

/// Bob's admission and the unit come after a first checkpoint, in its
/// world, and a second one takes effect before any writer hands the key:
/// it is owed from that world, under the second, and handed once.
#[tokio::test]
async fn a_top_up_owed_in_a_checkpoints_world_is_handed_after_the_next() {
    let scene = Scene::after_a_checkpoint(Shape::One).await;
    let checkpoint = scene.checkpoint().await;
    scene.assert_refused(checkpoint).await;
    assert_eq!(scene.upkeep(4).await.iter().sum::<usize>(), 1);
    scene.assert_mended(&[checkpoint]).await;
    scene.assert_nothing_owed().await;
    scene.assert_bobs_writes_taken().await;
}

/// The key is handed after the first checkpoint, and a second one takes
/// effect over that body-keys unit: the unit, valid in the stretch
/// between the two, still counts, and nothing is owed again.
#[tokio::test]
async fn a_top_up_handed_before_a_later_checkpoint_is_owed_no_more() {
    let scene = Scene::new(Shape::One).await;
    let first = scene.checkpoint().await;
    assert_eq!(scene.upkeep(4).await.iter().sum::<usize>(), 1);
    scene.assert_mended(&[first]).await;
    let second = scene.checkpoint().await;
    scene.assert_nothing_owed().await;
    assert_eq!(scene.upkeep(4).await.iter().sum::<usize>(), 0);
    scene.assert_mended(&[first, second]).await;
}

/// Who holds a unit's body key, and how each device judges the unit,
/// after the same history with a checkpoint and without one.
///
/// Alice removes Rita, a member "with history", and Frank sees it; Alice
/// admits Bob "from now on", and Frank writes a unit that has not seen
/// that; Alice then admits Carl "from now on" and Ida "with history".
/// Then, in one history, a checkpoint takes effect; Alice admits Dan "from
/// now on"; and upkeep runs. Every device takes every event.
async fn holders(with_checkpoint: bool) -> BTreeMap<&'static str, (bool, &'static str)> {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = Device::new(1, &clock).await;
    let frank = Device::new(6, &clock).await;
    let rita = Device::new(5, &clock).await;
    let bob = Device::new(4, &clock).await;
    let carl = Device::new(3, &clock).await;
    let ida = Device::new(9, &clock).await;
    let dan = Device::new(2, &clock).await;
    let (a, f) = (&alice.engine, &frank.engine);
    let team = a.create_space().await.unwrap();
    let note = a.new_document().unwrap();
    write(a, team, &note, "a").await;
    grant(a, f, team, HistoryMode::WithHistory).await;
    grant(a, &rita.engine, team, HistoryMode::WithHistory).await;
    exchange(team, &[a, f, &rita.engine]).await;
    a.remove(team, MemberRef::device(rita.engine.device_id()))
        .await
        .unwrap();
    exchange(team, &[a, f]).await;
    admit_from_now_on(a, &bob.engine, team).await;
    let unit = write(f, team, &note, " frank").await;
    exchange(team, &[a, f]).await;
    admit_from_now_on(a, &carl.engine, team).await;
    grant(a, &ida.engine, team, HistoryMode::WithHistory).await;
    exchange(team, &[a, f]).await;
    if with_checkpoint {
        checkpoint(team, &[a, f]).await;
    }
    admit_from_now_on(a, &dan.engine, team).await;
    exchange(team, &[a, f]).await;
    let others = [
        ("bob", &bob.engine),
        ("carl", &carl.engine),
        ("ida", &ida.engine),
        ("dan", &dan.engine),
        ("rita", &rita.engine),
    ];
    let mut written = 0;
    for _ in 0..6 {
        clock.advance(120);
        for writer in [a, f] {
            written += writer.top_up(team).await.unwrap().len();
            let _ = writer.maintain(team).await;
            exchange(team, &[a, f]).await;
        }
        for (_, device) in others {
            for writer in [a, f] {
                carry(writer, device, team).await;
            }
        }
    }
    assert_eq!(written, 1, "one body-keys unit");
    let mut out = BTreeMap::new();
    for (name, device) in [("alice", a), ("frank", f)].into_iter().chain(others) {
        out.insert(
            name,
            (
                holds_key(device, team, unit).await,
                class(device, team, unit).await,
            ),
        );
    }
    out
}

/// The body key handed after a checkpoint reaches exactly the devices
/// that the same top-up reaches in the same history without the
/// checkpoint: the body-keys unit is sealed under the current state, so it
/// opens at the members inside, a removed member not among them.
#[tokio::test]
async fn a_top_up_after_a_checkpoint_reaches_whom_one_without_reaches() {
    let with = holders(true).await;
    let without = holders(false).await;
    assert_eq!(with, without);
    assert_eq!(with["bob"], (true, "Valid"), "{with:?}");
    assert!(!with["rita"].0, "{with:?}");
}
