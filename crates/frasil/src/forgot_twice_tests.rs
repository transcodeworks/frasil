//! A device that forgets what came before a checkpoint, and later forgets
//! again under a newer one, keeps the ID of every event it dropped and the
//! envelope of every checkpoint the newer one's cuts reach (roster.md,
//! 3.15.6 Forgetting, and starting from a checkpoint, "What must be
//! kept"): the units of the older past that it keeps stay placed on the
//! parents it dropped the first time, so that it reads them, and its next
//! unit follows its last (events.md, 3.11 Cuts).
//!
//! Names: Alice founds the space and keeps everything unless a test says
//! otherwise; Carol writes in it and forgets.

use crate::CheckpointPolicy;
use crate::advanced::{Acknowledger, AdapterRegistry, Engine, ManualClock, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::stream::Opening;
use std::collections::BTreeSet;
use std::sync::Arc;

mod proposes;

/// `to` takes the events of `space` that `from` holds, other than those it
/// forgot, and the objects it lacks: a device never asks for what it
/// forgot (roster.md, 3.15.6, "What a replica forgot").
async fn carry(from: &Engine, to: &Engine, forgot: &BTreeSet<EventId>, space: EventId) {
    to.follow(space).await;
    let events = from
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| {
            frasil_events::decode(signed).is_ok_and(|event| !forgot.contains(&event.id()))
        })
        .collect();
    let _ = to.ingest(space, events).await;
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &object).await;
        }
    }
}

/// The events `device` dropped, those it keeps the envelope of included.
async fn dropped(device: &Engine, space: EventId) -> BTreeSet<EventId> {
    device
        .read(&space, |replica| {
            replica
                .log()
                .map(|log| {
                    log.dropped_ids()
                        .chain(log.kept_envelopes().map(frasil_events::Event::id))
                        .collect()
                })
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default()
}

/// A peer holds everything `device` signed.
async fn durable(device: &Engine, space: EventId) {
    let pending = device.outbox(&space).await;
    device
        .acknowledge(space, Acknowledger::Peer([1; 32]), &pending)
        .await
        .expect("acknowledged");
}

async fn write(
    device: &Engine,
    space: EventId,
    doc: &Opening,
    line: &str,
) -> crate::Result<EventId> {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), line).unwrap();
        })
        .await
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    match device.document(&space, &doc.stream()).await {
        Ok(doc) => doc.get_text("body").to_string(),
        Err(_) => String::new(),
    }
}

/// Whether `device` judges `id` valid.
async fn valid(device: &Engine, space: EventId, id: EventId) -> bool {
    device
        .read(&space, |replica| {
            replica.status(&id).is_some_and(|status| status.is_valid())
        })
        .await
        .unwrap()
}

struct Scene {
    alice: Engine,
    carol: Engine,
    /// Alice's store and sealed keys, to open her device again.
    alices: (Platform, Vec<u8>),
    /// Carol's store and sealed keys, to open her device again.
    carols: (Platform, Vec<u8>),
    space: EventId,
    /// Alice's note, which Carol reads when admitted with history.
    note: Opening,
    /// Carol's note.
    hers: Opening,
    with_history: bool,
    /// What the two notes read.
    expected: (String, String),
    /// What Alice and Carol each forgot so far.
    forgot: (BTreeSet<EventId>, BTreeSet<EventId>),
}

impl Scene {
    /// Alice's space, with Carol admitted at `write`, or at `administer`,
    /// and a unit by each.
    async fn new(history: HistoryMode, administers: bool) -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let registry = AdapterRegistry::with_builtins;
        let platform = Platform::memory().with_clock(clock.clone());
        let (alice, alices) = Engine::create(platform.clone(), &[1; 32], registry())
            .await
            .unwrap();
        let alices = (platform, alices.to_vec());
        let platform = Platform::memory().with_clock(clock.clone());
        let (carol, sealed) = Engine::create(platform.clone(), &[3; 32], registry())
            .await
            .unwrap();
        for device in [&alice, &carol] {
            device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        }
        let space = alice.create_space().await.unwrap();
        let keys = carol.public_keys().clone();
        let note = alice.new_document().unwrap();
        write(&alice, space, &note, "0").await.unwrap();
        if history == HistoryMode::FromNowOn {
            // A newcomer starts from the checkpoint in effect.
            alice.propose_checkpoint(space).await.unwrap();
            alice.acknowledge_checkpoint(space).await.unwrap();
        }
        let grant = if administers {
            alice
                .grant_administrator(space, keys, 10, history, Via::Code)
                .await
        } else {
            alice
                .grant_device(space, keys, Level::Write, history, Via::Code)
                .await
        }
        .unwrap();
        if history == HistoryMode::FromNowOn {
            // A newcomer admitted "from now on" starts from a snapshot.
            let snapshot = alice.newcomer_snapshot(&space, grant).await.unwrap();
            carol.follow(space).await;
            carol
                .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
                .await
                .unwrap();
        }
        let hers = carol.new_document().unwrap();
        let scene = Self {
            alice,
            carol,
            alices,
            carols: (platform, sealed.to_vec()),
            space,
            note,
            hers,
            with_history: history == HistoryMode::WithHistory,
            expected: ("0".to_owned(), "c".to_owned()),
            forgot: Default::default(),
        };
        scene.exchange().await;
        if administers {
            scene.carol.enrol(&space).await.unwrap();
            scene.exchange().await;
        }
        write(&scene.carol, space, &scene.hers, "c").await.unwrap();
        scene.exchange().await;
        scene.agree().await;
        scene
    }

    async fn exchange(&self) {
        for _ in 0..2 {
            carry(&self.alice, &self.carol, &self.forgot.1, self.space).await;
            carry(&self.carol, &self.alice, &self.forgot.0, self.space).await;
        }
    }

    /// Both devices read both notes as written, Carol Alice's only where
    /// she was admitted with history.
    async fn agree(&self) {
        let (note, hers) = &self.expected;
        assert_eq!(&text(&self.alice, self.space, &self.note).await, note);
        assert_eq!(&text(&self.alice, self.space, &self.hers).await, hers);
        assert_eq!(&text(&self.carol, self.space, &self.hers).await, hers);
        if self.with_history {
            assert_eq!(&text(&self.carol, self.space, &self.note).await, note);
        }
    }

    /// A checkpoint by Alice takes effect at both devices: Carol votes
    /// where she administers, then Alice's pseudonym votes for its cut.
    async fn checkpoint(&self) {
        let before = self.in_effect(&self.alice).await;
        self.alice.propose_checkpoint(self.space).await.unwrap();
        self.exchange().await;
        let _ = self.carol.acknowledge_checkpoint(self.space).await;
        self.exchange().await;
        let _ = self.alice.acknowledge_checkpoint(self.space).await;
        self.exchange().await;
        for device in [&self.alice, &self.carol] {
            let now = self.in_effect(device).await;
            assert!(
                now.is_some() && now != before,
                "the checkpoint is in effect"
            );
        }
    }

    async fn in_effect(&self, device: &Engine) -> Option<crate::CheckpointId> {
        let status = device.checkpoint_status(&self.space).await.unwrap();
        status.in_effect
    }

    /// Alice writes, and both read it.
    async fn alice_writes(&mut self) {
        write(&self.alice, self.space, &self.note, " z")
            .await
            .unwrap();
        self.expected.0.push_str(" z");
        self.exchange().await;
        self.agree().await;
    }

    /// Two checkpoints by Alice take effect, with a unit of hers after
    /// each, before Carol hears of either: she takes them in together.
    async fn two_checkpoints_at_once(&mut self) {
        let before = self.in_effect(&self.alice).await;
        for _ in 0..2 {
            self.alice.propose_checkpoint(self.space).await.unwrap();
            self.alice.acknowledge_checkpoint(self.space).await.unwrap();
            write(&self.alice, self.space, &self.note, " z")
                .await
                .unwrap();
            self.expected.0.push_str(" z");
        }
        self.exchange().await;
        let now = self.in_effect(&self.alice).await;
        assert!(now.is_some() && now != before, "a checkpoint is in effect");
        assert_eq!(self.in_effect(&self.carol).await, now);
        self.agree().await;
    }

    /// Carol forgets what came before the checkpoint in effect, and still
    /// reads what she read.
    async fn carol_forgets(&mut self) {
        durable(&self.carol, self.space).await;
        let count = self
            .carol
            .forget_before_checkpoint(self.space)
            .await
            .unwrap();
        assert!(count > 0, "Carol dropped events");
        self.forgot.1.extend(dropped(&self.carol, self.space).await);
        let status = self.carol.checkpoint_status(&self.space).await.unwrap();
        assert!(status.forgot);
        self.agree().await;
    }

    /// Alice forgets what came before the checkpoint in effect.
    async fn alice_forgets(&mut self) {
        durable(&self.alice, self.space).await;
        let count = self
            .alice
            .forget_before_checkpoint(self.space)
            .await
            .unwrap();
        assert!(count > 0, "Alice dropped events");
        self.forgot.0.extend(dropped(&self.alice, self.space).await);
        self.agree().await;
    }

    /// Carol writes: her unit is signed, valid at both devices, and both
    /// read it.
    async fn carol_writes(&mut self) {
        let unit = write(&self.carol, self.space, &self.hers, " c")
            .await
            .expect("Carol writes");
        self.expected.1.push_str(" c");
        self.exchange().await;
        for device in [&self.alice, &self.carol] {
            assert!(valid(device, self.space, unit).await);
        }
        self.agree().await;
    }

    /// Carol's device is opened again from its store.
    async fn carol_reopens(&mut self) {
        let (platform, sealed) = &self.carols;
        let carol = Engine::open(
            platform.clone(),
            sealed,
            &[3; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        carol.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        self.carol = carol;
        self.agree().await;
    }

    /// Runs steps, one letter each: `k`, a checkpoint by Alice and a unit
    /// by her after it; `t`, two such checkpoints that Carol takes in
    /// together; `f`, Carol forgets; `w`, Carol writes; `o`, Carol's
    /// device is opened again; `a`, Alice forgets. Then every event
    /// either device keeps is placed.
    async fn run(&mut self, steps: &str) {
        for step in steps.chars() {
            match step {
                'k' => {
                    self.checkpoint().await;
                    self.alice_writes().await;
                }
                't' => self.two_checkpoints_at_once().await,
                'f' => self.carol_forgets().await,
                'w' => self.carol_writes().await,
                'o' => self.carol_reopens().await,
                'a' => self.alice_forgets().await,
                _ => unreachable!("a step"),
            }
        }
        for device in [&self.alice, &self.carol] {
            let waiting = device
                .read(&self.space, |replica| {
                    replica.log().map_or(0, |log| log.pending().count())
                })
                .await
                .unwrap();
            assert_eq!(waiting, 0, "every kept event is placed");
        }
    }
}

const WITH_HISTORY: HistoryMode = HistoryMode::WithHistory;

/// Carol forgets under one checkpoint, then under the next, and writes:
/// her unit follows her last, which rests on an event she dropped the
/// first time.
#[tokio::test]
async fn a_device_that_forgot_twice_writes() {
    let mut scene = Scene::new(WITH_HISTORY, false).await;
    scene.run("kfkfw").await;
}

/// The same with a unit of Carol's between the two forgettings: the second
/// keeps that unit, the checkpoint that has it in its past, and Carol's
/// level with it.
#[tokio::test]
async fn a_device_that_wrote_between_two_forgettings_writes() {
    let mut scene = Scene::new(WITH_HISTORY, false).await;
    scene.run("kfwkfw").await;
}

/// Carol's device is opened again between the two forgettings: what it
/// dropped the first time, read from its store, stays dropped after the
/// second.
#[tokio::test]
async fn a_device_opened_again_between_two_forgettings_writes() {
    let mut scene = Scene::new(WITH_HISTORY, false).await;
    scene.run("kfokfw").await;
}

/// Two checkpoints take effect between Carol's two forgettings.
#[tokio::test]
async fn a_device_that_forgot_again_two_checkpoints_later_writes() {
    let mut scene = Scene::new(WITH_HISTORY, false).await;
    scene.run("kfkkfw").await;
}

/// Carol hears of two checkpoints at once between her two forgettings,
/// with and without a unit of hers before them, and again before a third.
#[tokio::test]
async fn a_device_that_took_in_two_checkpoints_together_and_forgot_again_writes() {
    for steps in ["kftfw", "kfwtfw", "kftftfw"] {
        let mut scene = Scene::new(WITH_HISTORY, false).await;
        scene.run(steps).await;
    }
}

/// A third forgetting, and a fourth, with and without a unit of Carol's
/// between them.
#[tokio::test]
async fn a_device_that_forgot_three_times_and_more_writes() {
    let mut scene = Scene::new(WITH_HISTORY, false).await;
    scene.run("kfkfkfw").await;
    let mut scene = Scene::new(WITH_HISTORY, false).await;
    scene.run("kfwkfwkfwkfw").await;
    // A unit after the first checkpoint, then three forgettings without
    // one: its cut is three checkpoints back.
    let mut scene = Scene::new(WITH_HISTORY, false).await;
    scene.run("kfwkfkfkfw").await;
}

/// Carol was admitted "from now on", and started from a checkpoint.
#[tokio::test]
async fn a_newcomer_that_forgot_twice_writes() {
    let mut scene = Scene::new(HistoryMode::FromNowOn, false).await;
    scene.run("kfkfw").await;
    let mut scene = Scene::new(HistoryMode::FromNowOn, false).await;
    scene.run("kfwkfw").await;
}

/// Carol administers and votes for each checkpoint: her last event is a
/// vote, which her next unit follows, and the units she kept of the first
/// past stay placed all the same.
#[tokio::test]
async fn an_administrator_that_forgot_twice_keeps_its_units_placed() {
    let mut scene = Scene::new(WITH_HISTORY, true).await;
    scene.run("kfkfw").await;
}

/// Alice, who signs the checkpoints, forgets under each: she takes in the
/// unit Carol writes after, which follows a unit that rests on an event
/// Alice dropped the first time. Then both forget under each.
#[tokio::test]
async fn the_signer_that_forgot_twice_takes_in_what_others_write() {
    let mut scene = Scene::new(WITH_HISTORY, false).await;
    scene.run("kakaw").await;
    let mut scene = Scene::new(WITH_HISTORY, false).await;
    scene.run("kafkafw").await;
}

/// One forgetting, after one checkpoint or several, with a unit before or
/// after: nothing is dropped twice, and Carol writes.
#[tokio::test]
async fn a_device_that_forgot_once_writes() {
    for steps in ["kfw", "kkfw", "kkkfw", "kfwkw", "kwkfw"] {
        let mut scene = Scene::new(WITH_HISTORY, false).await;
        scene.run(steps).await;
    }
}

mod handed_envelopes;
mod reopened;
mod reopened_proposes;
mod vote_after_own_checkpoint;
