//! A unit after an event of a checkpoint's world that a device holds is
//! held with it (roster.md, 3.10 The write rule, step 0), also when the
//! unit reaches the device alone, in a refresh that adds nothing else: it
//! is attributed to no member and its content is not applied (units.md,
//! 3.15 "Pending, never applied").
//!
//! Names: the project grants the team. Alice and Carol administer both,
//! Hal writes in both, Frank in the team only, and Ida in the project
//! only: she holds no log of the team, so she holds a response of the
//! project, whose sealed refs name an event of the team.

use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::sync::Arc;

async fn device(clock: &Arc<ManualClock>, key: u8) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone());
    let (engine, _) = Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device");
    engine.set_checkpoint_policy(crate::CheckpointPolicy::MANUAL.forgetting(false));
    engine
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

async fn write(device: &Engine, space: EventId, doc: &Opening, line: &str) -> Option<EventId> {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), line).unwrap();
        })
        .await
        .ok()
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    match device.document(&space, &doc.stream()).await {
        Ok(doc) => doc.get_text("body").to_string(),
        Err(_) => String::new(),
    }
}

/// The verdict on `id` at `device`: "Valid", or its class's name.
async fn class_of(device: &Engine, space: EventId, id: EventId) -> &'static str {
    device
        .read(&space, |r| match r.status(&id) {
            Some(status) => status
                .class()
                .map_or("Valid", frasil_base::errors::Class::name),
            None => "unjudged",
        })
        .await
        .unwrap()
}

struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    carol: Engine,
    hal: Engine,
    frank: Engine,
    ida: Engine,
    team: EventId,
    project: EventId,
    note: Opening,
}

impl Scene {
    async fn new() -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let alice = device(&clock, 1).await;
        let carol = device(&clock, 3).await;
        let hal = device(&clock, 7).await;
        let frank = device(&clock, 6).await;
        let ida = device(&clock, 8).await;
        let with = HistoryMode::WithHistory;
        let team = alice.create_space().await.unwrap();
        let project = alice.create_space().await.unwrap();
        for space in [team, project] {
            alice
                .grant_administrator(space, carol.public_keys().clone(), 10, with, Via::Code)
                .await
                .unwrap();
        }
        for (space, to) in [
            (team, &hal),
            (team, &frank),
            (project, &hal),
            (project, &ida),
        ] {
            alice
                .grant_device(
                    space,
                    to.public_keys().clone(),
                    Level::Write,
                    with,
                    Via::Code,
                )
                .await
                .unwrap();
        }
        alice
            .grant_space(project, team, Level::Write)
            .await
            .unwrap();
        let note = alice.new_document().unwrap();
        assert!(write(&alice, project, &note, "start").await.is_some());
        let scene = Self {
            clock,
            alice,
            carol,
            hal,
            frank,
            ida,
            team,
            project,
            note,
        };
        scene.exchange().await;
        assert_eq!(text(&scene.frank, project, &scene.note).await, "start");
        assert_eq!(text(&scene.ida, project, &scene.note).await, "start");
        scene
    }

    /// The devices that hold both logs.
    fn in_team(&self) -> [&Engine; 4] {
        [&self.alice, &self.carol, &self.hal, &self.frank]
    }

    /// Every holder of each log takes what the others hold of it. Ida
    /// takes the project's only.
    async fn exchange(&self) {
        let all = [&self.alice, &self.carol, &self.hal, &self.frank, &self.ida];
        for _ in 0..2 {
            for (space, holders) in [(self.team, &all[..4]), (self.project, &all[..])] {
                for from in holders {
                    for to in holders {
                        if !std::ptr::eq(*from, *to) {
                            carry(from, to, space).await;
                        }
                    }
                }
            }
        }
    }

    /// A checkpoint of `space` that Alice proposes and Carol votes for, in
    /// effect at every device that holds its log.
    async fn checkpoint(&self, space: EventId) {
        self.alice.propose_checkpoint(space).await.unwrap();
        for _ in 0..3 {
            for (at, from) in [(&self.carol, &self.alice), (&self.alice, &self.carol)] {
                carry(from, at, space).await;
                at.acknowledge_checkpoint(space).await.unwrap();
            }
        }
        self.exchange().await;
        for at in self.in_team() {
            assert!(
                at.checkpoint_status(&space)
                    .await
                    .unwrap()
                    .in_effect
                    .is_some(),
                "the checkpoint is in effect"
            );
        }
    }

    /// `rounds` rounds of upkeep of the project at every device that holds
    /// both logs, past every rank delay: the rotations and the deliveries
    /// they signed.
    async fn upkeep(&self, rounds: usize) -> (usize, usize) {
        let (mut rotations, mut deliveries) = (0, 0);
        for _ in 0..rounds {
            self.clock.advance(200);
            for at in self.in_team() {
                if let Ok(done) = at.maintain(self.project).await {
                    rotations += usize::from(done.rotation.is_some());
                    deliveries += usize::from(done.delivery.is_some());
                }
                self.exchange().await;
            }
        }
        (rotations, deliveries)
    }

    /// After the project's own checkpoint, a response of the project that
    /// only delivers, which Ida holds: Hal leaves the team, and the project
    /// still reaches him. Gives the response.
    async fn response_ida_holds(&self) -> EventId {
        self.checkpoint(self.project).await;
        self.upkeep(2).await;
        self.alice
            .remove(self.team, MemberRef::device(self.hal.device_id()))
            .await
            .unwrap();
        self.exchange().await;
        self.clock.advance(200);
        let done = self.alice.maintain(self.project).await.unwrap();
        assert!(done.rotation.is_none(), "the response rotates nothing");
        let response = done.delivery.expect("a response that only delivers");
        self.exchange().await;
        // Its sealed refs name an event of the team, which Ida does not
        // hold (roster.md, 3.10 The write rule, step 0).
        assert_eq!(class_of(&self.ida, self.project, response).await, "Pending");
        response
    }
}

/// A unit after a response Ida holds reaches her alone, in a refresh that
/// adds nothing else: checked against a resolution from scratch.
#[tokio::test]
async fn a_unit_after_a_held_event_of_a_checkpoints_world_is_judged_as_from_scratch() {
    crate::replica::CHECK_REFRESHES.store(true, std::sync::atomic::Ordering::Relaxed);
    let s = Scene::new().await;
    s.response_ida_holds().await;
    let unit = write(&s.alice, s.project, &s.note, " later").await.unwrap();
    s.exchange().await;
    assert_eq!(class_of(&s.ida, s.project, unit).await, "Pending");
    assert_eq!(class_of(&s.hal, s.project, unit).await, "Valid");
}

/// The same without that check, as a release build runs: the unit Ida
/// holds is attributed to no member and its content is not applied, until
/// she holds what the response names.
#[tokio::test]
async fn a_unit_after_a_held_event_of_a_checkpoints_world_is_not_applied() {
    crate::replica::Replica::pause_refresh_checks(true);
    let s = Scene::new().await;
    s.response_ida_holds().await;
    let unit = write(&s.alice, s.project, &s.note, " later").await.unwrap();
    s.exchange().await;
    assert_eq!(class_of(&s.ida, s.project, unit).await, "Pending");
    let attributed = s
        .ida
        .read(&s.project, |r| r.authorship(&unit).is_some())
        .await
        .unwrap();
    assert!(!attributed, "a held unit is attributed to no member");
    assert_eq!(
        text(&s.ida, s.project, &s.note).await,
        "start",
        "a held unit's content is not applied"
    );
}
