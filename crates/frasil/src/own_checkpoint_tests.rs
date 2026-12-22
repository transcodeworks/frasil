//! A space that grants a team takes a checkpoint of its own (roster.md,
//! 3.15.8, "A granting space checkpoints"): in its world the team's
//! principals are those of its past, so nothing is owed to the team for
//! it, and a checkpoint of the team answered before it stays answered
//! (keys.md, 3.10 Cascades, "Before the cascade").
//!
//! Names: the project grants the team. Alice and Carol administer both,
//! Hal writes in both, Frank in the team only, and Ida in the project
//! only: she holds no log of the team.

use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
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

/// The principals in force in `space` at `device`: each granted space with
/// its rotation.
async fn principals(device: &Engine, space: EventId) -> Vec<(EventId, EventId)> {
    device
        .read(&space, |r| {
            r.principals()
                .iter()
                .map(|(granted, rotation, ..)| (*granted, *rotation))
                .collect()
        })
        .await
        .unwrap_or_default()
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
}

/// The project's own checkpoint keeps the team's principal in force, with
/// the grant key its record keeps: nothing is owed to the team for it, and
/// upkeep signs nothing.
#[tokio::test]
async fn a_spaces_own_checkpoint_keeps_the_principals_of_a_team_it_grants() {
    let s = Scene::new().await;
    let before = principals(&s.alice, s.project).await;
    assert_eq!(before.len(), 1);
    s.checkpoint(s.project).await;
    for at in s.in_team() {
        assert_eq!(principals(at, s.project).await, before);
        assert!(at.owed_responses(&s.project).await.is_empty());
    }
    assert_eq!(s.upkeep(3).await, (0, 0), "upkeep signs nothing");
    // A key change after the checkpoint is sealed to the team: Frank, who
    // reaches the project only through it, reads what follows.
    let mut state = s.carol.lock().await;
    s.carol
        .rotate(&mut state, s.project, &[], false)
        .await
        .unwrap();
    drop(state);
    s.exchange().await;
    assert!(
        write(&s.alice, s.project, &s.note, " later")
            .await
            .is_some()
    );
    s.exchange().await;
    assert_eq!(text(&s.frank, s.project, &s.note).await, "start later");
}

/// A checkpoint of the team that the project answered, by one key change,
/// stays answered after the project's own checkpoint, which names it:
/// nothing is owed, no key changes, and writing does not wait.
#[tokio::test]
async fn a_team_checkpoint_answered_before_the_projects_own_is_not_owed_again() {
    let s = Scene::new().await;
    s.checkpoint(s.team).await;
    assert_eq!(s.upkeep(3).await, (1, 0), "one key change answers it");
    for at in s.in_team() {
        assert!(at.owed_responses(&s.project).await.is_empty());
    }
    s.checkpoint(s.project).await;
    for at in s.in_team() {
        assert!(
            at.owed_responses(&s.project).await.is_empty(),
            "nothing is owed after the project's own checkpoint"
        );
    }
    assert!(
        write(&s.alice, s.project, &s.note, " later")
            .await
            .is_some(),
        "writing does not wait"
    );
    s.exchange().await;
    assert_eq!(s.upkeep(3).await, (0, 0), "upkeep signs nothing");
    assert_eq!(text(&s.frank, s.project, &s.note).await, "start later");
}
