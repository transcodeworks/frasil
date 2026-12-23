//! A response waits for the events it cannot judge (keys.md, 3.4 Notices
//! and space principals, and 3.10 Cascades, "The response"): while an event
//! of a granted space that the granting space names is one a device does
//! not hold or has not judged, that event holds the granted space's
//! principals out of force there, and the device makes no response to the
//! granted space and seals nothing to it. A device that judges the event
//! answers, and the first device answers again once it judges it too. Only
//! a valid event of the granting space, or the record of its checkpoint in
//! effect, names such an event: what an event that is not valid names holds
//! back no response.
//!
//! Names: the `project` grants the `team`, and the `team` grants the
//! `crew`. Alice administers all three and Hal writes in all three. Eve
//! writes in the team, so she reaches the project and not the crew, and
//! holds the logs of the project and the team only. Bob writes in the
//! crew, which he then leaves: the team answers the crew's change, and the
//! project answers the team's.

use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use crate::maintenance::Maintained;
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

async fn write(device: &Engine, space: EventId, doc: &Opening, line: &str) -> bool {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), line).unwrap();
        })
        .await
        .is_ok()
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    match device.document(&space, &doc.stream()).await {
        Ok(doc) => doc.get_text("body").to_string(),
        Err(_) => String::new(),
    }
}

/// The rotations of `granted` whose principals are in force in `space`.
async fn in_force(device: &Engine, space: EventId, granted: EventId) -> Vec<EventId> {
    device
        .read(&space, |r| {
            r.principals()
                .iter()
                .filter(|(t, ..)| *t == granted)
                .map(|(_, r, ..)| *r)
                .collect()
        })
        .await
        .unwrap_or_default()
}

/// Whether `device` holds the key of the current state of `space`, as
/// `alice` holds that state.
async fn holds_current(alice: &Engine, device: &Engine, space: EventId) -> bool {
    let state = alice
        .read(&space, |r| r.current().cloned())
        .await
        .unwrap()
        .expect("a current state");
    device
        .read(&space, |r| r.state_key(&state).is_some())
        .await
        .unwrap_or(false)
}

/// The space wraps in the key events of `space`, as `device` holds it.
async fn space_wraps(device: &Engine, space: EventId) -> usize {
    device
        .read(&space, |r| {
            let Some(log) = r.log() else {
                return 0;
            };
            log.canonical()
                .into_iter()
                .filter_map(|id| crate::replica::visible(r.event(id)?))
                .map(|v| {
                    v.deliveries
                        .iter()
                        .map(|d| d.space_wraps.len())
                        .sum::<usize>()
                })
                .sum()
        })
        .await
        .unwrap_or(0)
}

struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    hal: Engine,
    eve: Engine,
    bob: Engine,
    project: EventId,
    team: EventId,
    crew: EventId,
    doc: Opening,
}

impl Scene {
    /// The three spaces, their members and grants, every log where it is
    /// held, and a line written in the project.
    async fn new() -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let alice = device(&clock, 1).await;
        let hal = device(&clock, 2).await;
        let eve = device(&clock, 3).await;
        let bob = device(&clock, 4).await;
        let project = alice.create_space().await.unwrap();
        let team = alice.create_space().await.unwrap();
        let crew = alice.create_space().await.unwrap();
        for (space, member) in [
            (project, &hal),
            (team, &hal),
            (crew, &hal),
            (team, &eve),
            (crew, &bob),
        ] {
            alice
                .grant_device(
                    space,
                    member.public_keys().clone(),
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
        }
        alice
            .grant_space(project, team, Level::Write)
            .await
            .unwrap();
        alice.grant_space(team, crew, Level::Write).await.unwrap();
        let doc = alice.new_document().unwrap();
        assert!(write(&alice, project, &doc, "before").await);
        let scene = Self {
            clock,
            alice,
            hal,
            eve,
            bob,
            project,
            team,
            crew,
            doc,
        };
        // Twice, so that a key one log hands out opens the next.
        for _ in 0..2 {
            for space in [crew, team, project] {
                carry(&scene.alice, &scene.hal, space).await;
                carry(&scene.alice, &scene.bob, space).await;
            }
            for space in [team, project] {
                carry(&scene.alice, &scene.eve, space).await;
            }
        }
        for reader in [&scene.hal, &scene.eve, &scene.bob] {
            assert!(
                holds_current(&scene.alice, reader, project).await,
                "every device reaches the project"
            );
        }
        scene
    }

    /// Bob leaves the crew, and Alice answers: the team changes its key
    /// for the crew's change, and the project for the team's.
    async fn bob_leaves(&self) {
        let before = self.current(self.project).await;
        self.alice
            .remove(self.crew, MemberRef::device(self.bob.device_id()))
            .await
            .unwrap();
        for _ in 0..3 {
            self.clock.advance(200);
            for space in [self.team, self.project] {
                self.alice.maintain(space).await.unwrap();
            }
        }
        assert_ne!(
            self.current(self.project).await,
            before,
            "the project changed its key"
        );
        assert_eq!(
            in_force(&self.alice, self.project, self.team).await,
            vec![self.grant_rotation(self.team).await],
            "the project sealed its new state to the team's new grant key"
        );
    }

    async fn current(&self, space: EventId) -> Vec<EventId> {
        self.alice
            .read(&space, |r| r.current().map(|s| s.ids().to_vec()))
            .await
            .unwrap()
            .unwrap_or_default()
    }

    /// The team's grant rotation, as Alice holds it.
    async fn grant_rotation(&self, space: EventId) -> EventId {
        self.alice
            .read(&space, |r| r.grant_current().unwrap().ids()[0])
            .await
            .unwrap()
    }

    /// `rounds` rounds of `device`'s upkeep in the project and the team,
    /// each after every rank delay and every wait for an event has passed:
    /// what it signed in the project.
    async fn upkeep(&self, device: &Engine, rounds: usize) -> Vec<Maintained> {
        let mut out = Vec::new();
        for _ in 0..rounds {
            self.clock.advance(200);
            out.push(device.maintain(self.project).await.unwrap());
            let _ = device.maintain(self.team).await;
        }
        out
    }
}

/// Eve holds the team's answer to the crew and cannot judge it, since she
/// holds no log of the crew. The project's answer names it, so no principal
/// of the team is in force in the project as she sees it. She makes no
/// response there: nothing is sealed to the team's earlier grant key, and
/// the device that left the crew does not hold the project's current key.
#[tokio::test]
async fn a_device_that_cannot_judge_a_named_event_seals_nothing_to_the_earlier_principal() {
    let scene = Scene::new().await;
    let (alice, eve, bob) = (&scene.alice, &scene.eve, &scene.bob);
    let (project, team, crew) = (scene.project, scene.team, scene.crew);
    scene.bob_leaves().await;
    for space in [team, project] {
        carry(alice, eve, space).await;
    }
    assert!(
        in_force(eve, project, team).await.is_empty(),
        "the event Eve cannot judge holds the team's principals out of force"
    );
    assert!(
        holds_current(alice, eve, project).await,
        "Eve holds the project's new state"
    );
    let wraps = space_wraps(eve, project).await;
    let signed = scene.upkeep(eve, 4).await;
    let wraps_after = space_wraps(eve, project).await;

    // Whatever Eve signed reaches Alice, who writes on; Bob is handed
    // every log.
    for space in [team, project] {
        carry(eve, alice, space).await;
    }
    assert!(write(alice, project, &scene.doc, " after").await);
    carry(alice, eve, project).await;
    assert!(
        write(eve, project, &scene.doc, " more").await,
        "Eve writes on"
    );
    carry(eve, alice, project).await;
    for _ in 0..2 {
        for space in [crew, team, project] {
            carry(alice, bob, space).await;
        }
    }
    assert!(
        !holds_current(alice, bob, project).await,
        "the device that left the crew does not hold the project's current key"
    );
    assert_eq!(
        text(bob, project, &scene.doc).await,
        "before",
        "and reads nothing written since"
    );
    assert!(
        signed.iter().all(|done| *done == Maintained::default()),
        "Eve signs nothing in the project: {signed:?}"
    );
    assert!(
        eve.owed_responses(&project).await.is_empty(),
        "and owes no response there"
    );
    assert_eq!(wraps_after, wraps, "no space wrap is added to the project");
    assert_eq!(text(alice, project, &scene.doc).await, "before after more");
}

/// Hal holds every log, and receives the team's and the project's answers
/// before the crew's change. Until he holds that change he cannot judge the
/// team's answer, and makes no response in the project. Once he holds it,
/// he answers as any candidate does: the principal of the team's current
/// grant rotation is in force as he sees it, he owes nothing, and his
/// upkeep stays quiet.
#[tokio::test]
async fn a_device_that_judges_the_named_event_later_owes_nothing_then() {
    let scene = Scene::new().await;
    let (alice, hal) = (&scene.alice, &scene.hal);
    let (project, team, crew) = (scene.project, scene.team, scene.crew);
    scene.bob_leaves().await;
    for space in [team, project] {
        carry(alice, hal, space).await;
    }
    assert!(
        in_force(hal, project, team).await.is_empty(),
        "the event Hal cannot judge yet holds the team's principals out of force"
    );
    let wraps = space_wraps(hal, project).await;
    let signed = scene.upkeep(hal, 4).await;
    assert!(
        signed.iter().all(|done| *done == Maintained::default()),
        "Hal signs nothing in the project meanwhile: {signed:?}"
    );
    assert_eq!(space_wraps(hal, project).await, wraps);

    // The crew's change arrives.
    for _ in 0..2 {
        for space in [crew, team, project] {
            carry(alice, hal, space).await;
        }
    }
    // Where Hal's view of the project is behind the team's, he notices the
    // team's current grant rotation once more; then he owes nothing.
    let signed = scene.upkeep(hal, 2).await;
    assert!(
        signed.iter().all(|done| done.rotation.is_none())
            && signed.iter().filter(|done| done.delivery.is_some()).count() <= 1,
        "at most one delivery, and no key change: {signed:?}"
    );
    assert_eq!(
        in_force(hal, project, team).await,
        vec![scene.grant_rotation(team).await],
        "the principal of the team's current grant rotation is in force"
    );
    assert!(hal.owed_responses(&project).await.is_empty());
    let signed = scene.upkeep(hal, 3).await;
    assert!(
        signed.iter().all(|done| *done == Maintained::default()),
        "Hal's upkeep is quiet: {signed:?}"
    );
    assert!(write(hal, project, &scene.doc, " after").await);
    carry(hal, alice, project).await;
    assert_eq!(text(alice, project, &scene.doc).await, "before after");
    for _ in 0..2 {
        for space in [crew, team, project] {
            carry(alice, &scene.bob, space).await;
        }
    }
    assert!(
        !holds_current(alice, &scene.bob, project).await,
        "the device that left the crew does not hold the project's current key"
    );
}

/// Hal holds every log, and holds the crew's change and the project's
/// answer without the team's. The project's answer names an event of the
/// team he does not hold, so it is not valid as he sees it, and it names
/// nothing: the team's principal stays in force. He answers the crew's
/// change in the team himself, then the team's in the project, and what he
/// writes afterwards is sealed under a state the device that left the crew
/// does not hold.
#[tokio::test]
async fn an_event_that_is_not_valid_holds_back_no_response() {
    let scene = Scene::new().await;
    let (alice, hal, bob) = (&scene.alice, &scene.hal, &scene.bob);
    let (project, team, crew) = (scene.project, scene.team, scene.crew);
    scene.bob_leaves().await;
    for space in [crew, project] {
        carry(alice, hal, space).await;
    }
    assert_eq!(
        in_force(hal, project, team).await.len(),
        1,
        "the project's answer is not valid yet, and puts no principal out of force"
    );
    let signed = scene.upkeep(hal, 4).await;
    assert!(
        signed.iter().any(|done| done.rotation.is_some()),
        "Hal answers in the project: {signed:?}"
    );
    assert!(write(hal, project, &scene.doc, " later").await);
    for space in [team, project] {
        carry(hal, alice, space).await;
    }
    for _ in 0..2 {
        for space in [crew, team, project] {
            carry(alice, bob, space).await;
        }
    }
    assert_eq!(
        text(bob, project, &scene.doc).await,
        "before",
        "the device that left the crew reads nothing written since"
    );
}

/// Bob signs a key change of the crew that reaches nobody, and his answer
/// to it in the team, which does. Every device holds an event of the team
/// that names an event of the crew it will never hold. That event is not
/// valid, so it holds back no response: when Bob leaves the crew the team
/// answers, he does not hold its new state, and upkeep goes quiet.
#[tokio::test]
async fn a_named_event_that_reaches_nobody_holds_back_no_response() {
    let scene = Scene::new().await;
    let (alice, hal, bob) = (&scene.alice, &scene.hal, &scene.bob);
    let (project, team, crew) = (scene.project, scene.team, scene.crew);
    bob.heal(crew).await.unwrap();
    for _ in 0..3 {
        scene.clock.advance(200);
        let _ = bob.maintain(team).await;
    }
    for to in [alice, hal] {
        carry(bob, to, team).await;
    }
    let held: Vec<EventId> = alice
        .read(&crew, |r| {
            r.log().map(|log| log.canonical()).unwrap_or_default()
        })
        .await
        .unwrap();
    let unheld = alice
        .read(&team, |r| r.named_in(&crew))
        .await
        .unwrap()
        .into_iter()
        .filter(|id| !held.contains(id))
        .count();
    assert_eq!(unheld, 1, "the team names an event of the crew Alice lacks");
    scene.bob_leaves().await;
    for space in [crew, team, project] {
        carry(alice, hal, space).await;
    }
    for device in [alice, hal] {
        let signed = scene.upkeep(device, 3).await;
        assert!(
            signed.iter().all(|done| *done == Maintained::default()),
            "upkeep is quiet: {signed:?}"
        );
    }
    assert!(
        write(hal, team, &scene.doc, " later").await,
        "Hal writes on"
    );
    for _ in 0..2 {
        for space in [crew, team, project] {
            carry(alice, bob, space).await;
        }
    }
    for space in [team, project] {
        assert!(
            !holds_current(alice, bob, space).await,
            "the device that left the crew does not hold the current key"
        );
    }
}

/// A checkpoint of the project comes into effect while Eve cannot judge
/// the team's answer. The checkpoint's record names the event in the place
/// of the project's earlier events, so it still holds the team's principals
/// out of force, and Eve still makes no response.
#[tokio::test]
async fn a_checkpoint_of_the_granting_space_keeps_the_named_event() {
    let scene = Scene::new().await;
    let (alice, eve, bob) = (&scene.alice, &scene.eve, &scene.bob);
    let (project, team, crew) = (scene.project, scene.team, scene.crew);
    scene.bob_leaves().await;
    alice.propose_checkpoint(project).await.unwrap();
    for space in [team, project] {
        carry(alice, eve, space).await;
    }
    assert!(
        eve.checkpoint_status(&project)
            .await
            .unwrap()
            .in_effect
            .is_some(),
        "the checkpoint is in effect as Eve sees it"
    );
    assert!(in_force(eve, project, team).await.is_empty());
    let wraps = space_wraps(eve, project).await;
    let signed = scene.upkeep(eve, 4).await;
    assert!(
        signed.iter().all(|done| *done == Maintained::default()),
        "Eve signs nothing in the project: {signed:?}"
    );
    assert_eq!(space_wraps(eve, project).await, wraps);
    carry(eve, alice, project).await;
    assert!(write(alice, project, &scene.doc, " after").await);
    for _ in 0..2 {
        for space in [crew, team, project] {
            carry(alice, bob, space).await;
        }
    }
    assert!(
        !holds_current(alice, bob, project).await,
        "the device that left the crew does not hold the project's current key"
    );
}

/// Eve administers the project. While she cannot judge the team's answer
/// she signs no grant of the team there: it would carry the notice and the
/// space wrap a response does.
#[tokio::test]
async fn a_device_that_cannot_judge_a_named_event_grants_the_space_no_more() {
    let scene = Scene::new().await;
    let (alice, eve, bob) = (&scene.alice, &scene.eve, &scene.bob);
    let (project, team, crew) = (scene.project, scene.team, scene.crew);
    alice
        .grant_administrator(
            project,
            eve.public_keys().clone(),
            1,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    scene.bob_leaves().await;
    for space in [team, project] {
        carry(alice, eve, space).await;
    }
    let wraps = space_wraps(eve, project).await;
    // Past every wait for an event.
    scene.clock.advance(200);
    let granted = eve.grant_space(project, team, Level::Write).await;
    assert!(
        matches!(granted, Err(crate::Error::SyncBeforeWriting)),
        "{granted:?}"
    );
    assert_eq!(space_wraps(eve, project).await, wraps);
    carry(eve, alice, project).await;
    assert!(write(alice, project, &scene.doc, " after").await);
    for _ in 0..2 {
        for space in [crew, team, project] {
            carry(alice, bob, space).await;
        }
    }
    assert!(
        !holds_current(alice, bob, project).await,
        "the device that left the crew does not hold the project's current key"
    );
}
