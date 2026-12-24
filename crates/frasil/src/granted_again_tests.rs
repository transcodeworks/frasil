//! A client signs no grant that is void at its own place (roster.md, 3.6
//! Authority at the place, step 2; keys.md, 3.2 Checking a space event's
//! body): one of a member the roster holds, or one "with history" of a
//! space whose current grant rotation is a break. Either would be judged
//! not valid by every replica and would still carry the wraps of a grant.
//! A space at a break is granted "from now on".
//!
//! Names: Alice administers the `project` and the `team`. Bob writes in
//! the team, and Carol is admitted to it "from now on", or administers it
//! beside Alice, as does Dan.

use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use crate::error::Error;
use frasil_events::EventId;
use frasil_space::{Change, HistoryMode, Level, MemberRef, MemberType, Via};
use std::sync::Arc;

async fn device(clock: &Arc<ManualClock>, key: u8) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone());
    let (engine, _) = Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device");
    engine.set_checkpoint_policy(crate::CheckpointPolicy::MANUAL.forgetting(false));
    engine
}

/// `to` takes every event of `space` that `from` holds.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let _ = to.ingest(space, from.events(&space).await).await;
}

async fn member(alice: &Engine, space: EventId, who: &Engine, history: HistoryMode) {
    alice
        .grant_device(
            space,
            who.public_keys().clone(),
            Level::Write,
            history,
            Via::Code,
        )
        .await
        .unwrap();
}

async fn current(device: &Engine, space: EventId) -> Vec<EventId> {
    device
        .read(&space, |r| r.current().map(|s| s.ids().to_vec()))
        .await
        .unwrap()
        .unwrap_or_default()
}

/// Whether `device` holds the key of the state `ids` of `space`.
async fn holds(device: &Engine, space: EventId, ids: &[EventId]) -> bool {
    let state = frasil_keys::RotationSet::new(ids.to_vec()).expect("a state");
    device
        .read(&space, |r| r.state_key(&state).is_some())
        .await
        .unwrap_or(false)
}

async fn spaces_in_roster(device: &Engine, space: EventId) -> usize {
    device
        .read(&space, |r| {
            r.roster()
                .members_in()
                .filter(|(m, _)| m.kind == MemberType::Space)
                .count()
        })
        .await
        .unwrap()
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
    bob: Engine,
    carol: Engine,
    project: EventId,
    team: EventId,
}

impl Scene {
    async fn new() -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let alice = device(&clock, 1).await;
        let bob = device(&clock, 3).await;
        let carol = device(&clock, 4).await;
        let project = alice.create_space().await.unwrap();
        let team = alice.create_space().await.unwrap();
        member(&alice, team, &bob, HistoryMode::WithHistory).await;
        Self {
            clock,
            alice,
            bob,
            carol,
            project,
            team,
        }
    }

    /// Carol administers the team beside Alice, and holds its log.
    async fn with_carol_administering(&self) {
        self.alice
            .grant_administrator(
                self.team,
                self.carol.public_keys().clone(),
                10,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        carry(&self.alice, &self.carol, self.team).await;
    }

    async fn remove_bob(&self, by: &Engine) -> EventId {
        by.remove(self.team, MemberRef::device(self.bob.device_id()))
            .await
            .unwrap()
    }
}

/// A space the roster holds is not granted again: the client refuses, and
/// signs nothing.
#[tokio::test]
async fn a_space_the_roster_holds_is_not_granted_again() {
    let scene = Scene::new().await;
    let (alice, project, team) = (&scene.alice, scene.project, scene.team);
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    let events = alice.events(&project).await.len();
    assert_eq!(
        alice.grant_space(project, team, Level::Read).await.err(),
        Some(Error::Class("AlreadyMember"))
    );
    assert_eq!(
        alice.events(&project).await.len(),
        events,
        "nothing is signed"
    );
    assert_eq!(spaces_in_roster(alice, project).await, 1);
}

/// Nor is a device the roster holds: the client refuses, and signs
/// nothing.
#[tokio::test]
async fn a_device_the_roster_holds_is_not_granted_again() {
    let scene = Scene::new().await;
    let (alice, bob, team) = (&scene.alice, &scene.bob, scene.team);
    let events = alice.events(&team).await.len();
    let again = alice
        .grant_device(
            team,
            bob.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await;
    assert_eq!(again.err(), Some(Error::Class("AlreadyMember")));
    assert_eq!(alice.events(&team).await.len(), events, "nothing is signed");
    assert_eq!(
        alice
            .read(&team, |r| r.level_of(&bob.device_id()))
            .await
            .unwrap(),
        Some(Level::Write),
        "the device keeps its level"
    );
}

/// The team's current grant rotation is a break, for Carol's admission
/// "from now on". A grant of the team "with history" would carry a notice
/// "from now on" in an event with no `break`, and its body would be void:
/// the client refuses it, and signs nothing.
#[tokio::test]
async fn a_space_at_a_break_is_not_granted_with_history() {
    let scene = Scene::new().await;
    let (alice, project, team) = (&scene.alice, scene.project, scene.team);
    member(alice, team, &scene.carol, HistoryMode::FromNowOn).await;
    let events = alice.events(&project).await.len();
    let change = Change::grant(
        MemberRef::space(team.0),
        Level::Write,
        HistoryMode::WithHistory,
        Via::None,
    );
    assert!(matches!(
        alice.sign_roster(project, vec![change]).await,
        Err(Error::NotAllowed(_))
    ));
    assert_eq!(
        alice.events(&project).await.len(),
        events,
        "nothing is signed"
    );
}

/// `grant_space` grants it "from now on": the grant is valid, the project
/// changes its key with it, and the team's devices hold the new state and
/// not the one before.
#[tokio::test]
async fn a_space_at_a_break_is_granted_from_now_on() {
    let scene = Scene::new().await;
    let (alice, bob, carol) = (&scene.alice, &scene.bob, &scene.carol);
    let (project, team) = (scene.project, scene.team);
    member(alice, team, carol, HistoryMode::FromNowOn).await;
    let before = current(alice, project).await;
    let grant = alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    assert!(
        alice
            .read(&project, |r| r.status(&grant).is_some_and(|s| s.is_valid()))
            .await
            .unwrap(),
        "the grant is valid"
    );
    assert_eq!(spaces_in_roster(alice, project).await, 1);
    assert_eq!(
        alice
            .read(&project, |r| r.principals().len())
            .await
            .unwrap(),
        1,
        "the team's principal is in force"
    );
    let after = current(alice, project).await;
    assert_eq!(after, vec![grant], "the grant changed the project's key");
    for reader in [bob, carol] {
        for _ in 0..2 {
            carry(alice, reader, team).await;
            carry(alice, reader, project).await;
        }
        assert!(holds(reader, project, &after).await);
        assert!(!holds(reader, project, &before).await);
    }
    assert!(
        alice
            .read(&project, |r| r.heals().is_empty())
            .await
            .unwrap(),
        "no heal is due"
    );
}

/// A device removed is granted again: the re-grant follows the removal, so
/// the client signs it, and it is valid.
#[tokio::test]
async fn a_device_removed_is_granted_again() {
    let scene = Scene::new().await;
    let (alice, bob, team) = (&scene.alice, &scene.bob, scene.team);
    scene.remove_bob(alice).await;
    let again = alice
        .grant_device(
            team,
            bob.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    assert_eq!(class_of(alice, team, again).await, "Valid");
    assert_eq!(
        alice
            .read(&team, |r| r.level_of(&bob.device_id()))
            .await
            .unwrap(),
        Some(Level::Read)
    );
}

/// The roster does not change between an event's changes, so an event
/// that removes Bob and grants him again is void as `AlreadyMember`: the
/// client refuses it, and signs nothing.
#[tokio::test]
async fn an_event_that_removes_and_grants_a_device_is_refused() {
    let scene = Scene::new().await;
    let (alice, bob, team) = (&scene.alice, &scene.bob, scene.team);
    let events = alice.events(&team).await.len();
    let changes = vec![
        Change::remove(MemberRef::device(bob.device_id())),
        Change::grant_device(
            bob.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        ),
    ];
    assert_eq!(
        alice.sign_roster(team, changes).await.err(),
        Some(Error::Class("AlreadyMember"))
    );
    assert_eq!(alice.events(&team).await.len(), events, "nothing is signed");
}

/// Nor is a person the roster holds granted again.
#[tokio::test]
async fn a_person_the_roster_holds_is_not_granted_again() {
    let scene = Scene::new().await;
    let (alice, bob, team) = (&scene.alice, &scene.bob, scene.team);
    let person = bob.make_person(&[9; 32]).await.unwrap().person;
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    alice
        .grant_person(
            team,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let events = alice.events(&team).await.len();
    let again = alice
        .grant_person(
            team,
            person,
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await;
    assert_eq!(again.err(), Some(Error::Class("AlreadyMember")));
    assert_eq!(alice.events(&team).await.len(), events, "nothing is signed");
}

/// Carol has not seen Alice remove Bob: in her roster Bob is in, and so
/// he is at the place of any grant she signs, so she grants him nothing.
/// Once she holds the removal, her grant is a re-grant, and it stands.
#[tokio::test]
async fn a_device_whose_removal_is_not_seen_is_not_granted_again() {
    let scene = Scene::new().await;
    let (alice, bob, carol, team) = (&scene.alice, &scene.bob, &scene.carol, scene.team);
    scene.with_carol_administering().await;
    scene.remove_bob(alice).await;
    let events = carol.events(&team).await.len();
    let grant = || {
        carol.grant_device(
            team,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
    };
    assert_eq!(grant().await.err(), Some(Error::Class("AlreadyMember")));
    assert_eq!(carol.events(&team).await.len(), events, "nothing is signed");
    carry(alice, carol, team).await;
    let again = grant().await.unwrap();
    carry(carol, alice, team).await;
    for device in [alice, carol] {
        assert_eq!(class_of(device, team, again).await, "Valid");
    }
}

/// Alice removes Bob and Carol sees it; Dan, an administrator who has not,
/// removes Bob too, while Carol grants him again. Carol signs her grant,
/// since Bob is out in her roster. It is concurrent with Dan's removal of
/// the member it grants, so wherever both meet it is void
/// (`TargetRemovedConcurrently`, roster.md, 3.5.2 What attacks what), and
/// Bob is out.
#[tokio::test]
async fn a_grant_beside_a_removal_not_seen_is_signed() {
    let scene = Scene::new().await;
    let (alice, bob, carol, team) = (&scene.alice, &scene.bob, &scene.carol, scene.team);
    let dan = device(&scene.clock, 5).await;
    scene.with_carol_administering().await;
    alice
        .grant_administrator(
            team,
            dan.public_keys().clone(),
            10,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carry(alice, &dan, team).await;
    carry(alice, carol, team).await;
    scene.remove_bob(alice).await;
    carry(alice, carol, team).await;
    let removal = scene.remove_bob(&dan).await;
    let again = carol
        .grant_device(
            team,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .expect("signed: Bob is out in Carol's roster");
    for _ in 0..2 {
        for (from, to) in [(carol, alice), (&dan, alice), (alice, carol), (alice, &dan)] {
            carry(from, to, team).await;
        }
    }
    for device in [alice, carol, &dan] {
        assert_eq!(class_of(device, team, removal).await, "Valid");
        assert_eq!(
            class_of(device, team, again).await,
            "TargetRemovedConcurrently"
        );
        assert_eq!(
            device
                .read(&team, |r| r.level_of(&bob.device_id()))
                .await
                .unwrap(),
            None
        );
    }
}
