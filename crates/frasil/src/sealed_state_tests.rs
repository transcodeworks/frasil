//! What a space's state is sealed to (keys.md, 3.10 Cascades, "What a state
//! is sealed to", and "Before the cascade"). Two administrators of the
//! project grant the team beside each other, one before a key change of
//! the team and one after it, each without holding the other's grant. The
//! later grant names the key change, so the principal the earlier grant
//! admitted is out of force; but the project's state is still sealed to its
//! grant key, which the device the key change removed holds. Until the
//! project has rotated, its candidates write nothing there, and the
//! response rotates. One key change settles it.
//!
//! Names: `project` grants `team`. Alice and Carol administer both, Bob is
//! removed from the team, Dave writes in the project and is no member of
//! the team (with guests, a guest of it, who cannot rotate the project).

use crate::advanced::{AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use crate::device::GRANT_NAMES_HEADS;
use crate::error::Error;
use crate::maintenance::Maintained;
use crate::write_state_tests::agrees;
use crate::{WriteState, WriteWait};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::sync::Arc;

/// A device, and what opens it again from its store.
struct Kept {
    engine: Engine,
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

async fn kept(clock: &Arc<ManualClock>, key: u8) -> Kept {
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (engine, sealed) = Engine::create(
        platform.clone(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device");
    engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    Kept {
        engine,
        platform,
        sealed: sealed.to_vec(),
        key,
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

/// Every device of each group takes what every other holds of its space.
async fn exchange(spaces: &[(EventId, &[&Engine])]) {
    for _ in 0..2 {
        for (space, holders) in spaces {
            for from in *holders {
                for to in *holders {
                    if !std::ptr::eq(*from, *to) {
                        carry(from, to, *space).await;
                    }
                }
            }
        }
    }
}

async fn write(device: &Engine, space: EventId, doc: &Opening, line: &str) -> crate::Result<()> {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), line).unwrap();
        })
        .await
        .map(|_| ())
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

/// The rotations of `granted` whose principals the current state of
/// `space` is sealed to, in force or not.
async fn sealed_to(device: &Engine, space: EventId, granted: EventId) -> Vec<EventId> {
    device
        .read(&space, |r| r.sealed_to(&granted))
        .await
        .unwrap_or_default()
}

fn rotations(signed: &[Maintained]) -> usize {
    signed.iter().filter(|m| m.rotation.is_some()).count()
}

fn deliveries(signed: &[Maintained]) -> usize {
    signed.iter().filter(|m| m.delivery.is_some()).count()
}

/// The team's key change between the two grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    /// Alice removes Bob from the team.
    Removal,
    /// Alice removes Bob, Carol writes a note in the team, and her grant
    /// names the team's heads, as one signed by an earlier version does.
    RemovalNamedByUnit,
    /// Alice removes Bob, and a checkpoint of the team takes effect.
    Checkpoint,
    /// Alice admits Gil to the team "with history".
    Admission,
    /// Alice admits Gil to the team "from now on".
    FromNowOn,
}

struct Scene {
    clock: Arc<ManualClock>,
    alice: Kept,
    carol: Engine,
    bob: Engine,
    dave: Engine,
    team: EventId,
    project: EventId,
    note: Opening,
    /// The team's grant rotation when Carol granted it.
    rotation: EventId,
}

impl Scene {
    /// Alice grants the team in the project, the team changes, and Carol,
    /// who does not hold Alice's grant, grants it after the change. Dave
    /// writes in the project and holds the team's log; everyone but Bob
    /// then exchanges both spaces.
    async fn new(change: Change) -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let alice = kept(&clock, 1).await;
        let bob = kept(&clock, 2).await.engine;
        let carol = kept(&clock, 3).await.engine;
        let dave = kept(&clock, 4).await.engine;
        let gil = kept(&clock, 5).await.engine;
        let a = &alice.engine;
        let with = HistoryMode::WithHistory;
        let team = a.create_space().await.unwrap();
        a.grant_administrator(team, carol.public_keys().clone(), 10, with, Via::Code)
            .await
            .unwrap();
        a.grant_device(
            team,
            bob.public_keys().clone(),
            Level::Write,
            with,
            Via::Code,
        )
        .await
        .unwrap();
        let project = a.create_space().await.unwrap();
        a.grant_administrator(project, carol.public_keys().clone(), 10, with, Via::Code)
            .await
            .unwrap();
        a.grant_device(
            project,
            dave.public_keys().clone(),
            Level::Write,
            with,
            Via::Code,
        )
        .await
        .unwrap();
        // Dave is also a guest of the team, at `read`: his grant there does
        // not propagate, so he holds none of the team's grant keys.
        #[cfg(feature = "ext-guests")]
        {
            let mut preset = frasil_space::ext_guests::Preset::new(Level::Read, [7; 16]);
            preset.via = Via::Code;
            a.grant_guest(team, dave.public_keys().clone(), &preset)
                .await
                .unwrap();
        }
        exchange(&[
            (team, &[a, &carol, &bob, &dave]),
            (project, &[a, &carol, &dave]),
        ])
        .await;
        // Alice's grant, which Carol does not hold when she makes hers.
        a.grant_space(project, team, Level::Write).await.unwrap();
        match change {
            Change::Removal | Change::RemovalNamedByUnit | Change::Checkpoint => {
                a.remove(team, MemberRef::device(bob.device_id()))
                    .await
                    .unwrap();
            }
            Change::Admission | Change::FromNowOn => {
                let history = if change == Change::Admission {
                    with
                } else {
                    HistoryMode::FromNowOn
                };
                a.grant_device(
                    team,
                    gil.public_keys().clone(),
                    Level::Write,
                    history,
                    Via::Code,
                )
                .await
                .unwrap();
            }
        }
        exchange(&[(team, &[a, &carol])]).await;
        if change == Change::Checkpoint {
            a.propose_checkpoint(team).await.unwrap();
            for _ in 0..3 {
                for (at, from) in [(&carol, a), (a, &carol)] {
                    carry(from, at, team).await;
                    at.acknowledge_checkpoint(team).await.unwrap();
                }
            }
        }
        let rotation = a
            .read(&team, |r| r.grant_current().unwrap().ids()[0])
            .await
            .unwrap();
        if change == Change::RemovalNamedByUnit {
            let team_note = carol.new_document().unwrap();
            write(&carol, team, &team_note, "team").await.unwrap();
            GRANT_NAMES_HEADS.with(|heads| heads.set(true));
        }
        carol
            .grant_space(project, team, Level::Write)
            .await
            .unwrap();
        GRANT_NAMES_HEADS.with(|heads| heads.set(false));
        let note = a.new_document().unwrap();
        let scene = Self {
            clock,
            alice,
            carol,
            bob,
            dave,
            team,
            project,
            note,
            rotation,
        };
        scene.live().await;
        scene
    }

    fn a(&self) -> &Engine {
        &self.alice.engine
    }

    fn admins(&self) -> [&Engine; 2] {
        [self.a(), &self.carol]
    }

    /// Alice, Carol and Dave exchange both spaces; Bob takes nothing.
    async fn live(&self) {
        let all = [self.a(), &self.carol, &self.dave];
        exchange(&[(self.team, &all), (self.project, &all)]).await;
    }

    /// Opens Alice again from her store.
    async fn restart_alice(&mut self) {
        let engine = Engine::open(
            self.alice.platform.clone(),
            &self.alice.sealed,
            &[self.alice.key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("Alice opened again");
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        self.alice.engine = engine;
        self.live().await;
    }

    /// `rounds` rounds of upkeep at Alice and Carol, past every rank
    /// delay, each one's work reaching the others before the next one's:
    /// the rotations and deliveries each round signed.
    async fn rounds(&self, rounds: usize) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        for _ in 0..rounds {
            self.clock.advance(200);
            let mut signed = Vec::new();
            for d in self.admins() {
                signed.push(d.maintain(self.project).await.unwrap());
                self.live().await;
            }
            out.push((rotations(&signed), deliveries(&signed)));
        }
        out
    }

    /// Whether `device` owes the project a response to the team that
    /// rotates and holds writing.
    async fn owes_rotation(&self, device: &Engine) -> bool {
        let state = device.lock().await;
        device
            .owed(&state, &self.project)
            .iter()
            .any(|o| o.granted == self.team && o.rotates)
    }

    /// After the one key change: only the team's newest principal is in
    /// force and sealed to, nothing is owed, and Alice writes again.
    async fn settled(&self) {
        for d in self.admins() {
            assert_eq!(in_force(d, self.project, self.team).await, [self.rotation]);
            assert_eq!(sealed_to(d, self.project, self.team).await, [self.rotation]);
            assert!(d.owed_responses(&self.project).await.is_empty());
        }
        write(self.a(), self.project, &self.note, " after")
            .await
            .expect("Alice writes after the rotation");
    }
}

/// The team's checkpoint between the grants: the later grant names it, so
/// only its principal is in force, but the project's state is still sealed
/// to the grant key from before it. Alice writes nothing in the project
/// until it rotates; one key change follows, and nothing after it.
#[tokio::test]
async fn a_second_grant_naming_the_teams_checkpoint_holds_writing_until_the_rotation() {
    let s = Scene::new(Change::Checkpoint).await;
    for d in s.admins() {
        assert_eq!(in_force(d, s.project, s.team).await, [s.rotation]);
        assert_eq!(sealed_to(d, s.project, s.team).await.len(), 2);
        let state = d.lock().await;
        let owed = d.owed(&state, &s.project);
        assert!(
            owed.iter().any(|o| o.checkpoint && o.rotates),
            "the checkpoint is owed: {owed:?}"
        );
    }
    assert!(matches!(
        write(s.a(), s.project, &s.note, " held").await,
        Err(Error::RotationDue)
    ));
    assert_eq!(s.rounds(4).await, [(1, 0), (0, 0), (0, 0), (0, 0)]);
    s.settled().await;
}

/// Bob's removal from the team between the grants, the team's newest
/// event when Carol granted it: the later grant names the removal, so the
/// earlier principal is out of force, but the project's state is still
/// sealed to its grant key, which Bob holds. The removal cost the project
/// Bob: Alice writes nothing there until it rotates, and one key change
/// follows, which Bob does not open.
#[tokio::test]
async fn a_second_grant_naming_a_removal_from_the_team_holds_writing_until_the_rotation() {
    let s = Scene::new(Change::Removal).await;
    let bob = s.bob.device_id().0;
    for d in s.admins() {
        let state = d.lock().await;
        let owed = d.owed(&state, &s.project);
        assert!(
            owed.iter().any(|o| o.rotates && o.lost.contains(&bob)),
            "the removal cost the project Bob: {owed:?}"
        );
    }
    // Every edit waits for the rotation, and the device is told so.
    assert!(!s.a().may_write(&s.project).await);
    assert!(s.a().may_sign(&s.project).await);
    let held = agrees(s.a(), s.project, write(s.a(), s.project, &s.note, " held")).await;
    assert_eq!(held, WriteState::Waiting(WriteWait::RotationDue));
    assert!(matches!(
        write(s.a(), s.project, &s.note, " held").await,
        Err(Error::RotationDue)
    ));
    assert_eq!(s.rounds(4).await, [(1, 0), (0, 0), (0, 0), (0, 0)]);
    s.settled().await;
    // Once the project has rotated, the wait has ended by itself.
    assert!(s.a().may_write(&s.project).await);
    let ready = agrees(s.a(), s.project, write(s.a(), s.project, &s.note, " after")).await;
    assert_eq!(ready, WriteState::Ready);
    carry(s.a(), &s.bob, s.project).await;
    let current = s
        .a()
        .read(&s.project, |r| r.current().unwrap().ids().to_vec())
        .await
        .unwrap();
    for rotation in current {
        assert!(
            !s.bob
                .read(&s.project, move |r| r.secrets_held(&rotation))
                .await
                .unwrap_or(false),
            "Bob opens nothing after the rotation"
        );
    }
}

/// While the team holds a space event by an administrator that Alice has
/// not judged, a write in the project during the hold reports that the
/// device must sync first (roster.md, 3.18 Handing out keys while an event
/// waits); once that hold's bound has passed, that the space must rotate.
/// The device is not write-ready throughout: every edit waits for the
/// rotation.
#[tokio::test]
async fn a_write_held_for_the_rotation_reports_an_unjudged_event_first() {
    let s = Scene::new(Change::Removal).await;
    let gil = kept(&s.clock, 5).await.engine;
    let hal = kept(&s.clock, 6).await.engine;
    s.carol
        .grant_device(
            s.team,
            gil.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    s.carol
        .grant_device(
            s.team,
            hal.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    // Alice takes Carol's second grant without the first, its parent.
    let last = s.carol.events(&s.team).await;
    let newest = s
        .carol
        .read(&s.team, |r| r.log().unwrap().heads().into_iter().next())
        .await
        .unwrap()
        .unwrap();
    let only: Vec<Vec<u8>> = last
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| e.id() == newest))
        .collect();
    let _ = s.a().ingest(s.team, only).await;
    assert!(!s.a().may_sign(&s.team).await, "an event of the team waits");
    assert!(!s.a().may_write(&s.project).await);
    let held = agrees(s.a(), s.project, write(s.a(), s.project, &s.note, " held")).await;
    assert_eq!(held, WriteState::Waiting(WriteWait::RotationDue));
    assert!(matches!(
        write(s.a(), s.project, &s.note, " held").await,
        Err(Error::SyncBeforeWriting)
    ));
    s.clock.advance(200);
    assert!(!s.a().may_write(&s.project).await);
    let held = agrees(s.a(), s.project, write(s.a(), s.project, &s.note, " held")).await;
    assert_eq!(held, WriteState::Waiting(WriteWait::RotationDue));
    assert!(matches!(
        write(s.a(), s.project, &s.note, " held").await,
        Err(Error::RotationDue)
    ));
}

/// Alice is opened again inside the hold: what her state is sealed to is
/// read again from the log, so she still writes nothing in the project
/// until it rotates, and one key change follows.
#[tokio::test]
async fn a_device_opened_again_inside_the_hold_still_holds_writing() {
    let mut s = Scene::new(Change::Removal).await;
    assert!(matches!(
        write(s.a(), s.project, &s.note, " held").await,
        Err(Error::RotationDue)
    ));
    s.restart_alice().await;
    assert!(s.owes_rotation(s.a()).await);
    assert!(matches!(
        write(s.a(), s.project, &s.note, " held").await,
        Err(Error::RotationDue)
    ));
    assert_eq!(s.rounds(4).await, [(1, 0), (0, 0), (0, 0), (0, 0)]);
    s.settled().await;
}

/// Dave writes in the project and is a guest of the team, so he cannot
/// make the rotation: he knows of the removal, but notices none of the
/// team's grant rotations. He writes nothing in the project until it has
/// rotated, as Alice does: a device that knows of a change that cost the
/// space a device holds back whether or not it can rotate (keys.md, 3.10
/// Cascades, "Before the cascade"). One key change follows, and he writes
/// again.
#[cfg(feature = "ext-guests")]
#[tokio::test]
async fn a_device_that_cannot_rotate_holds_writing_until_the_rotation() {
    for change in [Change::Removal, Change::Checkpoint] {
        let s = Scene::new(change).await;
        let bob = s.bob.device_id().0;
        {
            let state = s.dave.lock().await;
            let owed = s.dave.owed(&state, &s.project);
            assert!(
                owed.iter().any(|o| o.rotates && o.lost.contains(&bob)),
                "{change:?}: Dave knows the removal cost the project Bob: {owed:?}"
            );
        }
        for d in [&s.dave, s.a()] {
            assert!(
                matches!(
                    write(d, s.project, &s.note, " held").await,
                    Err(Error::RotationDue)
                ),
                "{change:?}"
            );
        }
        assert_eq!(s.rounds(4).await, [(1, 0), (0, 0), (0, 0), (0, 0)]);
        s.settled().await;
        write(&s.dave, s.project, &s.note, " again")
            .await
            .expect("Dave writes after the rotation");
    }
}

/// Carol's grant is signed as an earlier version signs it and names the
/// team's head, a unit written after Bob's removal: it names no rotation of
/// the team, so the principal the earlier grant admitted stays in force
/// beside the newer one. The removal cost the project Bob all the same:
/// Alice writes nothing there until it rotates, and one key change, which
/// names the team's grant rotation, leaves only the newer principal.
#[tokio::test]
async fn a_second_grant_naming_a_unit_after_a_removal_holds_writing_until_the_rotation() {
    let s = Scene::new(Change::RemovalNamedByUnit).await;
    let bob = s.bob.device_id().0;
    for d in s.admins() {
        assert_eq!(in_force(d, s.project, s.team).await.len(), 2);
        let state = d.lock().await;
        let owed = d.owed(&state, &s.project);
        assert!(
            owed.iter().any(|o| o.rotates && o.lost.contains(&bob)),
            "the removal cost the project Bob: {owed:?}"
        );
    }
    assert!(matches!(
        write(s.a(), s.project, &s.note, " held").await,
        Err(Error::RotationDue)
    ));
    assert_eq!(s.rounds(4).await, [(1, 0), (0, 0), (0, 0), (0, 0)]);
    s.settled().await;
}

/// An admission to the team between the grants, "with history" or "from
/// now on": the later grant names it, but every device the grant keys the
/// project's state is sealed to stand for is still in the team. Nothing was
/// lost, so no writing is held back. An admission "with history" calls for
/// no key change; one "from now on" for at most the break that answers it.
#[tokio::test]
async fn a_second_grant_naming_an_admission_to_the_team_holds_nothing() {
    for change in [Change::Admission, Change::FromNowOn] {
        let s = Scene::new(change).await;
        for d in s.admins() {
            let state = d.lock().await;
            let owed = d.owed(&state, &s.project);
            assert!(
                owed.iter().all(|o| o.lost.is_empty() && !o.checkpoint),
                "{change:?}: {owed:?}"
            );
        }
        write(s.a(), s.project, &s.note, " during")
            .await
            .unwrap_or_else(|e| panic!("{change:?}: {e:?}"));
        s.live().await;
        let rounds = s.rounds(4).await;
        let rotated: usize = rounds.iter().map(|(r, _)| r).sum();
        let most = usize::from(change == Change::FromNowOn);
        assert!(rotated <= most, "{change:?}: {rounds:?}");
        assert_eq!(rounds[3], (0, 0), "{change:?}: {rounds:?}");
        for d in s.admins() {
            assert!(d.owed_responses(&s.project).await.is_empty(), "{change:?}");
        }
    }
}

/// The project and the team grant each other, each grant made by an
/// administrator who did not hold the other's, and the project's ID is the
/// higher: its grant of the team does not count. Alice granted the team
/// before Bob's removal from it and Carol after, without holding Alice's
/// grant. Carol's grant names the removal, so the principal Alice's grant
/// admitted is out of force, and only the team's current one is in force:
/// nothing is left to retire. But the project's state is still sealed to
/// the earlier grant key, which Bob holds. Alice writes nothing in the
/// project until it rotates, and Bob opens nothing after (keys.md, 3.10
/// Cascades, "Grants that do not count").
#[tokio::test]
async fn a_second_grant_naming_a_removal_over_a_grant_that_does_not_count_holds_writing() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = kept(&clock, 1).await.engine;
    let bob = kept(&clock, 2).await.engine;
    let carol = kept(&clock, 3).await.engine;
    let with = HistoryMode::WithHistory;
    let x = alice.create_space().await.unwrap();
    let y = alice.create_space().await.unwrap();
    let (project, team) = if x > y { (x, y) } else { (y, x) };
    for space in [team, project] {
        alice
            .grant_administrator(space, carol.public_keys().clone(), 10, with, Via::Code)
            .await
            .unwrap();
    }
    alice
        .grant_device(
            team,
            bob.public_keys().clone(),
            Level::Write,
            with,
            Via::Code,
        )
        .await
        .unwrap();
    let note = alice.new_document().unwrap();
    write(&alice, project, &note, "start").await.unwrap();
    let admins = [&alice, &carol];
    exchange(&[(team, &[&alice, &carol, &bob]), (project, &admins)]).await;
    // Beside each other: neither holds the other's grant.
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    carol
        .grant_space(team, project, Level::Write)
        .await
        .unwrap();
    alice
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    exchange(&[(team, &admins)]).await;
    let rotation = alice
        .read(&team, |r| r.grant_current().unwrap().ids()[0])
        .await
        .unwrap();
    // Carol holds the team's grant of the project by now, so her client
    // would refuse this grant as closing a cycle (roster.md, 3.3). An
    // earlier version signs it, and with its notice and space wrap: the
    // histories this rule is for.
    crate::device::SIGN_UNCHECKED.with(|unchecked| unchecked.set(true));
    let granted = carol.grant_space(project, team, Level::Write).await;
    crate::device::SIGN_UNCHECKED.with(|unchecked| unchecked.set(false));
    granted.unwrap();
    exchange(&[(team, &admins), (project, &admins)]).await;
    let lost = bob.device_id().0;
    for d in admins {
        assert!(
            !d.read(&project, move |r| r.counts_grant(&team))
                .await
                .unwrap()
        );
        assert_eq!(in_force(d, project, team).await, [rotation]);
        assert_eq!(sealed_to(d, project, team).await.len(), 2);
        let state = d.lock().await;
        let owed = d.owed(&state, &project);
        assert!(
            owed.iter()
                .any(|o| o.retires && o.rotates && o.lost.contains(&lost)),
            "the project's state is sealed to a grant key Bob holds: {owed:?}"
        );
    }
    assert!(matches!(
        write(&alice, project, &note, " held").await,
        Err(Error::RotationDue)
    ));
    // Upkeep in both spaces: the team answers the project's key change
    // over its grant, which counts, and the project retires what that
    // leaves in force.
    let mut in_project = Vec::new();
    for _ in 0..6 {
        clock.advance(200);
        let mut signed = 0;
        for d in admins {
            for space in [project, team] {
                let done = d.maintain(space).await.unwrap();
                signed += usize::from(space == project && done.rotation.is_some());
                exchange(&[(team, &admins), (project, &admins)]).await;
            }
        }
        in_project.push(signed);
    }
    assert!(
        in_project.iter().sum::<usize>() <= 2 && in_project[3..].iter().all(|n| *n == 0),
        "at most two key changes of the project, then none: {in_project:?}"
    );
    for d in admins {
        assert!(d.owed_responses(&project).await.is_empty());
        assert!(d.owed_responses(&team).await.is_empty());
    }
    write(&alice, project, &note, " after")
        .await
        .expect("Alice writes after the rotation");
    carry(&alice, &bob, project).await;
    let current = alice
        .read(&project, |r| r.current().unwrap().ids().to_vec())
        .await
        .unwrap();
    for rotation in current {
        assert!(
            !bob.read(&project, move |r| r.secrets_held(&rotation))
                .await
                .unwrap_or(false),
            "Bob opens nothing after the rotation"
        );
    }
    let read = match bob.document(&project, &note.stream()).await {
        Ok(doc) => doc.get_text("body").to_string(),
        Err(_) => String::new(),
    };
    assert_eq!(read, "start", "Bob reads nothing written since");
}
