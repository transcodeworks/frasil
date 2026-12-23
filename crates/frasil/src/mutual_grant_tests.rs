//! Spaces that grant each other (roster.md, 3.3 Grants of spaces and
//! effective membership): of the grants on a cycle, the one by the space
//! with the highest ID does not count, and delivers nothing. Responses,
//! notices and sealing follow the grants that count (keys.md, 3.4 Notices
//! and space principals, and 3.10 Cascades), so after a change in any of
//! the spaces upkeep makes a bounded number of key changes and then none,
//! and nothing is sealed over the grant that does not count.
//!
//! Names, for two spaces: `team` and `project` grant each other. Alice and
//! Carol administer both, Hal writes in both, Frank and Bob write in the
//! team only, Ida in the project only, and Bob leaves the team. `high` is
//! the one of the two with the higher space ID, whose grant of `low` does
//! not count.

use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use crate::replica::RotationSecrets;
use crate::writer::{self, Sealing, SpaceEventPlan, SpacePrincipal};
use frasil_events::{EventId, Ref};
use frasil_space::{HistoryMode, Level, MemberRef, MemberType, Via};
use frasil_units::stream::Opening;
use std::collections::BTreeSet;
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

/// Signs at `by`, a member of both spaces, a response of `space` to
/// `granted` as upkeep made it before keys followed counted grants only:
/// a rotation that notices `granted`'s current grant rotation, names it,
/// and seals a space wrap to it and to every other principal in force,
/// whether or not the grant counts.
async fn answer_as_before(by: &Engine, space: EventId, granted: EventId) -> EventId {
    let mut guard = by.lock().await;
    let state = &mut *guard;
    by.publish_own_lists(state, space).await.unwrap();
    let (notice, _) = by.notice_of(state, &granted).unwrap();
    let replica = state.replicas.get(&space).unwrap();
    let mut principals: Vec<SpacePrincipal> = replica
        .principals()
        .iter()
        .filter(|(t, ..)| *t != granted)
        .map(|(t, r, public, level)| SpacePrincipal {
            space: *t,
            rotation: *r,
            public: public.clone(),
            writes: *level >= Level::Write,
        })
        .collect();
    principals.push(SpacePrincipal {
        space: granted,
        rotation: notice.rotation,
        public: notice.public.clone(),
        writes: true,
    });
    let refs = vec![Ref {
        log: granted,
        id: notice.rotation,
    }];
    let grant_rotation = replica.propagates(&by.device_id()) && Engine::draws_grant(replica);
    let (seq, prev) = Engine::next(state, &space, &by.device_id());
    let parents = replica.parents(prev);
    let cuts = replica.cuts_for(&parents).unwrap();
    let signed = writer::space_event(
        by.platform(),
        by.signer(),
        SpaceEventPlan {
            space,
            seq,
            prev,
            parents,
            cuts,
            checkpoint: None,
            changes: None,
            sealing: Sealing::Rotate {
                fresh: writer::Fresh::draw(by.platform()).unwrap(),
                is_break: false,
                grant_rotation,
                recipients: by.recipients_after(replica, &[], &state.lists, &state.replicas),
                removed: Vec::new(),
                previous: Engine::held_state(replica).ok(),
                previous_grant: Engine::held_grant(replica),
            },
            refs,
            twin: None,
            notices: vec![notice],
            principals,
            grantless: !Engine::draws_grant(replica),
        },
    )
    .unwrap();
    let rotation = signed.fresh.as_ref().map(|fresh| RotationSecrets {
        content: Some(fresh.content.clone()),
        upload: Some(fresh.upload.clone()),
        grant: signed.grant_rotation.then(|| fresh.grant.clone()),
    });
    by.commit_own(state, space, &signed.signed, rotation)
        .await
        .unwrap()
}

/// Devices, spaces, which devices hold each space's log, and who is
/// online. Every device runs upkeep in every space whose log it holds.
struct World {
    clock: Arc<ManualClock>,
    devices: Vec<Engine>,
    spaces: Vec<EventId>,
    /// By space, the devices that hold its log: each that reaches the
    /// space, or reached it once, and each that holds the log of a space
    /// granting it ([`World::spread`]).
    holders: Vec<BTreeSet<usize>>,
    /// Devices that never take a space's log, by space and device.
    barred: Vec<(usize, usize)>,
    /// The devices online.
    live: Vec<usize>,
}

/// What one round of upkeep signed: rotations by space, and deliveries.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Round {
    rotations: Vec<usize>,
    deliveries: usize,
}

impl Round {
    fn quiet(&self) -> bool {
        self.deliveries == 0 && self.rotations.iter().all(|r| *r == 0)
    }
}

impl World {
    fn new(clock: Arc<ManualClock>, devices: Vec<Engine>) -> Self {
        let live = (0..devices.len()).collect();
        Self {
            clock,
            devices,
            spaces: Vec::new(),
            holders: Vec::new(),
            barred: Vec::new(),
            live,
        }
    }

    /// Adds a space made by device 0, which alone holds it.
    async fn create(&mut self) -> EventId {
        let space = self.devices[0].create_space().await.unwrap();
        self.spaces.push(space);
        self.holders.push(BTreeSet::from([0]));
        space
    }

    /// Every device that reaches a space, as device 0 sees it, takes the
    /// space's log and keeps it, and the logs of the spaces it grants; then
    /// the logs are exchanged. A device keeps a log it held once, as a
    /// device keeps one after it no longer reaches the space.
    async fn spread(&mut self) {
        self.exchange().await;
        for (i, space) in self.spaces.iter().enumerate() {
            for (at, device) in self.devices.iter().enumerate() {
                let reaches = self.devices[0]
                    .read(space, |r| r.level_of(&device.device_id()).is_some())
                    .await
                    .unwrap_or(false);
                if reaches && !self.barred.contains(&(i, at)) {
                    self.holders[i].insert(at);
                }
            }
        }
        // A device that holds a space's log also takes the logs of the
        // spaces that space grants, and theirs in turn, which its replica
        // reads (roster.md, 3.1): their events reach it cited in refs and in
        // `frasil:granted` units (admission.md, 3.13), whether or not it
        // reaches those spaces. Who holds what does not hang on how device 0
        // judged a space at one moment of the setup.
        let mut grants: Vec<Vec<usize>> = Vec::new();
        for space in &self.spaces {
            let named: Vec<EventId> = self.devices[0]
                .read(space, |r| {
                    r.roster()
                        .members_in()
                        .filter(|(m, _)| m.kind == MemberType::Space)
                        .map(|(m, _)| EventId(m.id))
                        .collect()
                })
                .await
                .unwrap_or_default();
            grants.push(
                named
                    .iter()
                    .filter_map(|id| self.spaces.iter().position(|s| s == id))
                    .collect(),
            );
        }
        loop {
            let mut more = false;
            for (i, granted) in grants.iter().enumerate() {
                for at in self.holders[i].clone() {
                    for &j in granted {
                        if !self.barred.contains(&(j, at)) && self.holders[j].insert(at) {
                            more = true;
                        }
                    }
                }
            }
            if !more {
                break;
            }
        }
        self.exchange().await;
    }

    /// The online holders of every space exchange its log.
    async fn exchange(&self) {
        for _ in 0..2 {
            for (space, holders) in self.spaces.iter().zip(&self.holders) {
                let online: Vec<usize> = holders
                    .iter()
                    .copied()
                    .filter(|d| self.live.contains(d))
                    .collect();
                for from in &online {
                    for to in &online {
                        if from != to {
                            carry(&self.devices[*from], &self.devices[*to], *space).await;
                        }
                    }
                }
            }
        }
    }

    /// One round of upkeep, after the clock passed every rank delay: each
    /// online device in turn, in each space whose log it holds, and what it
    /// signed reaches the others before the next one's upkeep.
    async fn round(&self) -> Round {
        self.clock.advance(200);
        let mut out = Round {
            rotations: vec![0; self.spaces.len()],
            deliveries: 0,
        };
        for at in &self.live {
            for (i, space) in self.spaces.iter().enumerate() {
                if !self.holders[i].contains(at) {
                    continue;
                }
                if let Ok(done) = self.devices[*at].maintain(*space).await {
                    out.rotations[i] += usize::from(done.rotation.is_some());
                    out.deliveries += usize::from(done.delivery.is_some());
                }
                self.exchange().await;
            }
        }
        out
    }

    /// `rounds` rounds of upkeep.
    async fn rounds(&self, rounds: usize) -> Vec<Round> {
        let mut out = Vec::new();
        for _ in 0..rounds {
            out.push(self.round().await);
        }
        out
    }

    /// The responses online devices owe that they could make: in a space
    /// where they write, to a space where they propagate.
    async fn owed_anywhere(&self) -> Vec<(usize, usize, EventId)> {
        let mut out = Vec::new();
        for at in &self.live {
            let device = &self.devices[*at];
            let me = device.device_id();
            for (i, space) in self.spaces.iter().enumerate() {
                if !self.holders[i].contains(at) {
                    continue;
                }
                let writes = device
                    .read(space, |r| r.level_of(&me) >= Some(Level::Write))
                    .await
                    .unwrap_or(false);
                if !writes {
                    continue;
                }
                for (granted, _) in device.owed_responses(space).await {
                    let propagates = device
                        .read(&granted, |r| r.propagates(&me))
                        .await
                        .unwrap_or(false);
                    if propagates {
                        out.push((*at, i, granted));
                    }
                }
            }
        }
        out
    }
}

/// A device that writes in a space only directly, and holds no log of a
/// space it grants, cannot judge a response made there by a device that
/// reaches the space only through that grant, and may rotate beside it:
/// one key change more for each such response, as beside any grant of a
/// space. The lower space of a pair answers at most twice: the change in
/// the higher space, then its retiring key change.
const BESIDE: usize = 2;

/// The key changes of `rounds`, every space together.
fn key_changes(rounds: &[Round]) -> usize {
    rounds
        .iter()
        .map(|r| r.rotations.iter().sum::<usize>())
        .sum()
}

/// Asserts that `rounds` end with `quiet` rounds that sign nothing, after
/// at most `most` key changes, and that nothing is owed then.
async fn settled(world: &World, rounds: &[Round], most: usize, quiet: usize, what: &str) {
    assert!(
        rounds.len() > quiet && rounds[rounds.len() - quiet..].iter().all(Round::quiet),
        "{what}: upkeep goes quiet: {rounds:?}"
    );
    assert!(
        key_changes(rounds) <= most,
        "{what}: at most {most} key changes: {rounds:?}"
    );
    let owed = world.owed_anywhere().await;
    assert!(owed.is_empty(), "{what}: nothing is owed: {owed:?}");
}

// ------------------------------------------------------------ two spaces

const ALICE: usize = 0;
const CAROL: usize = 1;
const HAL: usize = 2;
const FRANK: usize = 3;
const BOB: usize = 4;
const IDA: usize = 5;

/// A team and a project that grant each other, everyone holding both.
struct Pair {
    world: World,
    team: EventId,
    project: EventId,
    /// The one whose grant of the other does not count.
    high: EventId,
    low: EventId,
    note: Opening,
    notes: Opening,
}

/// A change in one of the spaces.
#[derive(Debug, Clone, Copy)]
enum Cause {
    /// Alice removes Bob from the team.
    RemovalInTeam,
    /// Carol heals the project's keys.
    HealOfProject,
    /// A checkpoint of the project takes effect.
    CheckpointOfProject,
    /// A checkpoint of the team takes effect.
    CheckpointOfTeam,
}

impl Cause {
    /// Whether the cause is a checkpoint. Writing after one is left to the
    /// checkpoint tests.
    fn checkpoints(self) -> bool {
        matches!(self, Self::CheckpointOfProject | Self::CheckpointOfTeam)
    }
}

impl Pair {
    /// With the team's ID higher than the project's when `team_high`.
    async fn new(team_high: bool) -> Self {
        Self::made(team_high, true).await
    }

    /// [`Self::new`] when `beside`. Otherwise Alice signs both grants, the
    /// second after the first has spread, as a client that does not check
    /// its grants signs it: the grant that closes the cycle then carries a
    /// notice and a space wrap whichever space has the higher ID.
    async fn made(team_high: bool, beside: bool) -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let mut devices = Vec::new();
        for key in [1, 3, 7, 6, 2, 8] {
            devices.push(device(&clock, key).await);
        }
        let mut world = World::new(clock, devices);
        let x = world.create().await;
        let y = world.create().await;
        let (team, project) = if (x > y) == team_high { (x, y) } else { (y, x) };
        world.spaces = vec![team, project];
        let with = HistoryMode::WithHistory;
        let alice = &world.devices[ALICE];
        for space in [team, project] {
            alice
                .grant_administrator(
                    space,
                    world.devices[CAROL].public_keys().clone(),
                    10,
                    with,
                    Via::Code,
                )
                .await
                .unwrap();
        }
        for (space, at) in [
            (team, HAL),
            (team, FRANK),
            (team, BOB),
            (project, HAL),
            (project, IDA),
        ] {
            alice
                .grant_device(
                    space,
                    world.devices[at].public_keys().clone(),
                    Level::Write,
                    with,
                    Via::Code,
                )
                .await
                .unwrap();
        }
        let note = alice.new_document().unwrap();
        let notes = alice.new_document().unwrap();
        assert!(write(alice, project, &note, "start").await);
        assert!(write(alice, team, &notes, "start").await);
        world.spread().await;
        // Alice and Carol each grant one space in the other before either
        // sees the other's grant: a client signs no grant that closes a
        // cycle in its own view (roster.md, 3.3).
        world.devices[ALICE]
            .grant_space(project, team, Level::Write)
            .await
            .unwrap();
        if beside {
            world.devices[CAROL]
                .grant_space(team, project, Level::Write)
                .await
                .unwrap();
        } else {
            world.spread().await;
            crate::device::SIGN_UNCHECKED.with(|unchecked| unchecked.set(true));
            let closed = world.devices[ALICE]
                .grant_space(team, project, Level::Write)
                .await;
            crate::device::SIGN_UNCHECKED.with(|unchecked| unchecked.set(false));
            closed.unwrap();
        }
        world.spread().await;
        let (high, low) = if team > project {
            (team, project)
        } else {
            (project, team)
        };
        Self {
            world,
            team,
            project,
            high,
            low,
            note,
            notes,
        }
    }

    fn at(&self, device: usize) -> &Engine {
        &self.world.devices[device]
    }

    /// The device that reaches `low` only through `low`'s grant of `high`,
    /// which counts: Frank when the team is `high`, Ida otherwise.
    fn through_low_grant(&self) -> usize {
        if self.high == self.team { FRANK } else { IDA }
    }

    async fn checkpoint(&self, space: EventId) {
        let (alice, carol) = (self.at(ALICE), self.at(CAROL));
        alice.propose_checkpoint(space).await.unwrap();
        for _ in 0..3 {
            for (at, from) in [(carol, alice), (alice, carol)] {
                carry(from, at, space).await;
                let _ = at.acknowledge_checkpoint(space).await;
            }
        }
        self.world.exchange().await;
        assert!(
            alice
                .checkpoint_status(&space)
                .await
                .unwrap()
                .in_effect
                .is_some(),
            "the checkpoint is in effect"
        );
    }

    async fn cause(&mut self, cause: Cause) {
        match cause {
            Cause::RemovalInTeam => {
                self.at(ALICE)
                    .remove(self.team, MemberRef::device(self.at(BOB).device_id()))
                    .await
                    .unwrap();
                self.world.live.retain(|d| *d != BOB);
                self.world.exchange().await;
            }
            Cause::HealOfProject => {
                let carol = self.at(CAROL);
                let mut state = carol.lock().await;
                carol
                    .rotate(&mut state, self.project, &[], false)
                    .await
                    .unwrap();
                drop(state);
                self.world.exchange().await;
            }
            Cause::CheckpointOfProject => self.checkpoint(self.project).await,
            Cause::CheckpointOfTeam => self.checkpoint(self.team).await,
        }
    }

    /// No device seals anything over the grant that does not count: no
    /// principal of `low` is in force in `high` at any device online, and
    /// the rotations of `high`'s current state carry no space wrap.
    async fn nothing_sealed_to_low(&self, what: &str) {
        for at in self.reaching(self.high).await {
            assert!(
                in_force(self.at(at), self.high, self.low).await.is_empty(),
                "{what}: no principal of the lower space is in force in the higher at {at}"
            );
        }
        let space_wraps = self
            .at(ALICE)
            .read(&self.high, |r| {
                let current = r.current().map(|s| s.ids().to_vec()).unwrap_or_default();
                current
                    .iter()
                    .filter_map(|id| r.event(*id))
                    .filter_map(crate::replica::visible)
                    .flat_map(|visible| visible.deliveries)
                    .map(|delivery| delivery.space_wraps.len())
                    .sum::<usize>()
            })
            .await
            .unwrap();
        assert_eq!(
            space_wraps, 0,
            "{what}: the higher space's current state carries no space wrap"
        );
    }

    /// The devices online that reach `space`, as Alice sees it.
    async fn reaching(&self, space: EventId) -> Vec<usize> {
        let mut out = Vec::new();
        for at in &self.world.live {
            let device = self.at(*at).device_id();
            if self
                .at(ALICE)
                .read(&space, |r| r.level_of(&device).is_some())
                .await
                .unwrap_or(false)
            {
                out.push(*at);
            }
        }
        out
    }

    /// Writing goes on in both spaces, and the device that reaches `low`
    /// through its grant of `high` reads what is written there.
    async fn writing_goes_on(&self, what: &str) {
        let (low_doc, high_doc) = if self.low == self.team {
            (&self.notes, &self.note)
        } else {
            (&self.note, &self.notes)
        };
        assert!(
            write(self.at(ALICE), self.low, low_doc, " later").await,
            "{what}: Alice writes in the lower space"
        );
        assert!(
            write(self.at(ALICE), self.high, high_doc, " later").await,
            "{what}: Alice writes in the higher space"
        );
        self.world.exchange().await;
        assert_eq!(
            text(self.at(self.through_low_grant()), self.low, low_doc).await,
            "start later",
            "{what}: the lower space's grant of the higher one delivers its keys"
        );
    }
}

/// A change in a pair, in both orders of their IDs: upkeep settles after a
/// bounded number of key changes, nothing is sealed over the grant that
/// does not count, and writing goes on.
async fn pair_settles(cause: Cause, most: usize) {
    pair_made_settles(cause, most, true).await;
}

/// [`pair_settles`] for a pair made beside each other when `beside`, and
/// otherwise in sequence by a client that does not check its grants.
async fn pair_made_settles(cause: Cause, most: usize, beside: bool) {
    for team_high in [true, false] {
        let mut pair = Pair::made(team_high, beside).await;
        let quiet = pair.world.rounds(2).await;
        assert!(
            quiet.iter().all(Round::quiet),
            "a pair alone signs nothing: {quiet:?}"
        );
        pair.cause(cause).await;
        let rounds = pair.world.rounds(8).await;
        let what = format!("{cause:?}, team high {team_high}");
        settled(&pair.world, &rounds, most, 3, &what).await;
        let high = usize::from(pair.high == pair.project);
        let in_high: usize = rounds.iter().map(|r| r.rotations[high]).sum();
        assert!(
            in_high <= 1,
            "{what}: at most the retiring key change in the higher space: {rounds:?}"
        );
        pair.nothing_sealed_to_low(&what).await;
        if !cause.checkpoints() {
            pair.writing_goes_on(&what).await;
        }
    }
}

#[tokio::test]
async fn a_pair_that_grants_each_other_settles_after_a_removal_in_the_team() {
    pair_settles(Cause::RemovalInTeam, 3 + BESIDE).await;
}

/// A pair whose cycle one device closed in sequence, as a client that does
/// not check its grants signs it, settles as one closed by two
/// administrators beside each other.
#[tokio::test]
async fn a_pair_closed_in_sequence_settles_after_a_removal_in_the_team() {
    pair_made_settles(Cause::RemovalInTeam, 3 + BESIDE, false).await;
}

#[tokio::test]
async fn a_pair_that_grants_each_other_settles_after_a_heal_of_the_project() {
    pair_settles(Cause::HealOfProject, 3 + BESIDE).await;
}

#[tokio::test]
async fn a_pair_that_grants_each_other_settles_after_a_checkpoint_of_the_project() {
    pair_settles(Cause::CheckpointOfProject, 3 + BESIDE).await;
}

#[tokio::test]
async fn a_pair_that_grants_each_other_settles_after_a_checkpoint_of_the_team() {
    pair_settles(Cause::CheckpointOfTeam, 3 + BESIDE).await;
}

/// A pair whose higher space answered the lower one as upkeep did before
/// keys followed counted grants only, sealing its state to the lower
/// space: once the lower space answers, the higher one changes its key
/// once more, which leaves no principal of the lower space in force, and
/// from then on the pair settles with no key change in the higher space
/// but its own, after `cause`. In both orders of the two spaces' IDs.
async fn retires_once(cause: Cause) {
    for team_high in [true, false] {
        let mut pair = Pair::new(team_high).await;
        let what = format!("{cause:?}, team high {team_high}");
        let high = usize::from(pair.high == pair.project);
        // The lower space changes its key, and Hal answers it in the
        // higher space before anyone else runs upkeep.
        {
            let carol = pair.at(CAROL);
            let mut state = carol.lock().await;
            carol
                .rotate(&mut state, pair.low, &[], false)
                .await
                .unwrap();
        }
        pair.world.exchange().await;
        answer_as_before(pair.at(HAL), pair.high, pair.low).await;
        pair.world.exchange().await;
        let low_now = pair
            .at(ALICE)
            .read(&pair.low, |r| r.grant_current().unwrap().ids()[0])
            .await
            .unwrap();
        assert_eq!(
            in_force(pair.at(ALICE), pair.high, pair.low).await,
            vec![low_now],
            "{what}: the answer admitted a principal of the lower space"
        );
        let rounds = pair.world.rounds(8).await;
        settled(&pair.world, &rounds, 3 + BESIDE, 3, &what).await;
        let in_high: usize = rounds.iter().map(|r| r.rotations[high]).sum();
        assert_eq!(in_high, 1, "{what}: one retiring key change: {rounds:?}");
        pair.nothing_sealed_to_low(&what).await;
        pair.cause(cause).await;
        let rounds = pair.world.rounds(8).await;
        settled(&pair.world, &rounds, 3 + BESIDE, 3, &what).await;
        let in_high: usize = rounds.iter().map(|r| r.rotations[high]).sum();
        assert_eq!(in_high, 0, "{what}: nothing more to retire: {rounds:?}");
        pair.nothing_sealed_to_low(&what).await;
        if !cause.checkpoints() {
            pair.writing_goes_on(&what).await;
        }
    }
}

#[tokio::test]
async fn a_pair_answered_over_the_grant_that_does_not_count_retires_it_once_before_a_removal() {
    retires_once(Cause::RemovalInTeam).await;
}

#[tokio::test]
async fn a_pair_answered_over_the_grant_that_does_not_count_retires_it_once_before_a_heal() {
    retires_once(Cause::HealOfProject).await;
}

#[tokio::test]
async fn a_pair_answered_over_the_grant_that_does_not_count_retires_it_once_before_a_checkpoint() {
    retires_once(Cause::CheckpointOfProject).await;
}

// ---------------------------------------------------------- three spaces

/// Three spaces in a cycle, `a` grants `b`, `b` grants `c` and `c` grants
/// `a`, with `a`'s ID the highest: its grant of `b` does not count. Alice
/// administers all three and Hal writes in all three; Dan writes in `a`,
/// Eve in `b`, Gus in `c` and Bob in `bob_in`, which he then leaves. With
/// `partial`, Frank writes in `a` and `b` and holds only their logs: he
/// sees no cycle, and takes `a`'s grant of `b` as one that counts.
struct Cycle {
    world: World,
    a: EventId,
    b: EventId,
}

const DAN: usize = 3;
const EVE: usize = 4;
const GUS: usize = 5;
const CYCLE_BOB: usize = 6;
const CYCLE_FRANK: usize = 7;

impl Cycle {
    async fn new(bob_in: usize, partial: bool) -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let mut devices = Vec::new();
        for key in [1, 3, 7, 9, 10, 11, 2, 6] {
            devices.push(device(&clock, key).await);
        }
        let mut world = World::new(clock, devices);
        for _ in 0..3 {
            world.create().await;
        }
        // `a` first: the highest ID.
        let mut order: Vec<usize> = (0..3).collect();
        order.sort_unstable_by(|x, y| world.spaces[*y].cmp(&world.spaces[*x]));
        world.spaces = order.iter().map(|i| world.spaces[*i]).collect();
        let spaces = world.spaces.clone();
        let with = HistoryMode::WithHistory;
        let mut members: Vec<(usize, usize)> = vec![
            (0, HAL),
            (1, HAL),
            (2, HAL),
            (0, DAN),
            (1, EVE),
            (2, GUS),
            (bob_in, CYCLE_BOB),
        ];
        if partial {
            members.extend([(0, CYCLE_FRANK), (1, CYCLE_FRANK)]);
            world.barred.push((2, CYCLE_FRANK));
        } else {
            world.live.retain(|d| *d != CYCLE_FRANK);
            world
                .barred
                .extend((0..3).map(|space| (space, CYCLE_FRANK)));
        }
        // Carol writes in `a` and administers the third space, for the
        // grant that closes the cycle: a client signs none that closes one
        // in its own view (roster.md, 3.3), so she signs it before she sees
        // Alice's grants, and Alice signs hers before she sees Carol's.
        members.push((0, CAROL));
        for (space, at) in members {
            world.devices[ALICE]
                .grant_device(
                    spaces[space],
                    world.devices[at].public_keys().clone(),
                    Level::Write,
                    with,
                    Via::Code,
                )
                .await
                .unwrap();
        }
        world.devices[ALICE]
            .grant_administrator(
                spaces[2],
                world.devices[CAROL].public_keys().clone(),
                10,
                with,
                Via::Code,
            )
            .await
            .unwrap();
        world.spread().await;
        world.devices[CAROL]
            .grant_space(spaces[2], spaces[0], Level::Write)
            .await
            .unwrap();
        for (from, to) in [(0, 1), (1, 2)] {
            world.devices[ALICE]
                .grant_space(spaces[from], spaces[to], Level::Write)
                .await
                .unwrap();
        }
        world.spread().await;
        // Carol is not part of what follows.
        world.live.retain(|d| *d != CAROL);
        Self {
            world,
            a: spaces[0],
            b: spaces[1],
        }
    }

    async fn remove_bob(&mut self, from: usize) {
        let bob = MemberRef::device(self.world.devices[CYCLE_BOB].device_id());
        self.world.devices[ALICE]
            .remove(self.world.spaces[from], bob)
            .await
            .unwrap();
        self.world.live.retain(|d| *d != CYCLE_BOB);
        self.world.exchange().await;
    }
}

/// Three spaces in a cycle settle after a removal in the space `bob_in`,
/// and no principal of `b` is in force in `a`, whose grant of it does not
/// count.
async fn cycle_settles(bob_in: usize) {
    let mut cycle = Cycle::new(bob_in, false).await;
    let quiet = cycle.world.rounds(2).await;
    assert!(
        quiet.iter().all(Round::quiet),
        "a cycle alone signs nothing: {quiet:?}"
    );
    cycle.remove_bob(bob_in).await;
    let what = format!("a removal in space {bob_in}");
    // Every device online that holds a roster of the cycle holds all
    // three, so all of them judge the same grant as the one that does
    // not count.
    let holds = |at: &usize| cycle.world.holders.iter().any(|h| h.contains(at));
    for (i, holders) in cycle.world.holders.iter().enumerate() {
        for at in cycle.world.live.iter().filter(|at| holds(at)) {
            assert!(
                holders.contains(at),
                "{what}: device {at} holds the log of space {i}"
            );
        }
    }
    let rounds = cycle.world.rounds(10).await;
    // Around the cycle, the two spaces whose grants count each answer
    // twice, before and after the retiring key change.
    settled(&cycle.world, &rounds, 5 + 2 * BESIDE, 3, &what).await;
    for at in &cycle.world.live {
        let me = cycle.world.devices[*at].device_id();
        let reaches = cycle.world.devices[ALICE]
            .read(&cycle.a, |r| r.level_of(&me).is_some())
            .await
            .unwrap_or(false);
        if !reaches {
            continue;
        }
        assert!(
            in_force(&cycle.world.devices[*at], cycle.a, cycle.b)
                .await
                .is_empty(),
            "{what}: no principal over the grant that does not count at {at}"
        );
    }
}

#[tokio::test]
async fn three_spaces_in_a_cycle_settle_after_a_removal_in_the_first() {
    cycle_settles(0).await;
}

#[tokio::test]
async fn three_spaces_in_a_cycle_settle_after_a_removal_in_the_second() {
    cycle_settles(1).await;
}

#[tokio::test]
async fn three_spaces_in_a_cycle_settle_after_a_removal_in_the_third() {
    cycle_settles(2).await;
}

/// A device that holds two of the three rosters of a cycle sees no cycle,
/// and takes as counted a grant the others do not count. After a removal
/// in the space that grant names, key changes settle all the same. Its
/// view of that space stops at the events it cannot judge without the
/// third log, so it may go on delivering there; once it holds the third
/// log too, upkeep goes quiet everywhere.
#[tokio::test]
async fn a_device_that_holds_two_of_three_rosters_in_a_cycle_settles() {
    let mut cycle = Cycle::new(1, true).await;
    let quiet = cycle.world.rounds(2).await;
    assert!(
        quiet.iter().all(Round::quiet),
        "a cycle alone signs nothing: {quiet:?}"
    );
    cycle.remove_bob(1).await;
    let rounds = cycle.world.rounds(14).await;
    let what = "two of three rosters";
    assert!(
        rounds[rounds.len() - 3..]
            .iter()
            .all(|r| r.rotations.iter().all(|n| *n == 0)),
        "{what}: key changes settle: {rounds:?}"
    );
    // The device that sees no cycle answers in the highest space too, which
    // the others then retire: more key changes than with every roster
    // held, and still a bounded number.
    assert!(
        key_changes(&rounds) <= 9 + 3 * BESIDE,
        "{what}: at most {} key changes: {rounds:?}",
        9 + 3 * BESIDE
    );
    cycle.world.barred.clear();
    cycle.world.spread().await;
    let after = cycle.world.rounds(8).await;
    settled(&cycle.world, &after, 3, 3, "the third roster held").await;
}
