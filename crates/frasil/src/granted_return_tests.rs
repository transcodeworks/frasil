//! The answer to a granted space after a key change of the granting space
//! that carries no valid notice for it (keys.md, 3.10 Cascades, "The
//! response"). Such a key change is valid: it names the granted space's
//! heads in its sealed refs and seals to the devices its author reaches,
//! so no principal of the granted space is in force after it. The granted
//! space's members that reach the space only through the grant cannot
//! open it until a response brings the granted space back.
//!
//! Names: `project` grants `team`. Alice and Hal are members of both,
//! Carol administers both, Frank reaches the project only through the
//! team, and Bob is removed from the team.

use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use crate::maintenance::Maintained;
use crate::replica::RotationSecrets;
use crate::writer::{self, Sealing, SpaceEventPlan, SpacePrincipal};
use frasil_events::{EventId, Ref};
use frasil_keys::body::Notice;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::collections::BTreeSet;
use std::sync::Arc;

/// Signs at `by` a key change of `space` that seals nothing to `granted`:
/// a rotation whose sealed refs name `granted`'s citable heads, whose
/// wraps go to the devices and the other principals `by` reaches as
/// `rotate` makes them, and whose notice for `granted` names a fresh
/// X-Wing public key whose secret half nobody holds, so that it admits no
/// principal. A key event that names a granted space's events and carries
/// no notice for it is void (keys.md, 3.4, `NoticeRequired`).
async fn rotate_sealing_nothing_to(by: &Engine, space: EventId, granted: EventId) -> EventId {
    rotate_with_failed_notice(by, space, granted, false).await
}

/// As [`rotate_sealing_nothing_to`]; with `valid_too`, the event carries
/// after that notice a second one for the same rotation, which names the
/// rotation's grant key, and a space wrap to it.
async fn rotate_with_failed_notice(
    by: &Engine,
    space: EventId,
    granted: EventId,
    valid_too: bool,
) -> EventId {
    let mut guard = by.lock().await;
    let state = &mut *guard;
    by.publish_own_lists(state, space).await.unwrap();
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
    let other = state.replicas.get(&granted).unwrap();
    // The granted space's heads, and its grant rotation, as a response
    // names it: an event after it that is no rotation puts no principal
    // out of force.
    let mut refs: Vec<Ref> = other
        .citable_heads()
        .into_iter()
        .chain(other.grant_current().unwrap().ids().iter().copied())
        .map(|id| Ref { log: granted, id })
        .collect();
    refs.sort_by_key(|a| (a.log.0, a.id.0));
    refs.dedup();
    let seed = by.platform().draw::<32>().unwrap();
    let mut notices = vec![Notice {
        space: granted,
        rotation: other.grant_current().unwrap().ids()[0],
        public: Box::new(frasil_crypto::wrap::xwing_public(&seed)),
        from_now_on: false,
    }];
    if valid_too {
        let (notice, _) = by.notice_of(state, &granted).unwrap();
        principals.push(SpacePrincipal {
            space: granted,
            rotation: notice.rotation,
            public: notice.public.clone(),
            writes: true,
        });
        notices.push(notice);
    }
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
            notices,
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

async fn device(clock: &Arc<ManualClock>, key: u8) -> Engine {
    kept_device(clock, key).await.0
}

/// A device, its platform and its sealed keys, which open it again.
async fn kept_device(clock: &Arc<ManualClock>, key: u8) -> (Engine, Platform, Vec<u8>) {
    let platform = Platform::memory().with_clock(clock.clone());
    let (engine, sealed) = Engine::create(
        platform.clone(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device");
    engine.set_checkpoint_policy(crate::CheckpointPolicy::MANUAL.forgetting(false));
    (engine, platform, sealed.to_vec())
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

/// The verdict on `id` at `device`: `Valid`, a class name, or why none.
async fn class_of(device: &Engine, space: EventId, id: EventId) -> String {
    device
        .read(&space, |r| {
            if !r.holds(id) {
                return "absent".to_owned();
            }
            match r.status(&id) {
                None => "unjudged".to_owned(),
                Some(status) => status.class().map_or("Valid".to_owned(), |class| {
                    frasil_base::errors::Class::name(class).to_owned()
                }),
            }
        })
        .await
        .unwrap_or_else(|_| "no replica".to_owned())
}

async fn state_ids(device: &Engine, space: EventId) -> Vec<EventId> {
    device
        .read(&space, |r| {
            r.current().map(|s| s.ids().to_vec()).unwrap_or_default()
        })
        .await
        .unwrap_or_default()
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

/// The project, the team it grants, and the devices. Alice runs no upkeep
/// unless a test says so.
struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    carol: Engine,
    hal: Engine,
    frank: Engine,
    bob: Engine,
    team: EventId,
    project: EventId,
    note: Opening,
    /// Bob's removal from the team: its grant rotation.
    removal: EventId,
    /// The key change that sealed nothing to the team.
    unsealed: EventId,
}

impl Scene {
    /// After Bob's removal from the team and Hal's key change of the
    /// project that sealed nothing to the team.
    async fn new() -> Self {
        let mut scene = Self::granted().await;
        scene.remove_bob().await;
        scene.unseal().await;
        scene
    }

    /// The team granted by the project, everyone holding both, Alice's
    /// first line written in the project.
    async fn granted() -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let alice = device(&clock, 1).await;
        let bob = device(&clock, 2).await;
        let carol = device(&clock, 3).await;
        let frank = device(&clock, 6).await;
        let hal = device(&clock, 7).await;
        let with = HistoryMode::WithHistory;
        let team = alice.create_space().await.unwrap();
        alice
            .grant_administrator(team, carol.public_keys().clone(), 10, with, Via::Code)
            .await
            .unwrap();
        for d in [&bob, &frank, &hal] {
            alice
                .grant_device(team, d.public_keys().clone(), Level::Write, with, Via::Code)
                .await
                .unwrap();
        }
        let project = alice.create_space().await.unwrap();
        alice
            .grant_administrator(project, carol.public_keys().clone(), 10, with, Via::Code)
            .await
            .unwrap();
        alice
            .grant_device(
                project,
                hal.public_keys().clone(),
                Level::Write,
                with,
                Via::Code,
            )
            .await
            .unwrap();
        alice
            .grant_space(project, team, Level::Write)
            .await
            .unwrap();
        let note = alice.new_document().unwrap();
        assert!(write(&alice, project, &note, "start").await);
        let scene = Self {
            clock,
            alice,
            carol,
            hal,
            frank,
            bob,
            team,
            project,
            note,
            removal: EventId([0; 32]),
            unsealed: EventId([0; 32]),
        };
        scene.everyone().await;
        assert_eq!(text(&scene.frank, project, &scene.note).await, "start");
        scene
    }

    /// Alice removes Bob from the team; the others learn of it.
    async fn remove_bob(&mut self) {
        self.alice
            .remove(self.team, MemberRef::device(self.bob.device_id()))
            .await
            .unwrap();
        self.removal = self.team_rotation().await;
        self.live().await;
    }

    /// Hal changes the project's key without sealing to the team; the
    /// others learn of it.
    async fn unseal(&mut self) {
        self.unsealed = rotate_sealing_nothing_to(&self.hal, self.project, self.team).await;
        self.live().await;
    }

    /// The team's current grant rotation, as Alice holds it.
    async fn team_rotation(&self) -> EventId {
        self.alice
            .read(&self.team, |r| r.grant_current().unwrap().ids()[0])
            .await
            .unwrap()
    }

    fn direct(&self) -> [&Engine; 3] {
        [&self.alice, &self.carol, &self.hal]
    }

    fn live_devices(&self) -> [&Engine; 4] {
        [&self.alice, &self.carol, &self.hal, &self.frank]
    }

    /// Everyone but Bob exchanges both spaces.
    async fn live(&self) {
        let live = self.live_devices();
        exchange(&[(self.team, &live), (self.project, &live)]).await;
    }

    /// Everyone, Bob included, exchanges both spaces.
    async fn everyone(&self) {
        let all = [&self.alice, &self.carol, &self.hal, &self.frank, &self.bob];
        exchange(&[(self.team, &all), (self.project, &all)]).await;
    }

    /// One pass of upkeep at each of `order`, in turn, after the clock
    /// passed every rank delay; with `between`, the live devices exchange
    /// after each. Returns what each signed.
    async fn pass(&self, order: &[&Engine], between: bool) -> Vec<Maintained> {
        self.clock.advance(200);
        let mut out = Vec::new();
        for d in order {
            out.push(d.maintain(self.project).await.unwrap());
            if between {
                self.live().await;
            }
        }
        self.live().await;
        out
    }

    /// Upkeep at each of `order` once a second for `seconds` seconds; what
    /// one signs reaches the live devices before the next one's upkeep.
    /// What each signed, by its index in `order`, and the second.
    async fn seconds(&self, order: &[&Engine], seconds: u64) -> Vec<(usize, u64, Maintained)> {
        let mut out = Vec::new();
        for second in 0..seconds {
            for (i, d) in order.iter().enumerate() {
                let done = d.maintain(self.project).await.unwrap();
                if done != Maintained::default() {
                    out.push((i, second, done));
                    self.live().await;
                }
            }
            self.clock.advance(1);
        }
        out
    }

    /// `device`'s position among the candidates for the response to the
    /// team's rotation `trigger` (keys.md, 3.11 The rank and the delay),
    /// as Alice's view counts them.
    async fn position(&self, device: &Engine, trigger: EventId) -> u64 {
        let state = self.alice.lock().await;
        let project = state.replicas.get(&self.project).unwrap();
        let team = state.replicas.get(&self.team).unwrap();
        let candidates: Vec<[u8; 32]> = project
            .devices()
            .into_iter()
            .filter(|(d, level)| {
                *level >= Level::Write && project.propagates(d) && team.propagates(d)
            })
            .map(|(d, _)| d.0)
            .collect();
        frasil_space::keygraph::rank::position(
            &self.project.0,
            &trigger.0,
            &candidates,
            &device.device_id().0,
        )
        .unwrap()
    }

    /// The index of `id` in `device`'s canonical order of the project.
    async fn place(&self, device: &Engine, id: EventId) -> usize {
        device
            .read(&self.project, |r| {
                r.log()
                    .unwrap()
                    .canonical()
                    .into_iter()
                    .position(|x| x == id)
                    .unwrap()
            })
            .await
            .unwrap()
    }
}

fn rotations(signed: &[Maintained]) -> usize {
    signed.iter().filter(|m| m.rotation.is_some()).count()
}

fn deliveries(signed: &[Maintained]) -> usize {
    signed.iter().filter(|m| m.delivery.is_some()).count()
}

#[tokio::test]
async fn the_key_change_that_sealed_nothing_to_the_team_is_valid_and_puts_its_principal_out_of_force()
 {
    let s = Scene::new().await;
    for d in s.direct() {
        assert_eq!(class_of(d, s.project, s.unsealed).await, "Valid");
        assert!(in_force(d, s.project, s.team).await.is_empty());
    }
    assert_eq!(class_of(&s.frank, s.project, s.unsealed).await, "Sealed");
}

/// Upkeep in a fixed order after the key change that sealed nothing to the
/// team: Frank first, then Hal, Alice and Carol. Frank, who cannot open the
/// key change, answers with a rotation of his own beside it, and the others
/// then deliver. The two rotations are concurrent, and either may come
/// first in the log; in both orders Frank afterwards reads what was written
/// under the key change and what is written after his answer, and every
/// device holds one state. A failed notice of the key change for the same
/// principal is never the key a delivery seals to (keys.md, 3.4 Notices and
/// space principals).
#[tokio::test]
async fn a_team_only_device_reads_again_after_it_answers_beside_a_key_change_it_could_not_open() {
    let mut orders = BTreeSet::new();
    for _ in 0..24 {
        let s = Scene::new().await;
        assert!(write(&s.hal, s.project, &s.note, " hal").await);
        assert!(write(&s.alice, s.project, &s.note, " alice").await);
        s.live().await;
        let order = [&s.frank, &s.hal, &s.alice, &s.carol];
        let first = s.pass(&order, true).await;
        let answer = first[0].rotation.expect("Frank answers with a rotation");
        let mut signed = first.clone();
        for _ in 0..5 {
            signed.extend(s.pass(&order, true).await);
        }
        let answer_first = s.place(&s.alice, answer).await < s.place(&s.alice, s.unsealed).await;
        orders.insert(answer_first);
        assert!(write(&s.alice, s.project, &s.note, " after").await);
        s.live().await;
        let all = text(&s.alice, s.project, &s.note).await;
        for line in ["start", "hal", "alice", "after"] {
            assert!(all.contains(line), "{all:?}");
        }
        assert_eq!(
            text(&s.frank, s.project, &s.note).await,
            all,
            "Frank reads it all, his answer first in the log: {answer_first}; signed {} rotations, {} deliveries",
            rotations(&signed),
            deliveries(&signed)
        );
        let state = state_ids(&s.alice, s.project).await;
        for d in s.live_devices() {
            assert_eq!(state_ids(d, s.project).await, state);
        }
        if orders.len() == 2 {
            return;
        }
    }
    panic!("both orders of the two rotations ran: {orders:?}");
}

/// One key change of the project carries two notices for the team's
/// rotation: the first names a key nobody holds and fails, the second names
/// the rotation's grant key and admits the principal. The key of the
/// principal in force is the second's at every device, and a later key
/// change of the project reaches the team-only device (keys.md, 3.4 Notices
/// and space principals).
#[tokio::test]
async fn a_failed_notice_in_the_event_that_admits_the_principal_names_no_key() {
    let s = Scene::granted().await;
    let key = {
        let state = s.alice.lock().await;
        s.alice.notice_of(&state, &s.team).unwrap().0.public
    };
    rotate_with_failed_notice(&s.alice, s.project, s.team, true).await;
    s.live().await;
    for d in s.live_devices() {
        let keys = d
            .read(&s.project, |r| {
                r.principals()
                    .iter()
                    .filter(|(t, ..)| *t == s.team)
                    .map(|(_, _, public, _)| public.clone())
                    .collect::<Vec<_>>()
            })
            .await
            .unwrap();
        assert_eq!(keys, vec![key.clone()]);
    }
    {
        let mut state = s.carol.lock().await;
        s.carol
            .rotate(&mut state, s.project, &[], false)
            .await
            .unwrap();
    }
    s.live().await;
    assert!(write(&s.alice, s.project, &s.note, " after").await);
    s.live().await;
    assert_eq!(text(&s.frank, s.project, &s.note).await, "start after");
}

/// After the key change that sealed nothing to the team, a member of both
/// answers with a delivery when Frank does not run, or runs last: no
/// second key change, and Frank reads everything.
#[tokio::test]
async fn a_member_of_both_answers_with_a_delivery_before_a_team_only_device_runs() {
    for frank_runs in [false, true] {
        let s = Scene::new().await;
        assert!(write(&s.hal, s.project, &s.note, " hal").await);
        s.live().await;
        let mut order = vec![&s.hal, &s.alice, &s.carol];
        if frank_runs {
            order.push(&s.frank);
        }
        let mut signed = Vec::new();
        for _ in 0..4 {
            signed.extend(s.pass(&order, true).await);
        }
        assert_eq!(rotations(&signed), 0, "Frank runs: {frank_runs}");
        assert!(deliveries(&signed) >= 1, "Frank runs: {frank_runs}");
        assert_eq!(
            text(&s.frank, s.project, &s.note).await,
            text(&s.alice, s.project, &s.note).await,
            "Frank runs: {frank_runs}"
        );
    }
}

/// What a team-only device holds after a key change it cannot open, before
/// any other device answers: the principal of the team that was in force
/// stays in force at it, it holds the state before the key change with its
/// key, and it owes a response that rotates. No device that owes the
/// response holds no key and no principal in force: one admitted to the
/// team after the key change, "with history" or "from now on", and then
/// opened again, holds a key or a principal in force, or owes nothing.
#[tokio::test]
async fn a_team_only_device_answers_a_key_change_it_cannot_open() {
    let s = Scene::new().await;
    let principal = in_force(&s.frank, s.project, s.team).await;
    assert_eq!(principal.len(), 1);
    assert_ne!(principal[0], s.removal);
    {
        let state = s.frank.lock().await;
        let replica = state.replicas.get(&s.project).unwrap();
        assert!(Engine::held_state(replica).is_ok());
        let owed = s.frank.owed(&state, &s.project);
        assert_eq!(owed.len(), 1);
        assert!(owed[0].rotates);
        assert_eq!(owed[0].rotation, s.removal);
    }

    // A device admitted to the team after the key change, then opened
    // again from its store.
    for history in [HistoryMode::WithHistory, HistoryMode::FromNowOn] {
        let s = Scene::new().await;
        let (gil, platform, sealed) = kept_device(&s.clock, 8).await;
        s.alice
            .grant_device(
                s.team,
                gil.public_keys().clone(),
                Level::Write,
                history,
                Via::Code,
            )
            .await
            .unwrap();
        s.live().await;
        for space in [s.team, s.project] {
            carry(&s.alice, &gil, space).await;
            carry(&s.alice, &gil, space).await;
        }
        assert_ne!(class_of(&gil, s.project, s.unsealed).await, "Valid");
        let before = holds(&gil, &s).await;
        drop(gil);
        let gil = Engine::open(
            platform,
            &sealed,
            &[8; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        let after = holds(&gil, &s).await;
        assert!(
            before,
            "{history:?}, admitted: no key and no principal in force"
        );
        assert!(
            after,
            "{history:?}, opened again: no key and no principal in force"
        );
    }
}

/// Whether `device` holds the key of the project's current state, or a
/// principal of the team in force there, or owes the project nothing.
async fn holds(device: &Engine, s: &Scene) -> bool {
    let (key, owes) = {
        let state = device.lock().await;
        (
            state
                .replicas
                .get(&s.project)
                .is_some_and(|r| Engine::held_state(r).is_ok()),
            !device.owed(&state, &s.project).is_empty(),
        )
    };
    key || !owes || !in_force(device, s.project, s.team).await.is_empty()
}

/// A member of both and a team-only device are candidates for the answer
/// after the key change that sealed nothing to the team, the team-only
/// device first by rank. It holds the key change `Sealed`, so it waits for
/// every direct member's turn: Alice, Carol or Hal delivers at its own
/// turn, the team-only device signs nothing, and the project has one key
/// change, not two (keys.md, 3.10 Cascades, "Who rotates").
#[tokio::test]
async fn a_member_of_both_answers_first_when_a_team_only_device_cannot_open_a_key_change() {
    for _ in 0..64 {
        let s = Scene::new().await;
        if s.position(&s.frank, s.removal).await != 0 {
            continue;
        }
        let step = crate::maintenance::rotation_step();
        let order = [&s.frank, &s.alice, &s.carol, &s.hal];
        let signed = s.seconds(&order, 3 * step + 2).await;
        let (first, _, done) = signed.first().expect("an answer").clone();
        assert_ne!(first, 0, "Frank signs nothing first: {done:?}");
        assert!(done.delivery.is_some(), "{done:?}");
        assert!(
            signed
                .iter()
                .all(|(i, _, m)| *i != 0 && m.rotation.is_none()),
            "{signed:?}"
        );
        assert_eq!(
            text(&s.frank, s.project, &s.note).await,
            text(&s.alice, s.project, &s.note).await
        );
        return;
    }
    panic!("no scene put Frank first by rank");
}

/// With no direct member running, the team-only device that holds the key
/// change `Sealed` answers alone, after its position plus the number of
/// direct candidates, times the step, and not before (keys.md, 3.11 The
/// rank and the delay).
#[tokio::test]
async fn a_team_only_device_answers_alone_after_the_direct_members_turns() {
    let s = Scene::new().await;
    let step = crate::maintenance::rotation_step();
    let position = s.position(&s.frank, s.removal).await;
    let due = (position + 3).min(frasil_space::keygraph::rank::rotation_rank_cap()) * step;
    let signed = s.seconds(&[&s.frank], due + 2).await;
    assert_eq!(signed.len(), 1, "{signed:?}");
    let (_, second, done) = &signed[0];
    assert!(done.rotation.is_some(), "{done:?}");
    assert_eq!(*second, due, "position {position}, step {step}");
}

/// A team-only device that opened the key change of the project, here one
/// sealed to the team's principal in force, keeps its rank: the condition
/// is the key change it cannot open, not the kind of member.
#[tokio::test]
async fn a_team_only_device_that_opened_the_key_change_keeps_its_rank() {
    let mut s = Scene::granted().await;
    s.remove_bob().await;
    {
        let mut state = s.hal.lock().await;
        let id = s
            .hal
            .rotate(&mut state, s.project, &[], false)
            .await
            .unwrap();
        s.unsealed = id;
    }
    s.live().await;
    assert!(
        s.frank
            .read(&s.project, |r| r.secrets_held(&s.unsealed))
            .await
            .unwrap()
    );
    let step = crate::maintenance::rotation_step();
    let position = s.position(&s.frank, s.removal).await;
    let due = position.min(frasil_space::keygraph::rank::rotation_rank_cap()) * step;
    let signed = s.seconds(&[&s.frank], due + 2).await;
    assert_eq!(signed.len(), 1, "{signed:?}");
    let (_, second, done) = &signed[0];
    assert!(done.rotation.is_some(), "{done:?}");
    assert_eq!(*second, due, "position {position}, step {step}");
}

/// A checkpoint of the team that Alice proposes and Carol votes for, in
/// effect at every live device.
async fn team_checkpoint(s: &Scene) {
    s.alice.propose_checkpoint(s.team).await.unwrap();
    for _ in 0..3 {
        for (at, from) in [(&s.carol, &s.alice), (&s.alice, &s.carol)] {
            carry(from, at, s.team).await;
            at.acknowledge_checkpoint(s.team).await.unwrap();
        }
    }
    s.live().await;
    for d in s.live_devices() {
        assert!(
            d.checkpoint_status(&s.team)
                .await
                .unwrap()
                .in_effect
                .is_some(),
            "the team's checkpoint is in effect"
        );
    }
}

/// Whether `device` owes the project a response that answers a checkpoint
/// of the team.
async fn owes_checkpoint(device: &Engine, s: &Scene) -> bool {
    let state = device.lock().await;
    device
        .owed(&state, &s.project)
        .iter()
        .any(|o| o.granted == s.team && o.checkpoint && o.rotates)
}

/// A checkpoint of the team is answered by one key change of the project,
/// which names it; after it no device owes anything.
#[tokio::test]
async fn a_checkpoint_of_the_team_answered_by_a_key_change_that_names_it_is_answered_once() {
    let s = Scene::granted().await;
    team_checkpoint(&s).await;
    assert!(owes_checkpoint(&s.alice, &s).await);
    let order = s.live_devices();
    let mut signed = Vec::new();
    for _ in 0..4 {
        signed.extend(s.pass(&order, true).await);
    }
    assert_eq!(rotations(&signed), 1, "{signed:?}");
    assert_eq!(deliveries(&signed), 0, "{signed:?}");
    for d in s.live_devices() {
        assert!(d.owed_responses(&s.project).await.is_empty());
    }
}

/// Signs at `by` a key event of `space` that only delivers: a notice for
/// `granted`'s current grant rotation, that rotation in its sealed refs,
/// and a space wrap of the current state to its principal, as a response
/// that only delivers is made.
async fn deliver_naming(by: &Engine, space: EventId, granted: EventId) -> EventId {
    let mut guard = by.lock().await;
    let state = &mut *guard;
    let replica = state.replicas.get(&space).unwrap();
    let held = Engine::held_state(replica).unwrap();
    let grant = Engine::held_grant(replica).unwrap();
    let (notice, _) = by.notice_of(state, &granted).unwrap();
    let principals = vec![SpacePrincipal {
        space: granted,
        rotation: notice.rotation,
        public: notice.public.clone(),
        writes: true,
    }];
    let refs = vec![Ref {
        log: granted,
        id: notice.rotation,
    }];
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
            sealing: Sealing::Under {
                state: held,
                grant: Some(grant),
                recipients: Vec::new(),
                others: Vec::new(),
            },
            refs,
            twin: None,
            notices: vec![notice],
            principals,
            grantless: !Engine::draws_grant(replica),
        },
    )
    .unwrap();
    by.commit_own(state, space, &signed.signed, None)
        .await
        .unwrap()
}

/// A key event of the project that only delivers, made after the team's
/// checkpoint took effect, carries a notice for the checkpoint and names it,
/// so the checkpoint's principal is in force. It changes no key, so it
/// answers nothing: the checkpoint is still owed, writing waits, and one
/// key change follows (roster.md, 3.15.8, "A granted space checkpoints").
#[tokio::test]
async fn a_delivery_that_names_the_team_answers_no_checkpoint() {
    let s = Scene::granted().await;
    team_checkpoint(&s).await;
    let checkpoint = s.team_rotation().await;
    assert!(owes_checkpoint(&s.alice, &s).await);
    deliver_naming(&s.carol, s.project, s.team).await;
    s.live().await;
    assert_eq!(
        in_force(&s.alice, s.project, s.team).await,
        vec![checkpoint]
    );
    assert!(
        owes_checkpoint(&s.alice, &s).await,
        "the checkpoint is still owed"
    );
    assert!(!write(&s.alice, s.project, &s.note, " held").await);
    let mut signed = Vec::new();
    for _ in 0..4 {
        signed.extend(s.pass(&s.live_devices(), true).await);
    }
    assert_eq!(rotations(&signed), 1, "{signed:?}");
    assert!(write(&s.alice, s.project, &s.note, " after").await);
}

/// The key change that sealed nothing to the team, made after the team's
/// checkpoint took effect, names the checkpoint and changes the project's
/// key, so it answers the checkpoint: writing resumes at once, and the
/// return only delivers.
#[tokio::test]
async fn a_key_change_that_sealed_nothing_to_the_team_answers_its_checkpoint() {
    let mut s = Scene::granted().await;
    team_checkpoint(&s).await;
    assert!(owes_checkpoint(&s.alice, &s).await);
    s.unseal().await;
    assert!(!owes_checkpoint(&s.alice, &s).await);
    assert!(write(&s.alice, s.project, &s.note, " alice").await);
    s.live().await;
    let mut signed = Vec::new();
    for _ in 0..3 {
        signed.extend(s.pass(&s.direct(), true).await);
    }
    assert_eq!(rotations(&signed), 0, "{signed:?}");
    assert!(deliveries(&signed) >= 1, "{signed:?}");
    assert_eq!(
        text(&s.frank, s.project, &s.note).await,
        text(&s.alice, s.project, &s.note).await
    );
}

/// The project grants the team only after the team's checkpoint took
/// effect: it sealed nothing to the team's earlier grant keys, so the grant
/// answers the checkpoint, and no key change follows.
#[tokio::test]
async fn a_grant_of_the_team_after_its_checkpoint_answers_it() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = device(&clock, 1).await;
    let carol = device(&clock, 3).await;
    let with = HistoryMode::WithHistory;
    let team = alice.create_space().await.unwrap();
    alice
        .grant_administrator(team, carol.public_keys().clone(), 10, with, Via::Code)
        .await
        .unwrap();
    let project = alice.create_space().await.unwrap();
    alice
        .grant_administrator(project, carol.public_keys().clone(), 10, with, Via::Code)
        .await
        .unwrap();
    let both = [&alice, &carol];
    exchange(&[(team, &both), (project, &both)]).await;
    alice.propose_checkpoint(team).await.unwrap();
    for _ in 0..3 {
        for (at, from) in [(&carol, &alice), (&alice, &carol)] {
            carry(from, at, team).await;
            at.acknowledge_checkpoint(team).await.unwrap();
        }
    }
    assert!(
        alice
            .checkpoint_status(&team)
            .await
            .unwrap()
            .in_effect
            .is_some()
    );
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    exchange(&[(team, &both), (project, &both)]).await;
    for d in both {
        assert!(d.owed_responses(&project).await.is_empty());
    }
    let note = alice.new_document().unwrap();
    assert!(write(&alice, project, &note, "start").await);
    clock.advance(200);
    for d in both {
        assert_eq!(d.maintain(project).await.unwrap(), Maintained::default());
    }
}

/// Two administrators grant the team in the project beside each other, one
/// before the team's checkpoint and one after it. The later grant names the
/// team's checkpoint, which puts the principal the earlier grant admitted
/// out of force, but the project's state is still sealed to that grant key
/// from before the checkpoint, so the checkpoint is unanswered. One key
/// change follows, after which only the checkpoint's principal is in force
/// and nothing more is signed (keys.md, 3.10 Cascades, "Before the
/// cascade").
#[tokio::test]
async fn a_second_grant_of_the_team_beside_the_first_does_not_answer_its_checkpoint() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = device(&clock, 1).await;
    let bob = device(&clock, 2).await;
    let carol = device(&clock, 3).await;
    let with = HistoryMode::WithHistory;
    let team = alice.create_space().await.unwrap();
    alice
        .grant_administrator(team, carol.public_keys().clone(), 10, with, Via::Code)
        .await
        .unwrap();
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
    let project = alice.create_space().await.unwrap();
    alice
        .grant_administrator(project, carol.public_keys().clone(), 10, with, Via::Code)
        .await
        .unwrap();
    let both = [&alice, &carol];
    exchange(&[(team, &[&alice, &carol, &bob]), (project, &both)]).await;
    // Alice's grant, which Carol does not hold when she makes hers.
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    alice
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    exchange(&[(team, &both)]).await;
    alice.propose_checkpoint(team).await.unwrap();
    for _ in 0..3 {
        for (at, from) in [(&carol, &alice), (&alice, &carol)] {
            carry(from, at, team).await;
            at.acknowledge_checkpoint(team).await.unwrap();
        }
    }
    let checkpoint = alice
        .read(&team, |r| r.grant_current().unwrap().ids()[0])
        .await
        .unwrap();
    carol
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    exchange(&[(team, &both), (project, &both)]).await;
    for d in both {
        assert_eq!(in_force(d, project, team).await, vec![checkpoint]);
        let sealed = d.read(&project, |r| r.sealed_to(&team)).await.unwrap();
        assert_eq!(sealed.len(), 2);
        let state = d.lock().await;
        let owed = d.owed(&state, &project);
        assert!(
            owed.iter().any(|o| o.checkpoint && o.rotates),
            "the checkpoint is owed: {owed:?}"
        );
    }
    let mut rounds = Vec::new();
    for _ in 0..4 {
        clock.advance(200);
        let mut signed = Vec::new();
        for d in both {
            signed.push(d.maintain(project).await.unwrap());
            exchange(&[(team, &both), (project, &both)]).await;
        }
        rounds.push((rotations(&signed), deliveries(&signed)));
    }
    assert_eq!(rounds, [(1, 0), (0, 0), (0, 0), (0, 0)]);
    for d in both {
        assert_eq!(in_force(d, project, team).await, vec![checkpoint]);
        assert!(d.owed_responses(&project).await.is_empty());
    }
}

/// Alice admits Gil to the team "from now on"; the others learn of it.
async fn admit_from_now_on(s: &mut Scene, gil: &Engine) -> EventId {
    s.alice
        .grant_device(
            s.team,
            gil.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    s.live().await;
    s.team_rotation().await
}

/// The answer after the key change that sealed nothing to the team breaks
/// only for admissions "from now on" since the last valid notice for the
/// team, whether or not its principal is still in force (keys.md, 3.10
/// Cascades, "The response"): one the project already answered before the
/// key change is not broken for again, and the answer only delivers; one
/// made since is, and the answer rotates.
#[tokio::test]
async fn the_return_breaks_only_for_admissions_since_the_last_notice() {
    // Gil's admission answered before the key change.
    let mut s = Scene::granted().await;
    let gil = device(&s.clock, 8).await;
    admit_from_now_on(&mut s, &gil).await;
    let answer = s.pass(&s.direct(), true).await;
    assert_eq!(
        rotations(&answer),
        1,
        "the project breaks for Gil: {answer:?}"
    );
    s.remove_bob().await;
    s.unseal().await;
    {
        let state = s.alice.lock().await;
        let owed = s.alice.owed(&state, &s.project);
        assert_eq!(owed.len(), 1);
        assert!(!owed[0].breaks && !owed[0].rotates, "{owed:?}");
    }
    let signed = s.pass(&s.direct(), true).await;
    assert_eq!(rotations(&signed), 0, "{signed:?}");
    assert!(deliveries(&signed) >= 1, "{signed:?}");

    // Gil's admission after the key change.
    let mut s = Scene::new().await;
    let gil = device(&s.clock, 8).await;
    admit_from_now_on(&mut s, &gil).await;
    {
        let state = s.alice.lock().await;
        let owed = s.alice.owed(&state, &s.project);
        assert_eq!(owed.len(), 1);
        assert!(owed[0].breaks && owed[0].rotates, "{owed:?}");
    }
    let signed = s.pass(&s.direct(), true).await;
    assert_eq!(rotations(&signed), 1, "{signed:?}");
}

/// The team admits Gil "from now on" between the key change that sealed
/// nothing to it and the answer: the answer is a rotation that breaks, and
/// Gil cannot open what the project held before it.
#[tokio::test]
async fn the_return_breaks_for_an_admission_made_while_no_principal_was_in_force() {
    let mut s = Scene::new().await;
    assert!(write(&s.hal, s.project, &s.note, " hal").await);
    s.live().await;
    let gil = device(&s.clock, 8).await;
    admit_from_now_on(&mut s, &gil).await;
    let signed = s.pass(&s.direct(), true).await;
    let rotation = signed
        .iter()
        .find_map(|m| m.rotation)
        .expect("the answer rotates");
    let breaks = s
        .alice
        .read(&s.project, |r| {
            r.event(rotation)
                .and_then(crate::replica::visible)
                .and_then(|v| v.rotation().map(|k| k.grant_commitment))
                .is_some()
        })
        .await
        .unwrap();
    assert!(breaks);
    for space in [s.team, s.project] {
        carry(&s.alice, &gil, space).await;
        carry(&s.alice, &gil, space).await;
    }
    let read = text(&gil, s.project, &s.note).await;
    assert!(!read.contains("start") && !read.contains("hal"), "{read:?}");
}

/// After the key change that sealed nothing to the team, the team heals its
/// grant key: nothing of the project was sealed to the team since the
/// principal went out of force, so the answer only delivers.
#[tokio::test]
async fn a_heal_of_the_teams_grant_key_is_answered_by_a_delivery_when_nothing_was_sealed_to_it() {
    let s = Scene::new().await;
    {
        let mut state = s.alice.lock().await;
        s.alice
            .rotate(&mut state, s.team, &[], false)
            .await
            .unwrap();
    }
    s.live().await;
    let heal = s.team_rotation().await;
    assert_ne!(heal, s.removal);
    let mut signed = Vec::new();
    for _ in 0..3 {
        signed.extend(s.pass(&s.direct(), true).await);
    }
    assert_eq!(rotations(&signed), 0, "{signed:?}");
    assert!(deliveries(&signed) >= 1, "{signed:?}");
    assert_eq!(
        text(&s.frank, s.project, &s.note).await,
        text(&s.alice, s.project, &s.note).await
    );
}

/// The project answers the team's checkpoint, then takes a checkpoint of
/// its own, at devices that forget the project's past and at devices that
/// keep it. The team's answer settles: after at most one key change nothing
/// is owed, nothing rotates again, and what the team-only device writes
/// reaches a member of both.
#[tokio::test]
async fn a_team_checkpoint_answered_before_a_checkpoint_of_the_project_settles() {
    for forgetting in [false, true] {
        let s = Scene::granted().await;
        team_checkpoint(&s).await;
        let mut signed = Vec::new();
        for _ in 0..3 {
            signed.extend(s.pass(&s.live_devices(), true).await);
        }
        assert_eq!(rotations(&signed), 1, "{signed:?}");
        for d in s.live_devices() {
            d.set_checkpoint_policy(crate::CheckpointPolicy::MANUAL.forgetting(forgetting));
        }
        s.alice.propose_checkpoint(s.project).await.unwrap();
        for _ in 0..3 {
            for (at, from) in [(&s.carol, &s.alice), (&s.alice, &s.carol)] {
                carry(from, at, s.project).await;
                at.acknowledge_checkpoint(s.project).await.unwrap();
            }
        }
        s.live().await;
        assert!(
            s.alice
                .checkpoint_status(&s.project)
                .await
                .unwrap()
                .in_effect
                .is_some()
        );
        let mut signed = Vec::new();
        for _ in 0..3 {
            signed.extend(s.pass(&s.live_devices(), true).await);
        }
        assert!(
            rotations(&signed) <= 1,
            "forgetting {forgetting}: {signed:?}"
        );
        for d in s.live_devices() {
            assert!(
                d.owed_responses(&s.project).await.is_empty(),
                "forgetting {forgetting}"
            );
        }
        let mut again = Vec::new();
        for _ in 0..3 {
            again.extend(s.pass(&s.live_devices(), true).await);
        }
        assert_eq!(rotations(&again), 0, "forgetting {forgetting}: {again:?}");
        assert!(write(&s.frank, s.project, &s.note, " frank").await);
        s.live().await;
        assert!(
            text(&s.alice, s.project, &s.note).await.contains(" frank"),
            "forgetting {forgetting}"
        );
    }
}
