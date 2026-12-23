//! Space wraps sealed to a principal this space does not hold (keys.md,
//! 3.9 Healing, the heal test). A space wrap opens for every device that
//! holds the grant key it was sealed to, whatever a replica makes of the
//! event that carries it: of a grant that is not valid, or of a key change
//! whose notice fails its checks. Those devices count as holders of the
//! state the wrap carries, and where they are outside this space, the
//! space heals.
//!
//! Names: Alice administers the `project` and the `team`, and Hal writes
//! in both. Bob writes in the team, and Carol is admitted to it "from now
//! on".

use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use crate::device::SIGN_UNCHECKED;
use crate::maintenance::Maintained;
use crate::replica::RotationSecrets;
use crate::writer::{self, Sealing, SpaceEventPlan, SpacePrincipal};
use frasil_events::{EventId, Ref};
use frasil_keys::RotationSet;
use frasil_space::{HistoryMode, Level, MemberRef, MemberType, Via};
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

async fn current(device: &Engine, space: EventId) -> Vec<EventId> {
    device
        .read(&space, |r| r.current().map(|s| s.ids().to_vec()))
        .await
        .unwrap()
        .unwrap_or_default()
}

async fn grant_rotation(device: &Engine, space: EventId) -> EventId {
    device
        .read(&space, |r| r.grant_current().unwrap().ids()[0])
        .await
        .unwrap()
}

/// The heals `device`'s view of `space` calls for.
async fn heals_due(device: &Engine, space: EventId) -> usize {
    device.read(&space, |r| r.heals().len()).await.unwrap()
}

/// The space wraps of event `id` of `space`.
async fn space_wraps(device: &Engine, space: EventId, id: EventId) -> usize {
    device
        .read(&space, |r| {
            r.event(id)
                .and_then(crate::replica::visible)
                .map_or(0, |v| {
                    v.deliveries.iter().map(|d| d.space_wraps.len()).sum()
                })
        })
        .await
        .unwrap()
}

/// `rounds` rounds of `device`'s upkeep in `spaces`, each after every rank
/// delay has passed: how many rotations it signed in the first of them.
async fn upkeep(clock: &ManualClock, device: &Engine, spaces: &[EventId], rounds: usize) -> usize {
    let mut rotations = 0;
    for _ in 0..rounds {
        clock.advance(200);
        for (index, space) in spaces.iter().enumerate() {
            let done = device.maintain(*space).await.unwrap();
            if index == 0 && done.rotation.is_some() {
                rotations += 1;
            }
        }
    }
    rotations
}

/// `rounds` more rounds of `device`'s upkeep in `spaces`, each after
/// every rank delay has passed, in which it signs nothing: no heal and no
/// delivery is owed.
async fn rests(clock: &ManualClock, device: &Engine, spaces: &[EventId], rounds: usize) {
    for round in 0..rounds {
        clock.advance(200);
        for space in spaces {
            assert_eq!(
                device.maintain(*space).await.unwrap(),
                Maintained::default(),
                "upkeep signs nothing in round {round}"
            );
        }
    }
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

/// Grants `granted` in `space` "with history" as a client does that checks
/// nothing of the grant before it signs: with a notice of the granted
/// space's current grant rotation and a space wrap to it.
async fn grant_unchecked(by: &Engine, space: EventId, granted: EventId) -> EventId {
    SIGN_UNCHECKED.with(|unchecked| unchecked.set(true));
    let change = frasil_space::Change::grant(
        MemberRef::space(granted.0),
        Level::Write,
        HistoryMode::WithHistory,
        Via::None,
    );
    let signed = by.sign_roster(space, vec![change]).await;
    SIGN_UNCHECKED.with(|unchecked| unchecked.set(false));
    signed.expect("the grant is signed")
}

/// Signs at `by` a rotation of `space` that names `named` of `granted`,
/// notices its `rotation`, and seals a space wrap to that principal
/// beside the principals in force of other spaces.
async fn rotate_noticing(
    by: &Engine,
    space: EventId,
    granted: EventId,
    rotation: EventId,
    named: EventId,
) -> EventId {
    let mut guard = by.lock().await;
    let state = &mut *guard;
    by.publish_own_lists(state, space).await.unwrap();
    let seed = state
        .replicas
        .get(&granted)
        .and_then(|other| other.secrets_of(&rotation))
        .and_then(|secrets| secrets.grant.clone())
        .expect("the grant seed of the rotation");
    let public = frasil_keys::derive::GrantKey::derive(&seed).public.clone();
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
        rotation,
        public: public.clone(),
        writes: true,
    });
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
            refs: vec![Ref {
                log: granted,
                id: named,
            }],
            twin: None,
            notices: vec![frasil_keys::body::Notice {
                space: granted,
                rotation,
                public,
                from_now_on: false,
            }],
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

struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    hal: Engine,
    bob: Engine,
    carol: Engine,
    project: EventId,
    team: EventId,
    doc: Opening,
}

impl Scene {
    /// The two spaces and their members, with no grant between them, and a
    /// line written in the project.
    async fn new() -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let alice = device(&clock, 1).await;
        let hal = device(&clock, 2).await;
        let bob = device(&clock, 3).await;
        let carol = device(&clock, 4).await;
        let project = alice.create_space().await.unwrap();
        let team = alice.create_space().await.unwrap();
        member(&alice, project, &hal, HistoryMode::WithHistory).await;
        member(&alice, team, &hal, HistoryMode::WithHistory).await;
        member(&alice, team, &bob, HistoryMode::WithHistory).await;
        let doc = alice.new_document().unwrap();
        assert!(write(&alice, project, &doc, "before").await);
        Self {
            clock,
            alice,
            hal,
            bob,
            carol,
            project,
            team,
            doc,
        }
    }

    /// `reader` takes both logs from Alice, twice, so that a key one log
    /// hands out opens the other.
    async fn give(&self, reader: &Engine) {
        for _ in 0..2 {
            carry(&self.alice, reader, self.team).await;
            carry(&self.alice, reader, self.project).await;
        }
    }

    async fn team_in_roster(&self) -> bool {
        let team = self.team;
        self.alice
            .read(&self.project, |r| {
                r.roster()
                    .members_in()
                    .any(|(m, _)| m.kind == MemberType::Space && m.id == team.0)
            })
            .await
            .unwrap()
    }
}

/// The team's current grant rotation is a break, for Carol's admission
/// "from now on", and the project's grant of the team is signed "with
/// history": its notice says "from now on" in an event with no `break`, so
/// its body is void, and the team is no member of the project. Its space
/// wrap is sealed all the same, and the team's devices open it. They are
/// outside the project, so the project heals, and none of them holds its
/// state after that.
#[tokio::test]
async fn the_space_wrap_of_a_grant_whose_body_is_void_is_healed() {
    let scene = Scene::new().await;
    let (alice, bob, carol) = (&scene.alice, &scene.bob, &scene.carol);
    let (project, team) = (scene.project, scene.team);
    member(alice, team, carol, HistoryMode::FromNowOn).await;
    let grant = grant_unchecked(alice, project, team).await;
    assert!(
        alice
            .read(&project, |r| r
                .status(&grant)
                .is_some_and(|s| !s.is_valid()))
            .await
            .unwrap(),
        "the grant is not valid"
    );
    assert!(!scene.team_in_roster().await, "the team is no member");
    assert_eq!(space_wraps(alice, project, grant).await, 1);
    scene.give(bob).await;
    scene.give(carol).await;
    assert!(
        holds_current(alice, bob, project).await && holds_current(alice, carol, project).await,
        "the team's devices opened the space wrap"
    );

    let before = current(alice, project).await;
    assert_eq!(heals_due(alice, project).await, 2, "both graphs heal");
    scene.give(&scene.hal).await;
    assert_eq!(heals_due(&scene.hal, project).await, 2);
    assert!(
        write(&scene.hal, project, &scene.doc, ",").await,
        "a heal that is due holds no writing"
    );
    carry(&scene.hal, alice, project).await;
    assert_eq!(
        upkeep(&scene.clock, alice, &[project, team], 4).await,
        1,
        "one key change heals the project"
    );
    assert_ne!(current(alice, project).await, before);
    assert_eq!(
        heals_due(alice, project).await,
        0,
        "and no heal is due then"
    );
    rests(&scene.clock, alice, &[project, team], 3).await;
    scene.give(&scene.hal).await;
    assert_eq!(heals_due(&scene.hal, project).await, 0);
    rests(&scene.clock, &scene.hal, &[project, team], 3).await;
    assert!(write(alice, project, &scene.doc, " after").await);
    scene.give(bob).await;
    scene.give(carol).await;
    for reader in [bob, carol] {
        assert!(
            !holds_current(alice, reader, project).await,
            "no device of the team holds the project's state"
        );
        assert_eq!(
            text(reader, project, &scene.doc).await,
            "before,",
            "what was written before the heal, and nothing after"
        );
    }
}

/// The project grants the team, and Bob leaves the team. A key change of
/// the project names the team's new grant rotation and notices the one
/// before, whose grant key Bob holds: the notice is stale and admits
/// nothing, and the space wrap beside it is sealed to that key all the
/// same. Bob is outside the project, so the project heals.
#[tokio::test]
async fn a_space_wrap_beside_a_stale_notice_is_healed() {
    let scene = Scene::new().await;
    let (alice, bob) = (&scene.alice, &scene.bob);
    let (project, team) = (scene.project, scene.team);
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    scene.give(bob).await;
    assert!(holds_current(alice, bob, project).await);
    let earlier = grant_rotation(alice, team).await;
    alice
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let later = grant_rotation(alice, team).await;
    assert_ne!(earlier, later);
    let change = rotate_noticing(alice, project, team, earlier, later).await;
    assert!(
        alice
            .read(&project, |r| r
                .status(&change)
                .is_some_and(|s| s.is_valid()))
            .await
            .unwrap(),
        "the key change is valid"
    );
    assert!(
        alice
            .read(&project, |r| r.principals().is_empty())
            .await
            .unwrap(),
        "and its notice admits no principal"
    );
    scene.give(bob).await;
    assert!(
        holds_current(alice, bob, project).await,
        "the device that left the team opened the space wrap"
    );

    assert_eq!(heals_due(alice, project).await, 2, "both graphs heal");
    assert_eq!(upkeep(&scene.clock, alice, &[project, team], 4).await, 1);
    assert_eq!(heals_due(alice, project).await, 0);
    rests(&scene.clock, alice, &[project, team], 3).await;
    scene.give(&scene.hal).await;
    assert_eq!(heals_due(&scene.hal, project).await, 0);
    rests(&scene.clock, &scene.hal, &[project, team], 3).await;
    assert_eq!(
        alice
            .read(&project, |r| r.principals().len())
            .await
            .unwrap(),
        1,
        "the team's current principal is in force"
    );
    assert!(write(alice, project, &scene.doc, " after").await);
    scene.give(bob).await;
    assert!(
        !holds_current(alice, bob, project).await,
        "the device that left the team does not hold the project's state"
    );
    assert_eq!(text(bob, project, &scene.doc).await, "before");
    scene.give(&scene.hal).await;
    assert_eq!(text(&scene.hal, project, &scene.doc).await, "before after");
}

/// As above, but the team changes its key with nobody leaving it. The
/// stale notice admits nothing, and no principal of the team is in force
/// in the project after it; but every device that holds the grant key the
/// space wrap was sealed to is still in the team, which the project
/// grants, so none of them is outside, and no heal is due.
#[tokio::test]
async fn a_space_wrap_beside_a_stale_notice_held_only_by_the_team_calls_for_no_heal() {
    let scene = Scene::new().await;
    let alice = &scene.alice;
    let (project, team) = (scene.project, scene.team);
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    scene.give(&scene.bob).await;
    let earlier = grant_rotation(alice, team).await;
    alice.heal(team).await.unwrap();
    let later = grant_rotation(alice, team).await;
    assert_ne!(earlier, later);
    let change = rotate_noticing(alice, project, team, earlier, later).await;
    assert!(
        alice
            .read(&project, |r| r
                .status(&change)
                .is_some_and(|s| s.is_valid())
                && r.principals().is_empty())
            .await
            .unwrap(),
        "the key change is valid and its notice admits no principal"
    );
    assert_eq!(space_wraps(alice, project, change).await, 1);
    assert_eq!(heals_due(alice, project).await, 0);
}

/// A grant of a space the roster holds already is not valid, and its space
/// wrap is sealed to the principal in force, whose devices are all inside
/// the project: no heal is due, and upkeep signs nothing.
#[tokio::test]
async fn a_space_wrap_sealed_to_the_principal_in_force_calls_for_no_heal() {
    let scene = Scene::new().await;
    let alice = &scene.alice;
    let (project, team) = (scene.project, scene.team);
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    let again = grant_unchecked(alice, project, team).await;
    assert!(
        alice
            .read(&project, |r| r
                .status(&again)
                .is_some_and(|s| !s.is_valid()))
            .await
            .unwrap(),
        "the second grant is not valid"
    );
    assert_eq!(space_wraps(alice, project, again).await, 1);
    assert_eq!(heals_due(alice, project).await, 0);
    assert_eq!(upkeep(&scene.clock, alice, &[project, team], 4).await, 0);
    scene.give(&scene.bob).await;
    assert!(holds_current(alice, &scene.bob, project).await);
}

/// Signs at `by` a grant of `granted` in `space`, sealed under `held`, a
/// state of `space` that `by` holds, with a notice of the granted space's
/// current grant rotation and a delivery of `named` beside it, sealed to
/// that principal by space wrap. `junk` is the key that delivery carries:
/// a device that lacks `named` can wrap only a key of its own choosing.
async fn plant(
    by: &Engine,
    space: EventId,
    granted: EventId,
    held: Vec<EventId>,
    named: Vec<EventId>,
    junk: Option<[u8; 32]>,
) -> EventId {
    let mut guard = by.lock().await;
    let state = &mut *guard;
    let other = state.replicas.get(&granted).unwrap();
    let rotation = other.grant_current().unwrap().ids()[0];
    let seed = other
        .secrets_of(&rotation)
        .and_then(|secrets| secrets.grant.clone())
        .expect("the grant seed of the rotation");
    let public = frasil_keys::derive::GrantKey::derive(&seed).public.clone();
    let replica = state.replicas.get(&space).unwrap();
    let held = RotationSet::new(held).unwrap();
    let named = RotationSet::new(named).unwrap();
    let (content, _) = replica.state_key(&held).expect("the held state's key");
    let delivered = match junk {
        Some(junk) => zeroize::Zeroizing::new(junk),
        None => replica.state_key(&named).expect("the named state's key").0,
    };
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
            changes: Some(vec![frasil_space::Change::grant(
                MemberRef::space(granted.0),
                Level::Write,
                HistoryMode::WithHistory,
                Via::None,
            )]),
            sealing: Sealing::Under {
                state: writer::HeldState {
                    state: held,
                    content,
                    upload: None,
                },
                grant: None,
                recipients: Vec::new(),
                others: vec![(
                    writer::HeldState {
                        state: named,
                        content: delivered,
                        upload: None,
                    },
                    Vec::new(),
                    vec![SpacePrincipal {
                        space: granted,
                        rotation,
                        public: public.clone(),
                        writes: true,
                    }],
                )],
            },
            refs: Vec::new(),
            twin: None,
            notices: vec![frasil_keys::body::Notice {
                space: granted,
                rotation,
                public,
                from_now_on: false,
            }],
            principals: Vec::new(),
            grantless: true,
        },
    )
    .unwrap();
    by.commit_own(state, space, &signed.signed, None)
        .await
        .unwrap()
}

/// Bob writes in the project and is removed from it, and keeps the state
/// from before his removal: the scene, the state he keeps and the current
/// one, which he lacks.
async fn removed_bob() -> (Scene, Vec<EventId>, Vec<EventId>) {
    let scene = Scene::new().await;
    let (alice, bob) = (&scene.alice, &scene.bob);
    let (project, team) = (scene.project, scene.team);
    member(alice, project, bob, HistoryMode::WithHistory).await;
    scene.give(bob).await;
    let kept = current(alice, project).await;
    alice
        .remove(project, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    upkeep(&scene.clock, alice, &[project, team], 3).await;
    scene.give(bob).await;
    scene.give(&scene.hal).await;
    assert!(!holds_current(alice, bob, project).await);
    assert_eq!(heals_due(alice, project).await, 0);
    let now = current(alice, project).await;
    assert_ne!(kept, now);
    (scene, kept, now)
}

/// Whether `planted` is judged at `device` and is not valid.
async fn judged_void(device: &Engine, space: EventId, planted: EventId) -> bool {
    device
        .read(&space, |r| {
            r.status(&planted)
                .is_some_and(|s| s.judged() && !s.is_valid())
        })
        .await
        .unwrap()
}

/// A device outside the project that kept a state of it from before its
/// removal seals that state again, beside a void grant of a space it
/// writes in, to that space's principal. The state is no longer current,
/// so no heal is due, and upkeep signs nothing.
#[tokio::test]
async fn a_void_grant_from_outside_of_a_replaced_state_calls_for_no_heal() {
    let (scene, kept, _) = removed_bob().await;
    let (alice, bob, hal) = (&scene.alice, &scene.bob, &scene.hal);
    let (project, team) = (scene.project, scene.team);
    let planted = plant(bob, project, team, kept.clone(), kept, None).await;
    carry(bob, alice, project).await;
    carry(bob, hal, project).await;
    assert!(judged_void(alice, project, planted).await);
    assert_eq!(space_wraps(alice, project, planted).await, 1);
    assert_eq!(heals_due(alice, project).await, 0);
    assert_eq!(heals_due(hal, project).await, 0);
    rests(&scene.clock, alice, &[project, team], 3).await;
    rests(&scene.clock, hal, &[project, team], 3).await;
}

/// The same device names the current state, which it lacks, and wraps a
/// key of its own for it. No replica can tell that wrap from a real one,
/// but its author holds no state the event names, so it wrapped nothing
/// of it: no heal is due, and upkeep signs nothing.
#[tokio::test]
async fn a_wrap_of_the_current_state_by_a_device_that_lacks_it_calls_for_no_heal() {
    let (scene, kept, now) = removed_bob().await;
    let (alice, bob, hal) = (&scene.alice, &scene.bob, &scene.hal);
    let (project, team) = (scene.project, scene.team);
    let planted = plant(bob, project, team, kept, now.clone(), Some([7; 32])).await;
    carry(bob, alice, project).await;
    carry(bob, hal, project).await;
    assert!(judged_void(alice, project, planted).await);
    assert_eq!(space_wraps(alice, project, planted).await, 1);
    assert_eq!(heals_due(alice, project).await, 0);
    assert_eq!(heals_due(hal, project).await, 0);
    rests(&scene.clock, alice, &[project, team], 3).await;
    rests(&scene.clock, hal, &[project, team], 3).await;
    assert_eq!(current(alice, project).await, now);
}

/// A writer of the project that does not administer it grants the team:
/// the grant is not valid, and its space wrap carries the current state,
/// which its author holds, to the team's devices. One of them is outside
/// the project, so the project heals, once.
#[tokio::test]
async fn a_void_grant_by_a_writer_that_holds_the_state_is_healed_once() {
    let (scene, _, now) = removed_bob().await;
    let (alice, bob, hal) = (&scene.alice, &scene.bob, &scene.hal);
    let (project, team) = (scene.project, scene.team);
    let grant = grant_unchecked(hal, project, team).await;
    carry(hal, alice, project).await;
    assert!(judged_void(alice, project, grant).await);
    assert_eq!(space_wraps(alice, project, grant).await, 1);
    scene.give(bob).await;
    assert!(
        holds_current(alice, bob, project).await,
        "the device outside the project opened the space wrap"
    );
    assert!(heals_due(alice, project).await > 0);
    assert!(
        write(hal, project, &scene.doc, " meanwhile").await,
        "a heal that is due holds no writing"
    );
    carry(hal, alice, project).await;
    assert_eq!(upkeep(&scene.clock, alice, &[project, team], 4).await, 1);
    assert_ne!(current(alice, project).await, now);
    assert_eq!(heals_due(alice, project).await, 0);
    rests(&scene.clock, alice, &[project, team], 3).await;
    scene.give(hal).await;
    assert_eq!(heals_due(hal, project).await, 0);
    rests(&scene.clock, hal, &[project, team], 3).await;
    scene.give(bob).await;
    assert!(!holds_current(alice, bob, project).await);
}

/// The project grants the team. Bob changes the team's key without having
/// seen his removal from it: that rotation is not valid in the team, and
/// wrapped its grant key for him all the same. A key change of the
/// project that notices it seals the project's state to that key: the
/// notice admits nothing, Bob is outside the project, and the project
/// heals.
#[tokio::test]
async fn a_space_wrap_sealed_to_a_rotation_that_is_not_valid_is_healed() {
    let scene = Scene::new().await;
    let (alice, bob) = (&scene.alice, &scene.bob);
    let (project, team) = (scene.project, scene.team);
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    scene.give(bob).await;
    let refused = bob.heal(team).await.unwrap();
    alice
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    for _ in 0..2 {
        carry(bob, alice, team).await;
    }
    assert!(judged_void(alice, team, refused).await);
    let later = grant_rotation(alice, team).await;
    assert_ne!(refused, later);
    let change = rotate_noticing(alice, project, team, refused, later).await;
    assert!(
        alice
            .read(&project, |r| r
                .status(&change)
                .is_some_and(|s| s.is_valid())
                && r.principals().is_empty())
            .await
            .unwrap(),
        "the key change is valid and its notice admits no principal"
    );
    scene.give(bob).await;
    assert!(
        holds_current(alice, bob, project).await,
        "the device that left the team opened the space wrap"
    );

    assert_eq!(heals_due(alice, project).await, 2, "both graphs heal");
    assert_eq!(upkeep(&scene.clock, alice, &[project, team], 4).await, 1);
    assert_eq!(heals_due(alice, project).await, 0);
    rests(&scene.clock, alice, &[project, team], 3).await;
    scene.give(&scene.hal).await;
    assert_eq!(heals_due(&scene.hal, project).await, 0);
    rests(&scene.clock, &scene.hal, &[project, team], 3).await;
    scene.give(bob).await;
    assert!(
        !holds_current(alice, bob, project).await,
        "the device that left the team does not hold the project's state"
    );
}
