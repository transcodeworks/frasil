//! A space event of a granted team that an event of the granting space
//! names, and that a device holds but has not judged, pending or held as
//! one it cannot open, counts as one it does not hold until it judges it
//! (keys.md, 3.4 Notices and space principals): no principal of the team
//! is in force there meanwhile, past the bound of roster.md, 3.18 too.

use crate::advanced::{AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_store::device_keys::SEALED_DEVICE_KEYS_BYTES;
use frasil_units::stream::Opening;
use std::sync::Arc;

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_000, Some(1_800_000_000)))
}

async fn device(key: u8, clock: &Arc<ManualClock>) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (device, _) = Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device");
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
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

/// What `from` holds of a space, events and objects, taken by `to`.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let _ = to.ingest(space, from.events(&space).await).await;
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &stored).await;
        }
    }
}

/// Every device of `devices` takes what each other one holds of `space`,
/// twice over.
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

async fn write(device: &Engine, space: EventId, doc: &Opening, words: &str) -> EventId {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), words).unwrap();
        })
        .await
        .expect("an edit")
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    device
        .document(&space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_default()
}

/// The space principals in force in `space` at `device`: each granted
/// space with its rotation.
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

/// The name of the class of `id`'s verdict in `space` at `device`, or
/// "Valid".
async fn class(device: &Engine, space: EventId, id: EventId) -> &'static str {
    device
        .read(&space, |r| match r.status(&id) {
            Some(status) => status
                .class()
                .map_or("Valid", frasil_base::errors::Class::name),
            None => "absent",
        })
        .await
        .unwrap()
}

/// `device` heals `space` once the events it cannot judge no longer hold
/// it back (roster.md, 3.18 The bound), running upkeep in `spaces` meanwhile
/// as the clock moves on.
async fn heal_when_allowed(
    clock: &ManualClock,
    device: &Engine,
    space: EventId,
    spaces: &[EventId],
) -> EventId {
    for _ in 0..40 {
        if let Ok(healed) = device.heal(space).await {
            return healed;
        }
        clock.advance(30);
        for s in spaces {
            let _ = device.maintain(*s).await;
        }
    }
    panic!("the heal is allowed past the bound");
}

/// Hands `device` the body key of `event` in `space`, as `from` holds it,
/// and judges the space again, and every space that reads it.
async fn give_body_key(from: &Engine, device: &Engine, space: EventId, event: EventId) {
    let key = from
        .read(&space, |r| r.body_key(&event).map(|key| *key))
        .await
        .unwrap()
        .unwrap();
    let mut state = device.lock().await;
    state
        .replicas
        .get_mut(&space)
        .unwrap()
        .keep_bodies(&[(event, key)]);
    let reading = device.read_timeline(&mut state).await.unwrap();
    device
        .settle(&mut state, space, Vec::new(), reading)
        .await
        .unwrap();
}

/// A team T and a project A that grants it, while T holds space events
/// only. Alice is a member of both, Frank of the team only.
struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    frank: Engine,
    team: EventId,
    project: EventId,
    team_doc: Opening,
    note: Opening,
}

impl Scene {
    async fn new() -> Self {
        let clock = clock();
        let alice = device(1, &clock).await;
        let frank = device(6, &clock).await;
        let team = alice.create_space().await.unwrap();
        grant(&alice, &frank, team, HistoryMode::WithHistory).await;
        let team_doc = alice.new_document().unwrap();
        exchange(team, &[&alice, &frank]).await;
        let project = alice.create_space().await.unwrap();
        alice
            .grant_space(project, team, Level::Write)
            .await
            .unwrap();
        let note = alice.new_document().unwrap();
        write(&alice, project, &note, "start").await;
        exchange(team, &[&alice, &frank]).await;
        exchange(project, &[&alice, &frank]).await;
        Self {
            clock,
            alice,
            frank,
            team,
            project,
            team_doc,
            note,
        }
    }

    /// A device admitted to the project by Alice "from now on" and no
    /// member of the team, started from her snapshot, then given every
    /// event of the project.
    async fn admit_on(
        &self,
        platform: Platform,
        key: u8,
    ) -> (Engine, [u8; SEALED_DEVICE_KEYS_BYTES]) {
        let (dave, sealed) = Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
            .await
            .unwrap();
        dave.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        let admitting = grant(&self.alice, &dave, self.project, HistoryMode::FromNowOn).await;
        let snapshot = self
            .alice
            .newcomer_snapshot(&self.project, admitting)
            .await
            .unwrap();
        dave.follow(self.project).await;
        dave.adopt_snapshot(self.project, &snapshot.signed, snapshot.parts())
            .await
            .unwrap();
        exchange(self.project, &[&self.alice, &self.frank, &dave]).await;
        (dave, sealed)
    }

    /// Dave, admitted to the project by Alice "from now on".
    async fn admit(&self, key: u8) -> Engine {
        let platform = Platform::memory().with_clock(self.clock.clone() as Arc<dyn Clock>);
        self.admit_on(platform, key).await.0
    }

    /// Alice removes the team from the project and grants it again: the
    /// new grant names the team's newest events.
    async fn grant_again(&self) {
        self.alice
            .remove(self.project, MemberRef::space(self.team.0))
            .await
            .unwrap();
        self.alice
            .grant_space(self.project, self.team, Level::Write)
            .await
            .unwrap();
    }

    /// Alice runs upkeep in the project until it signs a rotation, which
    /// answers a break in the team. Gives the rotation.
    async fn answer(&self) -> EventId {
        for _ in 0..200 {
            let maintained = self.alice.maintain(self.project).await.unwrap();
            if let Some(rotation) = maintained.rotation {
                return rotation;
            }
            self.clock.advance(1);
        }
        panic!("the project answers the team's break");
    }

    /// Alice's removal of Frank from the team, and the project's answer to
    /// it; Dave holds the removal, and cannot open it.
    async fn remove_frank(&self, dave: &Engine) -> EventId {
        let removal = self
            .alice
            .remove(self.team, MemberRef::device(self.frank.device_id()))
            .await
            .unwrap();
        self.answer().await;
        carry(&self.alice, dave, self.team).await;
        carry(&self.alice, dave, self.team).await;
        exchange(self.project, &[&self.alice, dave]).await;
        removal
    }
}

/// A named rotation of the team that Dave, outside it, holds and cannot
/// open counts as one he does not hold: no principal of the team is in
/// force at him, with or without a unit of the team before it, and his key
/// change past the bound reaches no device of the team. A member of the
/// team the rotation keeps reads that change once a member of both
/// delivers it; once Dave judges the rotation, he counts the principal
/// Alice counts.
#[tokio::test]
async fn a_named_event_a_device_cannot_judge_keeps_the_principal_out_of_force() {
    for with_unit in [false, true] {
        let scene = Scene::new().await;
        let gina = device(9, &scene.clock).await;
        grant(&scene.alice, &gina, scene.team, HistoryMode::WithHistory).await;
        exchange(scene.team, &[&scene.alice, &scene.frank, &gina]).await;
        exchange(scene.project, &[&scene.alice, &gina]).await;
        let dave = scene.admit(4).await;
        if with_unit {
            write(&scene.alice, scene.team, &scene.team_doc, "team").await;
        }
        let removal = scene
            .alice
            .remove(scene.team, MemberRef::device(scene.frank.device_id()))
            .await
            .unwrap();
        scene.answer().await;
        write(&scene.alice, scene.project, &scene.note, " secret").await;
        carry(&scene.alice, &dave, scene.team).await;
        carry(&scene.alice, &dave, scene.team).await;
        exchange(scene.project, &[&scene.alice, &dave, &gina]).await;
        exchange(scene.team, &[&scene.alice, &gina]).await;
        let at_alice = principals(&scene.alice, scene.project).await;
        assert_eq!(at_alice, vec![(scene.team, removal)], "{with_unit}");
        assert_eq!(class(&dave, scene.team, removal).await, "Sealed");
        assert_eq!(principals(&dave, scene.project).await, Vec::new());
        heal_when_allowed(
            &scene.clock,
            &dave,
            scene.project,
            &[scene.team, scene.project],
        )
        .await;
        write(&dave, scene.project, &scene.note, " dave").await;
        carry(&scene.alice, &scene.frank, scene.team).await;
        for _ in 0..2 {
            for to in [&scene.frank, &gina, &scene.alice] {
                carry(&dave, to, scene.project).await;
                carry(&scene.alice, to, scene.project).await;
            }
        }
        assert_eq!(
            text(&scene.frank, scene.project, &scene.note).await,
            "start",
            "{with_unit}"
        );
        assert_eq!(
            text(&gina, scene.project, &scene.note).await,
            "start secret",
            "{with_unit}"
        );
        // A member of both delivers what Dave's change left out.
        for _ in 0..200 {
            scene.alice.maintain(scene.project).await.unwrap();
            exchange(scene.project, &[&scene.alice, &gina, &dave]).await;
            if text(&gina, scene.project, &scene.note).await == "start secret dave" {
                break;
            }
            scene.clock.advance(1);
        }
        assert_eq!(
            text(&gina, scene.project, &scene.note).await,
            "start secret dave",
            "{with_unit}"
        );
        // Dave judges the removal once he holds its body key.
        give_body_key(&scene.alice, &dave, scene.team, removal).await;
        if with_unit {
            // Behind a unit of the team he holds and cannot open, the
            // removal still waits.
            assert_eq!(class(&dave, scene.team, removal).await, "Pending");
            assert_eq!(principals(&dave, scene.project).await, Vec::new());
        } else {
            assert_eq!(class(&dave, scene.team, removal).await, "Valid");
            assert_eq!(principals(&dave, scene.project).await, at_alice);
        }
    }
}

/// A grant of the team signed after the team removed Frank names the
/// removal. Dave, outside the team, holds it and cannot open it: he counts
/// no principal of the team, and his key change past the bound reaches no
/// device of the team.
#[tokio::test]
async fn a_grant_that_names_an_event_a_device_cannot_open_admits_no_principal_there() {
    let scene = Scene::new().await;
    let dave = scene.admit(4).await;
    let removal = scene
        .alice
        .remove(scene.team, MemberRef::device(scene.frank.device_id()))
        .await
        .unwrap();
    carry(&scene.alice, &dave, scene.team).await;
    assert_eq!(class(&dave, scene.team, removal).await, "Sealed");
    scene.grant_again().await;
    write(&scene.alice, scene.project, &scene.note, " secret").await;
    exchange(scene.project, &[&scene.alice, &dave]).await;
    let named = scene
        .alice
        .read(&scene.project, |r| r.named_in(&scene.team))
        .await
        .unwrap();
    assert!(named.contains(&removal), "{named:?}");
    assert_eq!(principals(&dave, scene.project).await, Vec::new());
    heal_when_allowed(
        &scene.clock,
        &dave,
        scene.project,
        &[scene.team, scene.project],
    )
    .await;
    write(&dave, scene.project, &scene.note, " dave").await;
    carry(&scene.alice, &scene.frank, scene.team).await;
    for _ in 0..2 {
        carry(&scene.alice, &scene.frank, scene.project).await;
        carry(&dave, &scene.frank, scene.project).await;
    }
    assert_eq!(
        text(&scene.frank, scene.project, &scene.note).await,
        "start"
    );
}

/// The rule holds across a restart: Dave, opened again, still counts no
/// principal of the team while the named removal is one he cannot open,
/// and counts Alice's once he judges it.
#[tokio::test]
async fn a_named_event_not_judged_keeps_the_principal_out_of_force_after_a_restart() {
    let scene = Scene::new().await;
    let platform = Platform::memory().with_clock(scene.clock.clone() as Arc<dyn Clock>);
    let (dave, sealed) = scene.admit_on(platform.clone(), 4).await;
    let removal = scene.remove_frank(&dave).await;
    assert_eq!(principals(&dave, scene.project).await, Vec::new());
    drop(dave);
    let dave = Engine::open(
        platform.clone(),
        &sealed,
        &[4; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    assert_eq!(class(&dave, scene.team, removal).await, "Sealed");
    assert_eq!(principals(&dave, scene.project).await, Vec::new());
    give_body_key(&scene.alice, &dave, scene.team, removal).await;
    assert_eq!(class(&dave, scene.team, removal).await, "Valid");
    assert_eq!(
        principals(&dave, scene.project).await,
        principals(&scene.alice, scene.project).await
    );
}

/// What the rule does not touch: while Dave counts no principal of the
/// team, a document edit he writes past the bound, sealed under the state
/// he holds, reads at Gina, a member of the team outside the project, and
/// not at Frank, whom the removal took out.
#[tokio::test]
async fn a_device_that_cannot_judge_a_named_event_still_writes_to_the_team() {
    let scene = Scene::new().await;
    let gina = device(9, &scene.clock).await;
    grant(&scene.alice, &gina, scene.team, HistoryMode::WithHistory).await;
    exchange(scene.team, &[&scene.alice, &scene.frank, &gina]).await;
    exchange(scene.project, &[&scene.alice, &gina]).await;
    let dave = scene.admit(4).await;
    scene.remove_frank(&dave).await;
    exchange(scene.project, &[&scene.alice, &dave, &gina]).await;
    exchange(scene.team, &[&scene.alice, &gina]).await;
    assert_eq!(principals(&dave, scene.project).await, Vec::new());
    scene.clock.advance(600);
    let _ = dave.maintain(scene.project).await;
    write(&dave, scene.project, &scene.note, " dave").await;
    carry(&scene.alice, &scene.frank, scene.team).await;
    for to in [&scene.frank, &gina] {
        carry(&dave, to, scene.project).await;
        carry(&scene.alice, to, scene.project).await;
    }
    assert_eq!(text(&gina, scene.project, &scene.note).await, "start dave");
    assert_eq!(
        text(&scene.frank, scene.project, &scene.note).await,
        "start"
    );
}
