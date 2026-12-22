//! A base stub stands for a unit only (units.md, 3.9 "A base"): a signed
//! event of another kind whose ID a stub of a newcomer's base names takes
//! the stub's place whenever it arrives, by intake or in a later space
//! snapshot's log entry, and the stub is reported as `BadStub`; a base
//! takes no stub of an event held already as another kind.

use crate::advanced::{AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use frasil_events::{EventId, kind};
use frasil_space::{HistoryMode, Level, MemberRef, Via};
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

/// A stub of kind 4 for an event `device` holds of `space`, as the log
/// entry of a space snapshot carries one.
async fn entry_stub_of(device: &Engine, space: EventId, id: EventId) -> frasil_units::Stub {
    device
        .read(&space, |r| {
            let log = r.log().unwrap();
            let event = log.event(id).unwrap();
            frasil_units::Stub {
                id,
                author: *event.author(),
                seq: event.seq(),
                height: log.height(id).unwrap(),
                kind: kind::UNIT,
                stream: None,
                cuts: frasil_events::Cuts::of(event),
            }
        })
        .await
        .unwrap()
}

/// Takes `stub` into `device`'s base of `space` at its heads, and into its
/// `state` record, as a space snapshot's log entry gives a base, then
/// judges the space again, and every space that reads it.
async fn take_into_base(device: &Engine, space: EventId, stub: frasil_units::Stub) {
    let mut state = device.lock().await;
    let replica = state.replicas.get_mut(&space).unwrap();
    let heads = replica.heads();
    let stubs = Some(vec![stub.to_value().encode()]);
    replica.set_base(heads.clone(), vec![stub]);
    let kept = crate::device::log_state(&state.vault, &space.0)
        .await
        .unwrap();
    let mut batch = crate::at_rest::Batch::default();
    state
        .vault
        .put(
            &mut batch,
            &space.0,
            frasil_store::Table::State,
            &[],
            &frasil_store::TableValue::State(frasil_store::tables::LogState {
                base_heads: Some(heads.iter().map(|id| id.0).collect()),
                base_stubs: stubs,
                ..kept
            }),
        )
        .unwrap();
    state.vault.commit(batch).await.unwrap();
    let reading = device.read_timeline(&mut state).await.unwrap();
    device
        .settle(&mut state, space, Vec::new(), reading)
        .await
        .unwrap();
}

/// Judges `space` again at `device`, and every space that reads it.
async fn judge_again(device: &Engine, space: EventId) {
    let mut state = device.lock().await;
    let reading = device.read_timeline(&mut state).await.unwrap();
    device
        .settle(&mut state, space, Vec::new(), reading)
        .await
        .unwrap();
}

/// Whether `device`'s base of `space` holds a stub of `id`, and whether it
/// reported a stub of `id` as contradicted.
async fn base_of(device: &Engine, space: EventId, id: EventId) -> (bool, bool) {
    device
        .read(&space, |r| {
            (r.base_stubs(&id), r.contradicted_base().contains(&id))
        })
        .await
        .unwrap()
}

/// Whether `device` places `id` in its log of `space`.
async fn places(device: &Engine, space: EventId, id: EventId) -> bool {
    device
        .read(&space, |r| r.log().is_some_and(|log| log.contains(id)))
        .await
        .unwrap()
}

/// A team T and a project A that grants it, while T holds space events
/// only. Alice is a member of both, Frank of the team only.
struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    frank: Engine,
    team: EventId,
    project: EventId,
}

impl Scene {
    async fn new() -> Self {
        let clock = clock();
        let alice = device(1, &clock).await;
        let frank = device(6, &clock).await;
        let team = alice.create_space().await.unwrap();
        grant(&alice, &frank, team, HistoryMode::WithHistory).await;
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
        }
    }

    /// `dave`, admitted by Alice "from now on" to `space`, started from
    /// her snapshot.
    async fn admit_to(&self, dave: &Engine, space: EventId) {
        let admitting = grant(&self.alice, dave, space, HistoryMode::FromNowOn).await;
        let snapshot = self
            .alice
            .newcomer_snapshot(&space, admitting)
            .await
            .unwrap();
        dave.follow(space).await;
        dave.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
            .await
            .unwrap();
    }

    /// Dave, admitted to the project by Alice "from now on" and no member
    /// of the team, then given every event of the project.
    async fn admit(&self, key: u8) -> Engine {
        let dave = device(key, &self.clock).await;
        self.admit_to(&dave, self.project).await;
        exchange(self.project, &[&self.alice, &self.frank, &dave]).await;
        dave
    }

    /// A later space event of the team: Alice admits one more device to
    /// it.
    async fn team_event(&self) -> EventId {
        let gina = device(7, &self.clock).await;
        grant(&self.alice, &gina, self.team, HistoryMode::WithHistory).await
    }

    /// A second space that grants the team, to which Alice admits `dave`
    /// "from now on": its snapshot carries the team's log as Alice holds
    /// it.
    async fn second_space(&self, dave: &Engine) -> EventId {
        let second = self.alice.create_space().await.unwrap();
        self.alice
            .grant_space(second, self.team, Level::Write)
            .await
            .unwrap();
        self.admit_to(dave, second).await;
        second
    }
}

/// A space event of the team that Dave's base names as a unit, as a space
/// snapshot's log entry may: once the event reaches Dave by intake it is
/// placed and judged as any event of the team he holds, and the stub
/// leaves his base and is reported.
#[tokio::test]
async fn a_space_event_a_base_stub_names_takes_the_stubs_place() {
    let scene = Scene::new().await;
    let dave = scene.admit(4).await;
    let event = scene.team_event().await;
    take_into_base(
        &dave,
        scene.team,
        entry_stub_of(&scene.alice, scene.team, event).await,
    )
    .await;
    assert_eq!(base_of(&dave, scene.team, event).await, (true, false));
    carry(&scene.alice, &dave, scene.team).await;
    carry(&scene.alice, &dave, scene.team).await;
    assert!(places(&dave, scene.team, event).await);
    assert_eq!(base_of(&dave, scene.team, event).await, (false, true));
    assert_eq!(class(&dave, scene.team, event).await, "Sealed");
}

/// A space event that Dave holds already when a base names it as a unit:
/// the base does not take that stub, and reports it.
#[tokio::test]
async fn a_base_takes_no_stub_of_a_space_event_held_already() {
    let scene = Scene::new().await;
    let dave = scene.admit(4).await;
    let event = scene.team_event().await;
    carry(&scene.alice, &dave, scene.team).await;
    assert!(places(&dave, scene.team, event).await);
    take_into_base(
        &dave,
        scene.team,
        entry_stub_of(&scene.alice, scene.team, event).await,
    )
    .await;
    assert_eq!(base_of(&dave, scene.team, event).await, (false, true));
    assert!(places(&dave, scene.team, event).await);
}

/// A base stub whose event Dave does not receive stays in his base, across
/// a restart. Once the event arrives the stub leaves it, and the stored
/// base, so that a restart does not bring it back.
#[tokio::test]
async fn a_base_stub_stays_until_its_event_arrives_and_not_after() {
    let scene = Scene::new().await;
    let platform = Platform::memory().with_clock(scene.clock.clone() as Arc<dyn Clock>);
    let (dave, sealed) =
        Engine::create(platform.clone(), &[4; 32], AdapterRegistry::with_builtins())
            .await
            .unwrap();
    dave.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    scene.admit_to(&dave, scene.project).await;
    exchange(scene.project, &[&scene.alice, &dave]).await;
    let event = scene.team_event().await;
    take_into_base(
        &dave,
        scene.team,
        entry_stub_of(&scene.alice, scene.team, event).await,
    )
    .await;
    let open = || async {
        Engine::open(
            platform.clone(),
            &sealed,
            &[4; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap()
    };
    drop(dave);
    let dave = open().await;
    assert_eq!(base_of(&dave, scene.team, event).await, (true, false));
    assert!(!places(&dave, scene.team, event).await);
    carry(&scene.alice, &dave, scene.team).await;
    assert!(places(&dave, scene.team, event).await);
    assert_eq!(base_of(&dave, scene.team, event).await, (false, true));
    drop(dave);
    let dave = open().await;
    assert!(places(&dave, scene.team, event).await);
    assert!(!base_of(&dave, scene.team, event).await.0);
}

/// Two snapshots that disagree: the one Dave started from names a space
/// event of the team as a unit, and the snapshot of a second space that
/// grants the team carries that event. The event takes the stub's place,
/// and the project, which grants the team again and names the event, is
/// judged again at once: what Dave counts there is what judging it again
/// gives.
#[tokio::test]
async fn a_later_snapshot_that_carries_the_event_takes_the_stubs_place() {
    let scene = Scene::new().await;
    let dave = scene.admit(4).await;
    let event = scene.team_event().await;
    take_into_base(
        &dave,
        scene.team,
        entry_stub_of(&scene.alice, scene.team, event).await,
    )
    .await;
    scene
        .alice
        .remove(scene.project, MemberRef::space(scene.team.0))
        .await
        .unwrap();
    scene
        .alice
        .grant_space(scene.project, scene.team, Level::Write)
        .await
        .unwrap();
    exchange(scene.project, &[&scene.alice, &dave]).await;
    let named = scene
        .alice
        .read(&scene.project, |r| r.named_in(&scene.team))
        .await
        .unwrap();
    assert!(named.contains(&event), "{named:?}");
    scene.second_space(&dave).await;
    assert!(places(&dave, scene.team, event).await);
    assert_eq!(base_of(&dave, scene.team, event).await, (false, true));
    let counted = principals(&dave, scene.project).await;
    judge_again(&dave, scene.team).await;
    assert_eq!(principals(&dave, scene.project).await, counted);
}

/// A later space snapshot takes nothing else of a log Dave follows: a
/// space event of the team that no stub of his base names, carried in the
/// second space's snapshot, is not placed by it, as before.
#[tokio::test]
async fn a_later_snapshot_takes_no_other_event_of_a_followed_log() {
    let scene = Scene::new().await;
    let dave = scene.admit(4).await;
    let event = scene.team_event().await;
    scene.second_space(&dave).await;
    assert!(!places(&dave, scene.team, event).await);
    assert_eq!(base_of(&dave, scene.team, event).await, (false, false));
    carry(&scene.alice, &dave, scene.team).await;
    assert!(places(&dave, scene.team, event).await);
}

/// Of what `from` holds of `space`, the events `ids` alone, taken by `to`.
async fn carry_only(from: &Engine, to: &Engine, space: EventId, ids: &[EventId]) {
    let signed = from
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| {
            crate::intake::read_event(signed).is_ok_and(|event| ids.contains(&event.id()))
        })
        .collect();
    let _ = to.ingest(space, signed).await;
}

/// An event placed on a base stub waits again once the stub's event shows
/// the stub false, and with it while a parent of that event is missing.
/// Both are placed once the parent arrives. A restart at either point
/// leaves the log as it was.
#[tokio::test]
async fn an_event_placed_on_a_base_stub_waits_for_the_stubs_event() {
    let scene = Scene::new().await;
    let platform = Platform::memory().with_clock(scene.clock.clone() as Arc<dyn Clock>);
    let (dave, sealed) =
        Engine::create(platform.clone(), &[4; 32], AdapterRegistry::with_builtins())
            .await
            .unwrap();
    dave.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    scene.admit_to(&dave, scene.project).await;
    exchange(scene.project, &[&scene.alice, &dave]).await;
    let history = HistoryMode::WithHistory;
    let eighth = device(8, &scene.clock).await;
    let parent = grant(&scene.alice, &eighth, scene.team, history).await;
    let event = scene.team_event().await;
    let ninth = device(9, &scene.clock).await;
    let later = grant(&scene.alice, &ninth, scene.team, history).await;
    take_into_base(
        &dave,
        scene.team,
        entry_stub_of(&scene.alice, scene.team, event).await,
    )
    .await;
    carry_only(&scene.alice, &dave, scene.team, &[later]).await;
    assert!(places(&dave, scene.team, later).await);
    carry_only(&scene.alice, &dave, scene.team, &[event]).await;
    assert_eq!(base_of(&dave, scene.team, event).await, (false, true));
    assert!(!places(&dave, scene.team, event).await);
    assert!(!places(&dave, scene.team, later).await);
    let open = || async {
        Engine::open(
            platform.clone(),
            &sealed,
            &[4; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap()
    };
    drop(dave);
    let dave = open().await;
    assert!(!base_of(&dave, scene.team, event).await.0);
    assert!(!places(&dave, scene.team, event).await);
    assert!(!places(&dave, scene.team, later).await);
    carry_only(&scene.alice, &dave, scene.team, &[parent]).await;
    for id in [parent, event, later] {
        assert!(places(&dave, scene.team, id).await);
    }
    drop(dave);
    let dave = open().await;
    for id in [parent, event, later] {
        assert!(places(&dave, scene.team, id).await);
    }
}
