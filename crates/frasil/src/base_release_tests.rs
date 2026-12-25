//! A device entitled to a space's past releases the stubs of its base as
//! their units arrive (units.md, 3.9 "A base", "Entitled to the past"): a
//! team's log, carried in the snapshot of a project that grants the team,
//! gives a device admitted to the project "from now on" a base whose stubs
//! stand for the team's units. Admitted to the team "with history", the
//! device places those units as they arrive, each in its stub's place, and
//! holds the same after a restart. Nothing else releases a stub.

use crate::advanced::{AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use crate::snapshots::NewcomerSnapshot;
use frasil_events::{EventId, kind};
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::snapshot::SpaceSnapshot;
use frasil_units::stream::Opening;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Bob's key, with which his device opens again.
const BOB: u8 = 4;

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_000, Some(1_800_000_000)))
}

/// A device on `platform`, made with `key` or, given its sealed state,
/// opened again; it forgets nothing.
async fn device_on(platform: &Platform, key: u8, sealed: Option<&[u8]>) -> (Engine, Vec<u8>) {
    let registry = AdapterRegistry::with_builtins();
    let (device, sealed) = match sealed {
        Some(sealed) => (
            Engine::open(platform.clone(), sealed, &[key; 32], registry)
                .await
                .expect("the device opens again"),
            sealed.to_vec(),
        ),
        None => {
            let (device, sealed) = Engine::create(platform.clone(), &[key; 32], registry)
                .await
                .expect("a device");
            (device, sealed.to_vec())
        }
    };
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    (device, sealed)
}

async fn device(key: u8, clock: &Arc<ManualClock>) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    device_on(&platform, key, None).await.0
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

async fn write(device: &Engine, space: EventId, doc: &Opening, words: &str) -> EventId {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), words).unwrap();
        })
        .await
        .expect("an edit")
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> Result<String, String> {
    device
        .document(&space, &doc.stream())
        .await
        .map(|doc| doc.get_text("body").to_string())
        .map_err(|e| e.to_string())
}

/// The objects `to` misses of `space` that `from` stores, taken by `to`.
async fn objects(from: &Engine, to: &Engine, space: EventId) {
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &stored).await;
        }
    }
}

/// What `from` holds of a space, events and objects, taken by `to`.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    carry_events(from, to, space, |_| true).await;
    objects(from, to, space).await;
}

/// Of the events `from` holds of `space`, those `keep` takes, taken by
/// `to` in one intake.
async fn carry_events(
    from: &Engine,
    to: &Engine,
    space: EventId,
    keep: impl Fn(&frasil_events::Event) -> bool,
) {
    to.follow(space).await;
    let signed = from
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| crate::intake::read_event(signed).is_ok_and(|event| keep(&event)))
        .collect();
    let _ = to.ingest(space, signed).await;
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

/// Whether `device` places `id` in its log of `space`, and holds no stub of
/// it there, as a replica that never held the stub.
async fn places(device: &Engine, space: EventId, id: EventId) -> bool {
    device
        .read(&space, |r| {
            r.log()
                .is_some_and(|log| log.contains(id) && log.stub(id).is_none())
        })
        .await
        .unwrap()
}

/// Whether `device` asks for `id` behind a stub of its base of `space`:
/// among the stubs it asks for, and among the events it wants.
async fn asks(device: &Engine, space: EventId, id: EventId) -> bool {
    device
        .read(&space, |r| {
            let asked = r.stubs_asked().contains(&id);
            assert_eq!(asked, r.wanted().contains(&id), "asked and wanted");
            asked
        })
        .await
        .unwrap()
}

/// The name of the class of `id`'s verdict in `space` at `device`,
/// "Valid", or "absent".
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

/// What `device` derives of `space` for each event `reference` holds: its
/// verdict, height and place in canonical order; then the level of each
/// member of the roster, and the team's note.
async fn derived(
    device: &Engine,
    reference: &Engine,
    space: EventId,
    note: &Opening,
) -> (
    Vec<(EventId, String, Option<u64>)>,
    Vec<EventId>,
    Vec<String>,
    Result<String, String>,
) {
    let ids: Vec<EventId> = reference
        .events(&space)
        .await
        .iter()
        .filter_map(|signed| crate::intake::read_event(signed).ok())
        .map(|event| event.id())
        .collect();
    let (events, order, roster) = device
        .read(&space, |r| {
            let log = r.log().expect("the log");
            let mut events: Vec<(EventId, String, Option<u64>)> = ids
                .iter()
                .map(|id| (*id, format!("{:?}", r.status(id)), log.height(*id)))
                .collect();
            events.sort();
            let order = log.canonical().into_iter().collect();
            let roster = r
                .roster()
                .members_in()
                .map(|(member, state)| format!("{member:?} {:?} {:?}", state.level, state.history))
                .collect();
            (events, order, roster)
        })
        .await
        .unwrap();
    (events, order, roster, text(device, space, note).await)
}

/// A team T and a project A that grants it. Alice writes the team's note
/// and admits Frank to the team "with history", citing the note's unit;
/// she admits Bob to the project "from now on", and Bob starts the project
/// from her snapshot, which carries the team's log: his base of it holds a
/// stub of the note's unit.
struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    frank: Engine,
    bob_platform: Platform,
    bob_sealed: Vec<u8>,
    team: EventId,
    project: EventId,
    note: Opening,
    /// The note's first unit, which Bob's base stubs.
    first: EventId,
}

impl Scene {
    /// The scene, with the team's ID sorting before the project's or
    /// after it, as the device refreshes them in that order when it opens.
    async fn new(team_first: bool) -> (Self, Engine) {
        let clock = clock();
        let alice = device(1, &clock).await;
        let frank = device(6, &clock).await;
        let bob_platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
        let (bob, bob_sealed) = device_on(&bob_platform, BOB, None).await;
        let one = alice.create_space().await.unwrap();
        let two = alice.create_space().await.unwrap();
        let (low, high) = (one.min(two), one.max(two));
        let (team, project) = if team_first { (low, high) } else { (high, low) };
        let note = alice.new_document().unwrap();
        let first = write(&alice, team, &note, "team").await;
        grant(&alice, &frank, team, HistoryMode::WithHistory).await;
        exchange(team, &[&alice, &frank]).await;
        alice
            .grant_space(project, team, Level::Write)
            .await
            .unwrap();
        let admitting = grant(&alice, &bob, project, HistoryMode::FromNowOn).await;
        let snapshot = alice.newcomer_snapshot(&project, admitting).await.unwrap();
        bob.follow(project).await;
        bob.adopt_snapshot(project, &snapshot.signed, snapshot.parts())
            .await
            .unwrap();
        carry(&alice, &bob, project).await;
        let scene = Self {
            clock,
            alice,
            frank,
            bob_platform,
            bob_sealed,
            team,
            project,
            note,
            first,
        };
        assert_eq!(base_of(&bob, team, first).await, (true, false));
        assert!(!places(&bob, team, first).await);
        assert!(!asks(&bob, team, first).await);
        (scene, bob)
    }

    /// Bob's device, stopped and opened again from its store.
    async fn reopen(&self, bob: Engine) -> Engine {
        drop(bob);
        device_on(&self.bob_platform, BOB, Some(&self.bob_sealed))
            .await
            .0
    }

    /// Alice admits a device to the team "with history": a space event of
    /// the team, which then holds her later events.
    async fn team_event(&self, key: u8) -> EventId {
        let other = device(key, &self.clock).await;
        grant(&self.alice, &other, self.team, HistoryMode::WithHistory).await
    }
}

/// Admitted to the team "with history", Bob places the note's unit in its
/// stub's place as it arrives with his grant, reads what a member reads,
/// and after a restart holds the unit and no stub, with nothing more
/// received: the stub left the `state` record in the commit that stored
/// the unit.
#[tokio::test]
async fn a_released_stub_stays_released_after_a_restart() {
    for team_first in [true, false] {
        let (scene, bob) = Scene::new(team_first).await;
        grant(&scene.alice, &bob, scene.team, HistoryMode::WithHistory).await;
        write(&scene.alice, scene.team, &scene.note, " more").await;
        carry(&scene.alice, &bob, scene.team).await;
        assert!(
            places(&bob, scene.team, scene.first).await,
            "team first: {team_first}"
        );
        assert_eq!(base_of(&bob, scene.team, scene.first).await, (false, false));
        assert!(!asks(&bob, scene.team, scene.first).await);
        assert_eq!(
            text(&bob, scene.team, &scene.note).await,
            Ok("team more".to_owned())
        );
        let bob = scene.reopen(bob).await;
        assert!(
            places(&bob, scene.team, scene.first).await,
            "team first: {team_first}"
        );
        assert_eq!(base_of(&bob, scene.team, scene.first).await, (false, false));
        assert_eq!(class(&bob, scene.team, scene.first).await, "Valid");
        assert_eq!(
            text(&bob, scene.team, &scene.note).await,
            Ok("team more".to_owned())
        );
        assert!(
            !bob.read(&scene.team, |r| r.snapshot_missing())
                .await
                .unwrap()
        );
    }
}

/// Admitted to the team "from now on", Bob releases nothing: the stub
/// stays, the unit is not placed, and he does not ask for it, before a
/// restart and after.
#[tokio::test]
async fn a_grant_from_now_on_releases_no_stub() {
    let (scene, bob) = Scene::new(true).await;
    let admitting = grant(&scene.alice, &bob, scene.team, HistoryMode::FromNowOn).await;
    carry(&scene.alice, &bob, scene.team).await;
    carry(&scene.alice, &bob, scene.team).await;
    assert_eq!(class(&bob, scene.team, admitting).await, "Valid");
    assert_eq!(base_of(&bob, scene.team, scene.first).await, (true, false));
    assert!(!places(&bob, scene.team, scene.first).await);
    assert!(!asks(&bob, scene.team, scene.first).await);
    let bob = scene.reopen(bob).await;
    carry(&scene.alice, &bob, scene.team).await;
    assert_eq!(base_of(&bob, scene.team, scene.first).await, (true, false));
    assert!(!places(&bob, scene.team, scene.first).await);
    assert!(!asks(&bob, scene.team, scene.first).await);
}

/// Bob's grant "with history" waits for a parent he lacks: he places no
/// unit of his base and asks for none, though the unit arrives with the
/// grant. Once the parent arrives the grant is valid, and he asks for the
/// unit, which he did not keep, and places it when it arrives again.
#[tokio::test]
async fn no_stub_is_released_while_the_grant_waits() {
    let (scene, bob) = Scene::new(true).await;
    let parent = scene.team_event(7).await;
    let admitting = grant(&scene.alice, &bob, scene.team, HistoryMode::WithHistory).await;
    carry_events(&scene.alice, &bob, scene.team, |event| event.id() != parent).await;
    assert_eq!(class(&bob, scene.team, admitting).await, "absent");
    assert!(!places(&bob, scene.team, scene.first).await);
    assert_eq!(base_of(&bob, scene.team, scene.first).await, (true, false));
    assert!(!asks(&bob, scene.team, scene.first).await);
    carry_events(&scene.alice, &bob, scene.team, |event| event.id() == parent).await;
    assert_eq!(class(&bob, scene.team, admitting).await, "Valid");
    assert!(!places(&bob, scene.team, scene.first).await);
    assert!(asks(&bob, scene.team, scene.first).await);
    carry(&scene.alice, &bob, scene.team).await;
    assert!(places(&bob, scene.team, scene.first).await);
    assert_eq!(base_of(&bob, scene.team, scene.first).await, (false, false));
}

/// Bob's grant "with history" follows a checkpoint of the team whose
/// record he does not hold: held, and not judged, it releases nothing.
/// Once the record arrives the grant is valid, and he asks for the unit
/// and places it.
#[tokio::test]
async fn no_stub_is_released_while_the_grant_is_unjudged() {
    let (scene, bob) = Scene::new(true).await;
    scene.alice.propose_checkpoint(scene.team).await.unwrap();
    let admitting = grant(&scene.alice, &bob, scene.team, HistoryMode::WithHistory).await;
    carry_events(&scene.alice, &bob, scene.team, |_| true).await;
    assert!(
        bob.read(&scene.team, |r| r
            .log()
            .is_some_and(|log| log.contains(admitting)))
            .await
            .unwrap(),
        "the grant is held"
    );
    assert_ne!(class(&bob, scene.team, admitting).await, "Valid");
    assert!(!places(&bob, scene.team, scene.first).await);
    assert_eq!(base_of(&bob, scene.team, scene.first).await, (true, false));
    assert!(!asks(&bob, scene.team, scene.first).await);
    objects(&scene.alice, &bob, scene.team).await;
    assert_eq!(class(&bob, scene.team, admitting).await, "Valid");
    carry(&scene.alice, &bob, scene.team).await;
    assert!(places(&bob, scene.team, scene.first).await);
    assert_eq!(base_of(&bob, scene.team, scene.first).await, (false, false));
}

/// Bob, admitted to the team "with history", receives every event of the
/// team but the note's second unit, which a later member's admission
/// cites: he places the first, and asks for the second. Removed, he receives the second and does not place
/// it, nor asks for it, and keeps the first, after a restart too. Admitted
/// again "with history", he places the second.
#[tokio::test]
async fn leaving_keeps_what_was_placed_and_a_second_admission_releases_the_rest() {
    let (scene, bob, second) = two_stubs().await;
    grant(&scene.alice, &bob, scene.team, HistoryMode::WithHistory).await;
    carry_events(&scene.alice, &bob, scene.team, |event| event.id() != second).await;
    assert!(places(&bob, scene.team, scene.first).await);
    assert!(!places(&bob, scene.team, second).await);
    assert_eq!(base_of(&bob, scene.team, second).await, (true, false));
    assert!(asks(&bob, scene.team, second).await);

    scene
        .alice
        .remove(scene.team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry_events(&scene.alice, &bob, scene.team, |event| event.id() != second).await;
    assert!(!asks(&bob, scene.team, second).await);
    carry(&scene.alice, &bob, scene.team).await;
    assert!(!places(&bob, scene.team, second).await);
    assert_eq!(base_of(&bob, scene.team, second).await, (true, false));
    assert!(places(&bob, scene.team, scene.first).await);
    let bob = scene.reopen(bob).await;
    carry(&scene.alice, &bob, scene.team).await;
    assert!(places(&bob, scene.team, scene.first).await);
    assert!(!places(&bob, scene.team, second).await);
    assert_eq!(base_of(&bob, scene.team, second).await, (true, false));
    assert!(!asks(&bob, scene.team, second).await);

    grant(&scene.alice, &bob, scene.team, HistoryMode::WithHistory).await;
    carry(&scene.alice, &bob, scene.team).await;
    assert!(places(&bob, scene.team, second).await);
    assert_eq!(base_of(&bob, scene.team, second).await, (false, false));
    assert!(places(&bob, scene.team, scene.first).await);
}

/// The scene with a second unit stubbed in Bob's base: Alice writes again
/// in the team's note and admits one more device, citing it, before she
/// admits Bob to the project. Gives the second unit.
async fn two_stubs() -> (Scene, Engine, EventId) {
    let clock = clock();
    let alice = device(1, &clock).await;
    let frank = device(6, &clock).await;
    let bob_platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (bob, bob_sealed) = device_on(&bob_platform, BOB, None).await;
    let team = alice.create_space().await.unwrap();
    let project = alice.create_space().await.unwrap();
    let note = alice.new_document().unwrap();
    let first = write(&alice, team, &note, "team").await;
    grant(&alice, &frank, team, HistoryMode::WithHistory).await;
    let second = write(&alice, team, &note, " second").await;
    let gina = device(7, &clock).await;
    grant(&alice, &gina, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank]).await;
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    let admitting = grant(&alice, &bob, project, HistoryMode::FromNowOn).await;
    let snapshot = alice.newcomer_snapshot(&project, admitting).await.unwrap();
    bob.follow(project).await;
    bob.adopt_snapshot(project, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(&alice, &bob, project).await;
    let scene = Scene {
        clock,
        alice,
        frank,
        bob_platform,
        bob_sealed,
        team,
        project,
        note,
        first,
    };
    for unit in [first, second] {
        assert_eq!(base_of(&bob, team, unit).await, (true, false));
    }
    (scene, bob, second)
}

/// Bob's verdicts and what he derives of the team, once the stub is
/// released, equal Frank's, who was admitted "with history" before
/// anything rested on the note's unit and never held a stub of it: each
/// event's verdict and height, the canonical order, the roster and the
/// note. The events Bob had placed on the stub are judged again on the
/// unit.
#[tokio::test]
async fn a_released_device_judges_as_a_member_with_history_from_the_start() {
    let (scene, bob) = Scene::new(true).await;
    let on_stub: Vec<EventId> = bob
        .read(&scene.team, |r| {
            let log = r.log().unwrap();
            log.events()
                .filter(|event| event.parents().contains(&scene.first))
                .map(frasil_events::Event::id)
                .collect()
        })
        .await
        .unwrap();
    assert!(!on_stub.is_empty(), "Bob placed events on the stub");
    grant(&scene.alice, &bob, scene.team, HistoryMode::WithHistory).await;
    write(&scene.alice, scene.team, &scene.note, " more").await;
    exchange(scene.team, &[&scene.alice, &scene.frank]).await;
    carry(&scene.alice, &bob, scene.team).await;
    assert!(places(&bob, scene.team, scene.first).await);
    let at_frank = derived(&scene.frank, &scene.frank, scene.team, &scene.note).await;
    assert_eq!(
        derived(&bob, &scene.frank, scene.team, &scene.note).await,
        at_frank
    );
    for id in on_stub {
        assert_eq!(class(&bob, scene.team, id).await, "Valid");
    }
    let bob = scene.reopen(bob).await;
    assert_eq!(
        derived(&bob, &scene.frank, scene.team, &scene.note).await,
        at_frank
    );
    let _ = scene.project;
}

/// A stub of Dave's base whose `seq` differs from its unit's, and one that
/// matches. Before he is entitled, the units reach him and neither is
/// placed; each is checked against its stub, and the one that lied is
/// reported against its sender at once. Entitled to the team's past, Dave asks for both, and places
/// both as they arrive: a unit's ID is the hash of the signed event, so the
/// unit is the event the stub stood for whatever the stub said. Both stubs
/// leave his base, the one that lied is reported against its sender, and
/// he reads both documents as Alice does, after a restart too.
#[tokio::test]
async fn a_unit_that_differs_from_its_stub_takes_its_place_all_the_same() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (dave, sealed) = device_on(&platform, 5, None).await;
    let team = alice.create_space().await.unwrap();
    let note = alice.new_document().unwrap();
    let other = alice.new_document().unwrap();
    let honest = write(&alice, team, &note, "team").await;
    let lied = write(&alice, team, &other, "other").await;
    carry_events(&alice, &dave, team, |event| event.kind() != kind::UNIT).await;
    let mut stubs = Vec::new();
    for (id, lie) in [(honest, 0), (lied, 1)] {
        let mut stub = entry_stub_of(&alice, team, id).await;
        stub.seq += lie;
        stubs.push(stub);
    }
    take_into_base(&dave, team, stubs).await;
    carry(&alice, &dave, team).await;
    for unit in [honest, lied] {
        assert_eq!(base_of(&dave, team, unit).await, (true, unit == lied));
        assert!(!places(&dave, team, unit).await);
        assert!(!asks(&dave, team, unit).await);
    }

    grant(&alice, &dave, team, HistoryMode::WithHistory).await;
    carry_events(&alice, &dave, team, |event| event.kind() != kind::UNIT).await;
    for unit in [honest, lied] {
        assert!(asks(&dave, team, unit).await);
    }
    carry(&alice, &dave, team).await;
    carry(&alice, &dave, team).await;
    assert_eq!(base_of(&dave, team, honest).await, (false, false));
    assert_eq!(base_of(&dave, team, lied).await, (false, true));
    for unit in [honest, lied] {
        assert!(places(&dave, team, unit).await);
        assert!(!asks(&dave, team, unit).await);
        assert_eq!(class(&dave, team, unit).await, "Valid");
    }
    for doc in [&note, &other] {
        assert_eq!(text(&dave, team, doc).await, text(&alice, team, doc).await);
    }
    assert_eq!(
        derived(&dave, &alice, team, &other).await,
        derived(&alice, &alice, team, &other).await
    );

    drop(dave);
    let (dave, _) = device_on(&platform, 5, Some(&sealed)).await;
    for unit in [honest, lied] {
        assert!(places(&dave, team, unit).await);
        assert!(!base_of(&dave, team, unit).await.0);
    }
    assert_eq!(text(&dave, team, &other).await, Ok("other".to_owned()));
}

/// Bob's person is granted "with history" in the team, and his device is
/// not: he is entitled to the team's past through his person, places the
/// first unit as it arrives, and asks for the second. Opened again, he is
/// still entitled, asks for the second again, and places it.
#[tokio::test]
async fn a_grant_of_the_devices_person_releases_its_stubs() {
    let (scene, bob, second) = two_stubs().await;
    let made = bob.make_person(&[40; 32]).await.unwrap();
    scene
        .alice
        .receive_list(bob.list_events(&made.person).await)
        .await
        .unwrap();
    scene
        .alice
        .grant_person(
            scene.team,
            made.person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    for _ in 0..2 {
        carry_events(&scene.alice, &bob, scene.team, |event| event.id() != second).await;
    }
    assert!(places(&bob, scene.team, scene.first).await);
    assert_eq!(base_of(&bob, scene.team, scene.first).await, (false, false));
    assert!(asks(&bob, scene.team, second).await);

    drop(bob);
    let bob = Engine::open_as(
        scene.bob_platform.clone(),
        &made.sealed,
        &[40; 32],
        Some(made.person),
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("the device opens again");
    bob.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    assert!(asks(&bob, scene.team, second).await);
    carry(&scene.alice, &bob, scene.team).await;
    assert!(places(&bob, scene.team, second).await);
    assert_eq!(base_of(&bob, scene.team, second).await, (false, false));
    assert_eq!(
        text(&bob, scene.team, &scene.note).await,
        text(&scene.alice, scene.team, &scene.note).await
    );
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

/// Takes `stubs` into `device`'s base of `space` at its heads, and into its
/// `state` record, as a space snapshot's log entry gives a base, then
/// judges the space again.
async fn take_into_base(device: &Engine, space: EventId, stubs: Vec<frasil_units::Stub>) {
    let mut state = device.lock().await;
    let replica = state.replicas.get_mut(&space).unwrap();
    let heads = replica.heads();
    let encoded = Some(stubs.iter().map(|stub| stub.to_value().encode()).collect());
    replica.set_base(heads.clone(), stubs);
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
                base_stubs: encoded,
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

/// `to`, admitted by `admitting`, starts the space from `from`'s snapshot.
async fn start(from: &Engine, to: &Engine, space: EventId, admitting: EventId) {
    let snapshot = from.newcomer_snapshot(&space, admitting).await.unwrap();
    to.follow(space).await;
    to.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(from, to, space).await;
}

/// A sync session of `space` between `a` and `b` over a member connection,
/// until neither has more to send. Gives what `a` sent.
async fn sync_session(
    space: EventId,
    a: &Engine,
    b: &Engine,
) -> Vec<frasil_units::messages::SyncMessage> {
    use crate::outbox::Acknowledger;
    use crate::sync::SyncSession;
    let mut a_session = SyncSession::new(space);
    let mut b_session = SyncSession::new(space);
    b_session.set_serving(frasil_transport::roster::Serving::Everything);
    let mut to_b = a.sync_start(&mut a_session).await.unwrap();
    let mut to_a = b.sync_start(&mut b_session).await.unwrap();
    let mut sent = Vec::new();
    for _ in 0..64 {
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
        sent.extend(to_b.iter().cloned());
        for message in std::mem::take(&mut to_b) {
            let by = Acknowledger::Member(a.device_id().0);
            to_a.extend(b.sync_receive(&mut b_session, by, message).await.unwrap());
        }
        for message in std::mem::take(&mut to_a) {
            let by = Acknowledger::Member(b.device_id().0);
            to_b.extend(a.sync_receive(&mut a_session, by, message).await.unwrap());
        }
    }
    assert!(to_a.is_empty() && to_b.is_empty(), "the session ends");
    sent
}

/// How many `Want`s of `sent` name `id`.
fn wants_of(sent: &[frasil_units::messages::SyncMessage], id: EventId) -> usize {
    sent.iter()
        .filter(|m| match &m.message {
            frasil_units::messages::Message::Want { ids, .. } => ids.contains(&id),
            _ => false,
        })
        .count()
}

/// Dana administers the team and was admitted "from now on": she holds no
/// state from before her admission. She removes Bob and admits him again
/// "with history", so her grant hands him no key of the note's first unit.
/// The unit reaches him and is not placed: it stays decided, as its stub,
/// and he goes on writing and reading as before, across a restart. It is
/// not asked for again while he holds no key for it. Once Alice delivers
/// the state, he asks for the unit again, places it, and decides as Frank
/// does.
#[tokio::test]
async fn a_unit_the_device_holds_no_key_for_keeps_its_stub() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let frank = device(6, &clock).await;
    let dana = device(9, &clock).await;
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (bob, sealed) = device_on(&platform, BOB, None).await;
    let team = alice.create_space().await.unwrap();
    let note = alice.new_document().unwrap();
    let one = write(&alice, team, &note, "one").await;
    grant(&alice, &frank, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank]).await;
    let admitting = alice
        .grant_administrator(
            team,
            dana.public_keys().clone(),
            10,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    start(&alice, &dana, team, admitting).await;
    dana.enrol(&team).await.unwrap();
    exchange(team, &[&alice, &frank, &dana]).await;
    let admitting = grant(&alice, &bob, team, HistoryMode::FromNowOn).await;
    start(&alice, &bob, team, admitting).await;
    write(&alice, team, &note, " two").await;
    exchange(team, &[&alice, &frank, &dana, &bob]).await;
    assert_eq!(base_of(&bob, team, one).await, (true, false));
    dana.remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    grant(&dana, &bob, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank, &dana]).await;
    for _ in 0..2 {
        carry(&alice, &bob, team).await;
    }
    let working = |bob: &Engine| {
        let bob = bob.clone();
        let note = note.clone();
        async move {
            assert!(bob.read(&team, |r| r.entitled_to_past()).await.unwrap());
            assert_eq!(base_of(&bob, team, one).await, (true, false));
            assert!(!places(&bob, team, one).await);
            assert_eq!(
                bob.read(&team, |r| r.level_of(&bob.device_id()))
                    .await
                    .unwrap(),
                Some(Level::Write)
            );
            assert_eq!(text(&bob, team, &note).await, Ok("one two".to_owned()));
        }
    };
    working(&bob).await;
    assert!(!asks(&bob, team, one).await, "asked once, not again");
    let written = write(&bob, team, &note, " bob").await;
    exchange(team, &[&alice, &frank, &bob]).await;
    assert_eq!(class(&frank, team, written).await, "Valid");
    // Opened again, he asks once more, and holds the same.
    drop(bob);
    let (bob, _) = device_on(&platform, BOB, Some(&sealed)).await;
    assert!(asks(&bob, team, one).await);
    carry(&alice, &bob, team).await;
    assert!(!asks(&bob, team, one).await);
    assert!(!places(&bob, team, one).await);
    assert_eq!(text(&bob, team, &note).await, Ok("one two bob".to_owned()));
    // Alice holds the state and delivers it: he asks again, and the unit
    // takes its stub's place.
    let mut delivered = None;
    for _ in 0..8 {
        clock.advance(20);
        delivered = delivered.or(alice.maintain(team).await.unwrap().delivery);
    }
    assert!(delivered.is_some(), "Alice delivers the state he lacks");
    carry_events(&alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    assert!(asks(&bob, team, one).await, "asked again with the key");
    exchange(team, &[&alice, &frank, &bob]).await;
    assert!(places(&bob, team, one).await);
    assert_eq!(base_of(&bob, team, one).await, (false, false));
    assert_eq!(
        derived(&bob, &frank, team, &note).await,
        derived(&frank, &frank, team, &note).await
    );
    drop(bob);
    let (bob, _) = device_on(&platform, BOB, Some(&sealed)).await;
    assert_eq!(
        derived(&bob, &frank, team, &note).await,
        derived(&frank, &frank, team, &note).await
    );
}

/// `unit`, which `from` holds, reaches `device` as a unit it asks for
/// behind a stub of its base does, and is compared with the stub (units.md,
/// 3.9 "A base", "Named elsewhere", "Provisional").
async fn reaches(from: &Engine, device: &Engine, space: EventId, unit: EventId) {
    let event = from
        .read(&space, |r| r.log().unwrap().event(unit).unwrap().clone())
        .await
        .unwrap();
    let mut state = device.lock().await;
    state.replicas.get_mut(&space).unwrap().place(vec![event]);
    let reading = device.read_timeline(&mut state).await.unwrap();
    device
        .settle(&mut state, space, Vec::new(), reading)
        .await
        .unwrap();
}

/// `made`, with the stub of `id` among its stubs given a false author, and
/// signed again by `by`: a sender that lies about the unit.
fn belie(by: &Engine, space: EventId, made: NewcomerSnapshot, id: EventId) -> NewcomerSnapshot {
    let mut snapshot = SpaceSnapshot::read(&made.signed, &space, &())
        .expect("a snapshot")
        .into_unverified();
    let stub = snapshot
        .stubs
        .iter_mut()
        .find(|stub| stub.id == id)
        .expect("a stub of the unit");
    stub.author = frasil_crypto::device::DeviceId([3; 32]);
    NewcomerSnapshot {
        signed: snapshot.sign(by.signer()).expect("signed"),
        objects: made.objects,
    }
}

/// Frank writes the team's note's first unit while Alice admits Dana "from
/// now on", so it is sealed under the state before that break, and Dana's
/// base stubs it. Alice's next units, sealed after the break, are the only
/// events that name it. Dana admits Bob "from now on", and Bob starts from
/// her snapshot: his base stubs the note's second unit, which Dana holds in
/// full, and the first, which she holds only as a stub of her own base and
/// passes on as she holds it (units.md, 3.10 "Stubs of the sender's own
/// base"). Dana removes him and admits him again "with history"; she holds
/// no state from before her own admission, so Bob holds a key for the
/// second unit and not for the first.
///
/// Belied, Alice's snapshot tells Dana a false author for the first unit,
/// which then reaches Dana as a unit asked for behind a stub of her base
/// does and contradicts the stub, so Dana's snapshot carries no stub of it
/// (units.md, 3.10): Bob's base stubs the second unit alone, and the first
/// is a unit of the past behind that stub, which no stub names.
struct BehindAStub {
    clock: Arc<ManualClock>,
    alice: Engine,
    frank: Engine,
    platform: Platform,
    sealed: Vec<u8>,
    team: EventId,
    note: Opening,
    first: EventId,
    second: EventId,
    /// Whether Bob's base stubs the first unit too: the scene is not
    /// belied.
    first_stubbed: bool,
}

/// How the units reach Bob once he is entitled to the team's past.
#[derive(Clone, Copy)]
enum Arrival {
    /// On a sync session.
    OnASession,
    /// One intake at a time: the second unit and the rest of its past,
    /// then the sibling, then the first unit.
    FirstLast,
    /// One intake at a time: every unit but the second, then the second.
    FirstFirst,
}

impl BehindAStub {
    /// The scene, and Bob's device. With `early`, the units of the second
    /// unit's past reach Bob while he is a member "from now on"; otherwise
    /// they reach him only once he is entitled to the team's past.
    async fn new(early: bool) -> (Self, Engine) {
        let (scene, bob, _) = Self::with(early, false, false).await;
        (scene, bob)
    }

    /// The scene, belied or not, Bob's device and, with `sibling`, one more
    /// unit: Gus, a member "with history" who holds the first unit and
    /// nothing later, writes it at the end, so that it names the first unit
    /// as a parent, no stub names it, and it lies outside the past behind
    /// the second unit. Alice and Frank hold it; Bob does not.
    async fn with(early: bool, sibling: bool, belied: bool) -> (Self, Engine, Option<EventId>) {
        let clock = clock();
        let alice = device(1, &clock).await;
        let frank = device(6, &clock).await;
        let dana = device(9, &clock).await;
        let gus = device(11, &clock).await;
        let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
        let (bob, sealed) = device_on(&platform, BOB, None).await;
        let team = alice.create_space().await.unwrap();
        let note = alice.new_document().unwrap();
        grant(&alice, &frank, team, HistoryMode::WithHistory).await;
        if sibling {
            grant(&alice, &gus, team, HistoryMode::WithHistory).await;
            carry(&alice, &gus, team).await;
        }
        exchange(team, &[&alice, &frank]).await;
        let first = write(&frank, team, &note, "one").await;
        if sibling {
            carry(&frank, &gus, team).await;
        }
        let admitting = alice
            .grant_administrator(
                team,
                dana.public_keys().clone(),
                10,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .unwrap();
        carry(&frank, &alice, team).await;
        let mut snapshot = alice.newcomer_snapshot(&team, admitting).await.unwrap();
        if belied {
            snapshot = belie(&alice, team, snapshot, first);
        }
        let second = write(&alice, team, &note, " two").await;
        dana.follow(team).await;
        dana.adopt_snapshot(team, &snapshot.signed, snapshot.parts())
            .await
            .unwrap();
        carry(&alice, &dana, team).await;
        dana.enrol(&team).await.unwrap();
        exchange(team, &[&alice, &frank, &dana]).await;
        if belied {
            reaches(&alice, &dana, team, first).await;
        }
        assert_eq!(base_of(&dana, team, first).await, (true, belied));
        // The units of the past behind the second unit: no space event
        // names any of them.
        let events: BTreeMap<EventId, frasil_events::Event> = alice
            .events(&team)
            .await
            .iter()
            .filter_map(|signed| crate::intake::read_event(signed).ok())
            .map(|event| (event.id(), event))
            .collect();
        let mut past = BTreeSet::new();
        let mut next = events[&second].parents().to_vec();
        while let Some(id) = next.pop() {
            if events[&id].kind() == kind::UNIT && past.insert(id) {
                next.extend(events[&id].parents().iter().copied());
            }
        }
        assert!(past.contains(&first));
        assert!(events.values().all(|event| {
            event.kind() == kind::UNIT || !event.parents().iter().any(|p| past.contains(p))
        }));
        let admitting = grant(&dana, &bob, team, HistoryMode::FromNowOn).await;
        start(&dana, &bob, team, admitting).await;
        exchange(team, &[&alice, &frank, &dana]).await;
        write(&alice, team, &note, " three").await;
        exchange(team, &[&alice, &frank, &dana]).await;
        for from in [&alice, &frank, &dana] {
            carry_events(from, &bob, team, |event| {
                early || !past.contains(&event.id())
            })
            .await;
            objects(from, &bob, team).await;
        }
        assert_eq!(base_of(&bob, team, first).await, (!belied, false));
        assert_eq!(base_of(&bob, team, second).await, (true, false));
        // A unit a stub of his base names is not placed while he is not
        // entitled to the team's past; one behind the stubs is.
        assert_eq!(places(&bob, team, first).await, early && belied);
        assert_eq!(
            text(&bob, team, &note).await,
            Ok("one two three".to_owned())
        );
        dana.remove(team, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        grant(&dana, &bob, team, HistoryMode::WithHistory).await;
        exchange(team, &[&alice, &frank, &dana]).await;
        let sibling = if sibling {
            let unit = write(&gus, team, &note, " gus").await;
            let parents = gus
                .read(&team, |r| r.event(unit).unwrap().parents().to_vec())
                .await
                .unwrap();
            assert!(parents.contains(&first) && !past.contains(&unit));
            carry(&gus, &alice, team).await;
            exchange(team, &[&alice, &frank, &dana]).await;
            Some(unit)
        } else {
            None
        };
        let scene = Self {
            clock,
            alice,
            frank,
            platform,
            sealed,
            team,
            note,
            first,
            second,
            first_stubbed: !belied,
        };
        (scene, bob, sibling)
    }

    /// Bob is entitled to the team's past, and decides as he can without a
    /// key for the first unit: neither unit is asked for, nothing waits,
    /// his level is write and he reads the note. With both stubs, the
    /// second unit, which rests on the first unit's stub, has taken its
    /// stub's place and is valid, and the first keeps its stub and is not
    /// placed. Belied, the second unit keeps its stub and is not placed,
    /// and the first is placed and held unopened, as at any device that
    /// holds no key for it.
    async fn decided(&self, bob: &Engine) {
        let (team, first, second) = (self.team, self.first, self.second);
        assert!(bob.read(&team, |r| r.entitled_to_past()).await.unwrap());
        if self.first_stubbed {
            assert_eq!(base_of(bob, team, first).await, (true, false));
            assert!(!places(bob, team, first).await);
            assert_eq!(class(bob, team, first).await, "absent");
            assert_eq!(base_of(bob, team, second).await, (false, false));
            assert!(places(bob, team, second).await);
            assert_eq!(class(bob, team, second).await, "Valid");
        } else {
            assert_eq!(base_of(bob, team, second).await, (true, false));
            assert!(!places(bob, team, second).await);
            assert!(places(bob, team, first).await);
            assert_eq!(class(bob, team, first).await, "Sealed");
        }
        for unit in [first, second] {
            assert!(!asks(bob, team, unit).await);
        }
        let (pending, wanted, waiting) = bob
            .read(&team, |r| {
                let log = r.log();
                (
                    log.is_some_and(|log| log.is_pending(second)),
                    r.wanted().contains(&first),
                    log.map_or(0, frasil_events::Log::pending_count),
                )
            })
            .await
            .unwrap();
        assert!(!pending && !wanted, "nothing waits for the first unit");
        assert_eq!(waiting, 0, "nothing waits");
        assert_eq!(
            bob.read(&team, |r| r.level_of(&bob.device_id()))
                .await
                .unwrap(),
            Some(Level::Write)
        );
        assert!(
            text(bob, team, &self.note)
                .await
                .unwrap()
                .starts_with("one two three")
        );
    }

    /// Alice delivers to Bob the state he lacks, and he takes the team's
    /// events but its units.
    async fn deliver(&self, bob: &Engine) {
        let mut delivered = None;
        for _ in 0..8 {
            self.clock.advance(20);
            delivered = delivered.or(self.alice.maintain(self.team).await.unwrap().delivery);
        }
        assert!(delivered.is_some(), "Alice delivers the state he lacks");
        carry_events(&self.alice, bob, self.team, |event| {
            event.kind() != kind::UNIT
        })
        .await;
    }

    /// Bob takes the team's events, asking for each unit he lacks at most
    /// once on a session, and decides as before; his own unit is valid at
    /// Frank's; opened again, he asks once more and holds the same. Alice
    /// then delivers the earlier state: he asks again for the unit he
    /// lacked a key for and places it, each unit in its stub's place, and
    /// decides as Frank does, after a restart too.
    async fn run(self, bob: Engine) {
        let team = self.team;
        let (first, second) = (self.first, self.second);
        carry_events(&self.alice, &bob, team, |event| event.kind() != kind::UNIT).await;
        assert!(bob.read(&team, |r| r.entitled_to_past()).await.unwrap());
        assert!(asks(&bob, team, second).await);
        assert_eq!(asks(&bob, team, first).await, self.first_stubbed);
        let sent = sync_session(team, &bob, &self.alice).await;
        for unit in [first, second] {
            assert!(wants_of(&sent, unit) <= 1, "asked at most once");
            if self.first_stubbed {
                assert_eq!(wants_of(&sent, unit), 1, "each stub's unit is asked for");
            }
        }
        for _ in 0..2 {
            carry(&self.alice, &bob, team).await;
        }
        self.decided(&bob).await;
        let written = write(&bob, team, &self.note, " bob").await;
        exchange(team, &[&self.alice, &self.frank, &bob]).await;
        assert_eq!(class(&self.frank, team, written).await, "Valid");
        self.decided(&bob).await;
        let sent = sync_session(team, &bob, &self.frank).await;
        for unit in [first, second] {
            assert_eq!(wants_of(&sent, unit), 0, "not asked again without a key");
        }
        drop(bob);
        let (bob, _) = device_on(&self.platform, BOB, Some(&self.sealed)).await;
        let sent = sync_session(team, &bob, &self.alice).await;
        for unit in [first, second] {
            assert!(wants_of(&sent, unit) <= 1, "asked at most once");
        }
        if self.first_stubbed {
            assert_eq!(wants_of(&sent, first), 1, "asked once more, opened again");
            assert_eq!(wants_of(&sent, second), 0, "held");
        }
        self.decided(&bob).await;

        self.deliver(&bob).await;
        let lacked = if self.first_stubbed { first } else { second };
        assert!(asks(&bob, team, lacked).await, "asked again with the key");
        if self.first_stubbed {
            assert!(!asks(&bob, team, second).await);
        }
        for _ in 0..3 {
            carry(&self.alice, &bob, team).await;
        }
        for unit in [first, second] {
            assert!(places(&bob, team, unit).await);
            assert_eq!(class(&bob, team, unit).await, "Valid");
            assert_eq!(base_of(&bob, team, unit).await, (false, false));
        }
        exchange(team, &[&self.alice, &self.frank, &bob]).await;
        assert_eq!(
            derived(&bob, &self.frank, team, &self.note).await,
            derived(&self.frank, &self.frank, team, &self.note).await
        );
        drop(bob);
        let (bob, _) = device_on(&self.platform, BOB, Some(&self.sealed)).await;
        assert_eq!(
            derived(&bob, &self.frank, team, &self.note).await,
            derived(&self.frank, &self.frank, team, &self.note).await
        );
    }
}

/// The units reach Bob only once he is entitled, and he asks for both. The
/// first, which he holds no key for, keeps its stub and is not kept; the
/// second, which he holds a key for and which rests on the first unit's
/// stub, takes its stub's place. Bob keeps his level and writes, after a
/// restart too, and releases the first unit's stub once he holds the key
/// ([`BehindAStub`]).
#[tokio::test]
async fn a_unit_on_a_stub_the_device_holds_no_key_for_takes_its_stubs_place() {
    let (scene, bob) = BehindAStub::new(false).await;
    scene.run(bob).await;
}

/// Both units reached Bob before he was entitled, and neither was placed:
/// each stayed decided, as its stub. Entitled, he asks for both all the
/// same, and decides as when they reach him only then ([`BehindAStub`]).
#[tokio::test]
async fn units_that_reached_the_device_before_it_was_entitled_are_asked_for_again() {
    let (scene, bob) = BehindAStub::new(true).await;
    scene.run(bob).await;
}

/// The first unit, which Bob holds no key for, has a second child, the
/// sibling, that no stub names. The sibling and the second unit are each
/// placed on the first unit's stub as they arrive, and wait for nothing:
/// the second takes its stub's place, and the sibling is held unopened, as
/// at any device that holds no key for it. The first unit keeps its stub
/// and is not kept, on a session and when the units arrive one intake at a
/// time; Bob writes and reads as before, after a restart too. Once Alice
/// delivers the earlier state, he places the first unit and decides as
/// Frank does ([`BehindAStub`]).
#[tokio::test]
async fn units_on_a_stub_the_device_holds_no_key_for_are_placed_on_it() {
    for arrival in [Arrival::OnASession, Arrival::FirstLast] {
        let (scene, bob, sibling) = BehindAStub::with(false, true, false).await;
        let sibling = sibling.expect("the sibling");
        let (team, first, second) = (scene.team, scene.first, scene.second);
        carry_events(&scene.alice, &bob, team, |event| event.kind() != kind::UNIT).await;
        assert!(asks(&bob, team, first).await && asks(&bob, team, second).await);
        let waits = |id: EventId| bob.read(&team, move |r| r.is_pending(&id));
        if let Arrival::OnASession = arrival {
            let sent = sync_session(team, &bob, &scene.alice).await;
            assert_eq!(wants_of(&sent, first), 1);
            assert_eq!(wants_of(&sent, second), 1);
        } else {
            // The second unit and its past but the first unit, then the
            // sibling, then the first unit, which neither waits for.
            carry_events(&scene.alice, &bob, team, |event| {
                event.kind() == kind::UNIT && event.id() != first && event.id() != sibling
            })
            .await;
            assert!(places(&bob, team, second).await && !waits(second).await.unwrap());
            carry_events(&scene.alice, &bob, team, |event| event.id() == sibling).await;
            assert!(places(&bob, team, sibling).await && !waits(sibling).await.unwrap());
            carry_events(&scene.alice, &bob, team, |event| event.id() == first).await;
        }
        for _ in 0..2 {
            carry(&scene.alice, &bob, team).await;
        }
        assert!(places(&bob, team, sibling).await);
        assert_eq!(class(&bob, team, sibling).await, "Sealed");
        scene.decided(&bob).await;
        let written = write(&bob, team, &scene.note, " bob").await;
        exchange(team, &[&scene.alice, &scene.frank, &bob]).await;
        assert_eq!(class(&scene.frank, team, written).await, "Valid");
        let sent = sync_session(team, &bob, &scene.frank).await;
        for unit in [first, second] {
            assert_eq!(wants_of(&sent, unit), 0, "not asked again without a key");
        }
        drop(bob);
        let (bob, _) = device_on(&scene.platform, BOB, Some(&scene.sealed)).await;
        let sent = sync_session(team, &bob, &scene.alice).await;
        assert_eq!(wants_of(&sent, first), 1, "asked once more, opened again");
        assert_eq!(wants_of(&sent, second), 0, "held");
        scene.decided(&bob).await;

        scene.deliver(&bob).await;
        assert!(asks(&bob, team, first).await, "asked again with the key");
        for _ in 0..3 {
            carry(&scene.alice, &bob, team).await;
        }
        exchange(team, &[&scene.alice, &scene.frank, &bob]).await;
        for unit in [first, second, sibling] {
            assert!(places(&bob, team, unit).await);
            assert_eq!(class(&bob, team, unit).await, "Valid");
        }
        assert_eq!(base_of(&bob, team, first).await, (false, false));
        let (events, order, roster, _) = derived(&bob, &scene.frank, team, &scene.note).await;
        let frank = derived(&scene.frank, &scene.frank, team, &scene.note).await;
        assert_eq!((events, order, roster), (frank.0, frank.1, frank.2));
    }
}

/// Belied: Bob's base stubs the second unit alone, as at a device whose
/// sender held its stub of the first unit contradicted, and the first unit,
/// which he holds no key for, is a unit of the past behind that stub. It
/// has a second child, the sibling, that no stub names and that lies
/// outside the past behind the second unit: the first unit is placed for
/// that child, as at a replica without a base, and held unopened. The
/// second unit is checked whenever it is placed: on a session, once its
/// past arrives after it, and as it arrives after its past; it keeps its
/// stub and is not kept. Bob writes and reads as before, after a restart
/// too. Once Alice delivers the earlier state, he places the second unit
/// and decides as Frank does ([`BehindAStub`]).
#[tokio::test]
async fn a_unit_whose_past_is_placed_for_another_event_keeps_its_stub() {
    for arrival in [Arrival::OnASession, Arrival::FirstLast, Arrival::FirstFirst] {
        let (scene, bob, sibling) = BehindAStub::with(false, true, true).await;
        let sibling = sibling.expect("the sibling");
        let (team, first, second) = (scene.team, scene.first, scene.second);
        carry_events(&scene.alice, &bob, team, |event| event.kind() != kind::UNIT).await;
        assert!(asks(&bob, team, second).await);
        assert!(!asks(&bob, team, first).await, "no stub names it");
        let waits = |id: EventId| bob.read(&team, move |r| r.is_pending(&id));
        let rest = |event: &frasil_events::Event| {
            event.kind() == kind::UNIT && event.id() != first && event.id() != sibling
        };
        match arrival {
            Arrival::OnASession => {
                let sent = sync_session(team, &bob, &scene.alice).await;
                assert_eq!(wants_of(&sent, second), 1);
            }
            Arrival::FirstLast => {
                // The second unit and its past but the first unit, then
                // the sibling, then the first unit, which both wait for.
                carry_events(&scene.alice, &bob, team, rest).await;
                carry_events(&scene.alice, &bob, team, |event| event.id() == sibling).await;
                assert!(waits(second).await.unwrap() && waits(sibling).await.unwrap());
                carry_events(&scene.alice, &bob, team, |event| event.id() == first).await;
            }
            Arrival::FirstFirst => {
                // Every unit but the second, the first and the sibling
                // placed and held unopened, then the second, checked as it
                // arrives.
                carry_events(&scene.alice, &bob, team, |event| {
                    event.kind() == kind::UNIT && event.id() != second
                })
                .await;
                assert!(places(&bob, team, first).await && places(&bob, team, sibling).await);
                carry_events(&scene.alice, &bob, team, |event| event.id() == second).await;
                assert!(!places(&bob, team, second).await && !waits(second).await.unwrap());
            }
        }
        for _ in 0..2 {
            carry(&scene.alice, &bob, team).await;
        }
        assert!(places(&bob, team, first).await && places(&bob, team, sibling).await);
        assert_eq!(class(&bob, team, first).await, "Sealed");
        scene.decided(&bob).await;
        let written = write(&bob, team, &scene.note, " bob").await;
        exchange(team, &[&scene.alice, &scene.frank, &bob]).await;
        assert_eq!(class(&scene.frank, team, written).await, "Valid");
        let sent = sync_session(team, &bob, &scene.frank).await;
        assert_eq!(wants_of(&sent, second), 0, "not asked again without a key");
        drop(bob);
        let (bob, _) = device_on(&scene.platform, BOB, Some(&scene.sealed)).await;
        let sent = sync_session(team, &bob, &scene.alice).await;
        assert!(wants_of(&sent, second) <= 1, "asked at most once");
        scene.decided(&bob).await;

        scene.deliver(&bob).await;
        for _ in 0..3 {
            carry(&scene.alice, &bob, team).await;
        }
        exchange(team, &[&scene.alice, &scene.frank, &bob]).await;
        for unit in [first, second, sibling] {
            assert!(places(&bob, team, unit).await);
            assert_eq!(class(&bob, team, unit).await, "Valid");
        }
        let (events, order, roster, _) = derived(&bob, &scene.frank, team, &scene.note).await;
        let frank = derived(&scene.frank, &scene.frank, team, &scene.note).await;
        assert_eq!((events, order, roster), (frank.0, frank.1, frank.2));
    }
}

/// Bob holds no key of the state the note's first unit is sealed under,
/// and a body key handed over for that unit that its seal does not commit
/// to. Such a key opens nothing: the unit keeps its stub, Bob writes and
/// reads as before, and he does not ask for the unit again on a later
/// session, nor place it after a restart. A key handed for another event
/// does not make him ask again; a second body key of the unit does, once.
#[tokio::test]
async fn a_body_key_that_does_not_open_the_unit_keeps_its_stub() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let frank = device(6, &clock).await;
    let dana = device(9, &clock).await;
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (bob, sealed) = device_on(&platform, BOB, None).await;
    let team = alice.create_space().await.unwrap();
    let note = alice.new_document().unwrap();
    let one = write(&alice, team, &note, "one").await;
    grant(&alice, &frank, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank]).await;
    let admitting = alice
        .grant_administrator(
            team,
            dana.public_keys().clone(),
            10,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    start(&alice, &dana, team, admitting).await;
    dana.enrol(&team).await.unwrap();
    exchange(team, &[&alice, &frank, &dana]).await;
    let admitting = grant(&alice, &bob, team, HistoryMode::FromNowOn).await;
    start(&alice, &bob, team, admitting).await;
    write(&alice, team, &note, " two").await;
    exchange(team, &[&alice, &frank, &dana, &bob]).await;
    dana.remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    grant(&dana, &bob, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank, &dana]).await;
    carry_events(&alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    let kept = bob
        .lock()
        .await
        .replicas
        .get_mut(&team)
        .unwrap()
        .keep_bodies(&[(one, [7; 32])]);
    assert_eq!(kept, vec![one]);
    assert!(asks(&bob, team, one).await);
    let sent = sync_session(team, &bob, &alice).await;
    assert_eq!(wants_of(&sent, one), 1);
    for _ in 0..2 {
        carry(&alice, &bob, team).await;
    }
    let working = |bob: &Engine, words: &'static str| {
        let bob = bob.clone();
        let note = note.clone();
        async move {
            assert!(bob.read(&team, |r| r.entitled_to_past()).await.unwrap());
            assert_eq!(base_of(&bob, team, one).await, (true, false));
            assert!(!places(&bob, team, one).await);
            assert_eq!(
                bob.read(&team, |r| r.level_of(&bob.device_id()))
                    .await
                    .unwrap(),
                Some(Level::Write)
            );
            assert_eq!(text(&bob, team, &note).await, Ok(words.to_owned()));
        }
    };
    working(&bob, "one two").await;
    let sent = sync_session(team, &bob, &frank).await;
    assert_eq!(wants_of(&sent, one), 0, "not asked again");
    // A key for another event is no key for the unit: it is not asked for
    // again. A second body key of the unit is one it did not hold: it is
    // asked for once more, and keeps its stub when that key opens nothing
    // either.
    let keep = |keys: Vec<(EventId, [u8; 32])>| {
        let bob = bob.clone();
        async move {
            bob.lock()
                .await
                .replicas
                .get_mut(&team)
                .unwrap()
                .keep_bodies(&keys)
        }
    };
    assert_eq!(keep(vec![(EventId([3; 32]), [8; 32])]).await.len(), 1);
    assert!(!asks(&bob, team, one).await, "no key for the unit");
    let sent = sync_session(team, &bob, &frank).await;
    assert_eq!(wants_of(&sent, one), 0);
    assert_eq!(keep(vec![(one, [9; 32])]).await, vec![one]);
    assert!(asks(&bob, team, one).await, "a key it did not hold");
    let sent = sync_session(team, &bob, &frank).await;
    assert_eq!(wants_of(&sent, one), 1);
    working(&bob, "one two").await;
    let sent = sync_session(team, &bob, &frank).await;
    assert_eq!(wants_of(&sent, one), 0, "not asked again");
    let written = write(&bob, team, &note, " bob").await;
    exchange(team, &[&alice, &frank, &bob]).await;
    assert_eq!(class(&frank, team, written).await, "Valid");
    drop(bob);
    let (bob, _) = device_on(&platform, BOB, Some(&sealed)).await;
    carry(&alice, &bob, team).await;
    working(&bob, "one two bob").await;
}

/// Bob starts from the snapshot of a project that grants the team: his
/// base stubs the note's third unit, and not the two before it. Admitted
/// to the team "with history", he holds the third unit and the second,
/// each waiting for its past, and asks for the first. Removed, he asks for
/// nothing behind the stub, on a session too, and the stub stays.
/// Admitted again "with history", he asks for the first unit once more
/// and places all three.
#[tokio::test]
async fn a_device_entitled_no_more_asks_for_nothing_behind_a_pending_stub() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let frank = device(6, &clock).await;
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (bob, _) = device_on(&platform, BOB, None).await;
    let team = alice.create_space().await.unwrap();
    let project = alice.create_space().await.unwrap();
    let note = alice.new_document().unwrap();
    let one = write(&alice, team, &note, "one").await;
    let two = write(&alice, team, &note, " two").await;
    let three = write(&alice, team, &note, " three").await;
    grant(&alice, &frank, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank]).await;
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    let admitting = grant(&alice, &bob, project, HistoryMode::FromNowOn).await;
    let snapshot = alice.newcomer_snapshot(&project, admitting).await.unwrap();
    bob.follow(project).await;
    bob.adopt_snapshot(project, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(&alice, &bob, project).await;
    for (unit, stubbed) in [(one, false), (two, false), (three, true)] {
        assert_eq!(base_of(&bob, team, unit).await, (stubbed, false));
    }
    let wanted = |bob: &Engine| {
        let bob = bob.clone();
        async move {
            bob.read(&team, |r| {
                let wanted = r.wanted();
                (wanted.contains(&one), wanted.contains(&two))
            })
            .await
            .unwrap()
        }
    };
    grant(&alice, &bob, team, HistoryMode::WithHistory).await;
    carry_events(&alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    carry_events(&alice, &bob, team, |event| event.id() == three).await;
    carry_events(&alice, &bob, team, |event| event.id() == two).await;
    let pending = |id: EventId| bob.read(&team, move |r| r.is_pending(&id));
    assert!(pending(three).await.unwrap() && pending(two).await.unwrap());
    assert!(bob.read(&team, |r| r.entitled_to_past()).await.unwrap());
    assert!(wanted(&bob).await.0);

    alice
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry_events(&alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    assert!(!bob.read(&team, |r| r.entitled_to_past()).await.unwrap());
    assert_eq!(wanted(&bob).await, (false, false), "asks for nothing");
    let sent = sync_session(team, &bob, &alice).await;
    assert_eq!((wants_of(&sent, one), wants_of(&sent, two)), (0, 0));
    assert_eq!(base_of(&bob, team, three).await, (true, false));
    assert!(!places(&bob, team, three).await);

    grant(&alice, &bob, team, HistoryMode::WithHistory).await;
    carry_events(&alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    assert!(bob.read(&team, |r| r.entitled_to_past()).await.unwrap());
    assert!(wanted(&bob).await.0, "asked for again");
    for _ in 0..2 {
        carry(&alice, &bob, team).await;
    }
    for unit in [one, two, three] {
        assert!(places(&bob, team, unit).await);
    }
    assert_eq!(base_of(&bob, team, three).await, (false, false));
    assert_eq!(
        text(&bob, team, &note).await,
        Ok("one two three".to_owned())
    );
}

/// Bob, admitted "from now on", starts from the team's snapshot. A
/// checkpoint of the team takes effect; Alice removes him and admits him
/// again "with history", and every unit reaches him. He writes and reads
/// as Frank does, before and after a restart: he either holds the first
/// unit and decides every event as Frank does, or holds no key for it and
/// keeps its stub, with the checkpoint held for his base as before.
#[tokio::test]
async fn a_release_beside_a_checkpoint_leaves_the_device_working() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let frank = device(6, &clock).await;
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (bob, sealed) = device_on(&platform, BOB, None).await;
    let team = alice.create_space().await.unwrap();
    let note = alice.new_document().unwrap();
    let one = write(&alice, team, &note, "one").await;
    grant(&alice, &frank, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank]).await;
    let admitting = grant(&alice, &bob, team, HistoryMode::FromNowOn).await;
    start(&alice, &bob, team, admitting).await;
    write(&alice, team, &note, " two").await;
    exchange(team, &[&alice, &frank, &bob]).await;
    let checkpoint = alice.propose_checkpoint(team).await.unwrap();
    exchange(team, &[&alice, &frank, &bob]).await;
    write(&alice, team, &note, " three").await;
    exchange(team, &[&alice, &frank, &bob]).await;
    alice
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    grant(&alice, &bob, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank]).await;
    for _ in 0..3 {
        carry(&alice, &bob, team).await;
    }
    write(&alice, team, &note, " four").await;
    exchange(team, &[&alice, &frank]).await;
    for _ in 0..2 {
        carry(&alice, &bob, team).await;
    }
    let working = |bob: &Engine| {
        let (bob, frank, note) = (bob.clone(), frank.clone(), note.clone());
        async move {
            assert!(bob.read(&team, |r| r.entitled_to_past()).await.unwrap());
            assert_eq!(
                bob.read(&team, |r| r.level_of(&bob.device_id()))
                    .await
                    .unwrap(),
                Some(Level::Write)
            );
            assert_eq!(
                text(&bob, team, &note).await,
                Ok("one two three four".to_owned())
            );
            if places(&bob, team, one).await {
                assert_eq!(
                    derived(&bob, &frank, team, &note).await,
                    derived(&frank, &frank, team, &note).await
                );
            } else {
                assert_eq!(base_of(&bob, team, one).await, (true, false));
                assert_eq!(class(&bob, team, checkpoint).await, "Pending");
            }
        }
    };
    working(&bob).await;
    drop(bob);
    let (bob, _) = device_on(&platform, BOB, Some(&sealed)).await;
    working(&bob).await;
}

/// Bob starts from a checkpoint in effect, admitted "from now on", and
/// forgets before a later one. Admitted again "with history", he asks for
/// no unit before the checkpoint he keeps, on a session or after a
/// restart, and one that reaches him anyway stays decided, as its stub.
#[tokio::test]
async fn a_stub_before_the_kept_checkpoint_is_not_asked_for() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let frank = device(6, &clock).await;
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (bob, sealed) = device_on(&platform, BOB, None).await;
    let team = alice.create_space().await.unwrap();
    let note = alice.new_document().unwrap();
    let one = write(&alice, team, &note, "one").await;
    grant(&alice, &frank, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank]).await;
    alice.propose_checkpoint(team).await.unwrap();
    alice.acknowledge_checkpoint(team).await.unwrap();
    exchange(team, &[&alice, &frank]).await;
    let admitting = grant(&alice, &bob, team, HistoryMode::FromNowOn).await;
    start(&alice, &bob, team, admitting).await;
    assert_eq!(base_of(&bob, team, one).await, (true, false));
    write(&alice, team, &note, " two").await;
    exchange(team, &[&alice, &frank, &bob]).await;
    alice.propose_checkpoint(team).await.unwrap();
    alice.acknowledge_checkpoint(team).await.unwrap();
    exchange(team, &[&alice, &frank, &bob]).await;
    write(&alice, team, &note, " three").await;
    exchange(team, &[&alice, &frank, &bob]).await;
    assert!(bob.forget_before_checkpoint(team).await.unwrap() > 0);
    alice
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    grant(&alice, &bob, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank]).await;
    carry_events(&alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    objects(&alice, &bob, team).await;
    let decided = |bob: &Engine| {
        let bob = bob.clone();
        let note = note.clone();
        async move {
            let (entitled, asked) = bob
                .read(&team, |r| (r.entitled_to_past(), r.stubs_asked()))
                .await
                .unwrap();
            assert!(entitled);
            assert!(asked.is_empty(), "nothing before the kept checkpoint");
            assert_eq!(base_of(&bob, team, one).await, (true, false));
            assert!(!places(&bob, team, one).await);
            assert_eq!(
                text(&bob, team, &note).await,
                Ok("one two three".to_owned())
            );
        }
    };
    decided(&bob).await;
    let sent = sync_session(team, &bob, &frank).await;
    assert_eq!(wants_of(&sent, one), 0);
    // The unit reaches him anyway.
    for _ in 0..2 {
        carry(&frank, &bob, team).await;
    }
    decided(&bob).await;
    drop(bob);
    let (bob, _) = device_on(&platform, BOB, Some(&sealed)).await;
    decided(&bob).await;
    let sent = sync_session(team, &bob, &frank).await;
    assert_eq!(wants_of(&sent, one), 0);
}

/// A partial replica entitled to the team's past asks once for a unit
/// behind a stub of a stream it does not hold, and witnesses it: it asks
/// no more, on that session or a later one. Once it opens the stream, the
/// unit is placed from the witness, with the past behind it, which it asks
/// for, and takes its stub's place.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn a_partial_replica_asks_once_for_a_unit_outside_its_streams() {
    let (scene, bob, second) = two_stubs().await;
    bob.hold_streams_only();
    grant(&scene.alice, &bob, scene.team, HistoryMode::WithHistory).await;
    exchange(scene.team, &[&scene.alice, &scene.frank]).await;
    carry_events(&scene.alice, &bob, scene.team, |event| {
        event.kind() != kind::UNIT
    })
    .await;
    objects(&scene.alice, &bob, scene.team).await;
    for unit in [scene.first, second] {
        assert!(asks(&bob, scene.team, unit).await);
    }
    let witnessed = |bob: &Engine, unit: EventId| {
        let (bob, team) = (bob.clone(), scene.team);
        async move {
            bob.read(&team, |r| {
                r.log().is_some_and(|log| log.witnessed(unit).is_some())
            })
            .await
            .unwrap()
        }
    };
    let sent = sync_session(scene.team, &bob, &scene.frank).await;
    for unit in [scene.first, second] {
        assert_eq!(wants_of(&sent, unit), 1, "asked once");
        assert!(witnessed(&bob, unit).await);
        assert!(!asks(&bob, scene.team, unit).await);
        assert_eq!(base_of(&bob, scene.team, unit).await, (true, false));
    }
    let sent = sync_session(scene.team, &bob, &scene.frank).await;
    for unit in [scene.first, second] {
        assert_eq!(wants_of(&sent, unit), 0, "not on a later session");
    }
    // The stream opens: the units are placed from their witnesses.
    bob.hold_stream(scene.team, scene.note.stream())
        .await
        .unwrap();
    let sent = sync_session(scene.team, &bob, &scene.alice).await;
    objects(&scene.alice, &bob, scene.team).await;
    for unit in [scene.first, second] {
        assert_eq!(wants_of(&sent, unit), 0, "held as a witness");
        assert!(places(&bob, scene.team, unit).await);
        assert_eq!(base_of(&bob, scene.team, unit).await, (false, false));
    }
    assert_eq!(
        text(&bob, scene.team, &scene.note).await,
        Ok("team second".to_owned())
    );
    let bob = scene.reopen(bob).await;
    for unit in [scene.first, second] {
        assert!(places(&bob, scene.team, unit).await);
        assert_eq!(base_of(&bob, scene.team, unit).await, (false, false));
    }
}

/// Whether `device` holds `id` of `space` in its log, as a witness, and as
/// a stub of its base.
#[cfg(feature = "partial-replicas")]
async fn held_as(device: &Engine, space: EventId, id: EventId) -> (bool, bool, bool) {
    device
        .read(&space, |r| {
            let log = r.log().expect("the log");
            (
                log.contains(id),
                log.witnessed(id).is_some(),
                r.base_stubs(&id),
            )
        })
        .await
        .unwrap()
}

/// A partial replica entitled to the team's past witnesses a unit behind a
/// stub, of a stream it does not hold, that it holds no key for. When it
/// opens the stream the unit is checked as one that arrives is: it is not
/// placed from the witness, its stub stays, and Bob keeps his level, reads
/// and writes, after a restart too. Once Alice delivers the state, he asks
/// for the unit again and it takes its stub's place.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn a_partial_replica_that_opens_the_stream_of_a_unit_it_holds_no_key_for_keeps_the_stub() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let frank = device(6, &clock).await;
    let dana = device(9, &clock).await;
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (bob, sealed) = device_on(&platform, BOB, None).await;
    let team = alice.create_space().await.unwrap();
    let note = alice.new_document().unwrap();
    let other = alice.new_document().unwrap();
    let one = write(&alice, team, &note, "one").await;
    grant(&alice, &frank, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank]).await;
    let admitting = alice
        .grant_administrator(
            team,
            dana.public_keys().clone(),
            10,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    start(&alice, &dana, team, admitting).await;
    dana.enrol(&team).await.unwrap();
    exchange(team, &[&alice, &frank, &dana]).await;
    let admitting = grant(&alice, &bob, team, HistoryMode::FromNowOn).await;
    bob.hold_streams_only();
    start(&alice, &bob, team, admitting).await;
    write(&alice, team, &other, "two").await;
    bob.hold_stream(team, other.stream()).await.unwrap();
    exchange(team, &[&alice, &frank, &dana, &bob]).await;
    assert_eq!(held_as(&bob, team, one).await, (false, false, true));
    dana.remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    grant(&dana, &bob, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank, &dana]).await;
    carry_events(&alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    let sent = sync_session(team, &bob, &alice).await;
    assert_eq!(wants_of(&sent, one), 1, "asked once");
    assert_eq!(held_as(&bob, team, one).await, (false, true, true));

    let working = |bob: &Engine, reads: &'static str| {
        let (bob, other) = (bob.clone(), other.clone());
        async move {
            assert_eq!(held_as(&bob, team, one).await, (false, false, true));
            assert!(bob.read(&team, |r| r.entitled_to_past()).await.unwrap());
            assert_eq!(
                bob.read(&team, |r| r.level_of(&bob.device_id()))
                    .await
                    .unwrap(),
                Some(Level::Write)
            );
            assert_eq!(text(&bob, team, &other).await, Ok(reads.to_owned()));
        }
    };
    bob.hold_stream(team, note.stream()).await.unwrap();
    working(&bob, "two").await;
    assert!(
        !asks(&bob, team, one).await,
        "not asked again without a key"
    );
    // What others write after it is judged as before.
    let hal = device(12, &clock).await;
    let hals = grant(&alice, &hal, team, HistoryMode::WithHistory).await;
    let three = write(&alice, team, &other, " three").await;
    exchange(team, &[&alice, &frank]).await;
    let sent = sync_session(team, &bob, &alice).await;
    objects(&alice, &bob, team).await;
    assert_eq!(wants_of(&sent, one), 0);
    for id in [hals, three] {
        assert_eq!(class(&bob, team, id).await, "Valid");
    }
    working(&bob, "two three").await;
    let written = write(&bob, team, &other, " bob").await;
    exchange(team, &[&alice, &frank, &bob]).await;
    assert_eq!(class(&frank, team, written).await, "Valid");
    working(&bob, "two three bob").await;
    // Opened again with both streams, he asks once more and holds the same.
    drop(bob);
    let (bob, _) = device_on(&platform, BOB, Some(&sealed)).await;
    bob.hold_streams_only();
    for stream in [other.stream(), note.stream()] {
        bob.hold_stream(team, stream).await.unwrap();
    }
    let sent = sync_session(team, &bob, &alice).await;
    assert!(wants_of(&sent, one) <= 1, "asked at most once");
    working(&bob, "two three bob").await;

    let mut delivered = None;
    for _ in 0..8 {
        clock.advance(20);
        delivered = delivered.or(alice.maintain(team).await.unwrap().delivery);
    }
    assert!(delivered.is_some(), "Alice delivers the state he lacks");
    carry_events(&alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    assert!(asks(&bob, team, one).await, "asked again with the key");
    sync_session(team, &bob, &alice).await;
    objects(&alice, &bob, team).await;
    assert_eq!(held_as(&bob, team, one).await, (true, false, false));
    assert_eq!(class(&bob, team, one).await, "Valid");
    assert_eq!(text(&bob, team, &note).await, Ok("one".to_owned()));
    assert_eq!(
        text(&bob, team, &other).await,
        Ok("two three bob".to_owned())
    );
}

/// `key`'s device on `platform` opened again from its store, holding
/// streams only from its first resolution.
#[cfg(feature = "partial-replicas")]
async fn reopen_partial(platform: &Platform, key: u8, sealed: &[u8]) -> Engine {
    let device = Engine::open(
        platform.clone().holding_streams_only(),
        sealed,
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("the device opens again");
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

/// The signed event `id` of `space` that `device` holds.
#[cfg(feature = "partial-replicas")]
async fn signed(device: &Engine, space: EventId, id: EventId) -> Vec<u8> {
    device
        .read(&space, |r| r.event(id).map(frasil_events::Event::signed))
        .await
        .unwrap()
        .expect("the event")
}

/// An event of `space` that `device` holds with `id` among its parents.
#[cfg(feature = "partial-replicas")]
async fn child_of(device: &Engine, space: EventId, id: EventId) -> EventId {
    device
        .read(&space, |r| {
            r.log()
                .expect("the log")
                .events()
                .find(|event| event.parents().contains(&id))
                .map(frasil_events::Event::id)
        })
        .await
        .unwrap()
        .expect("a child")
}

/// The parents of event `id` of `space` at `device`.
#[cfg(feature = "partial-replicas")]
async fn parents_of(device: &Engine, space: EventId, id: EventId) -> Vec<EventId> {
    device
        .read(&space, |r| {
            r.event(id).map(|event| event.parents().to_vec())
        })
        .await
        .unwrap()
        .expect("the event")
}

/// A partial replica entitled to the team's past witnesses a unit behind a
/// stub, of a stream it does not hold, that it holds no key for, and is
/// opened again: it restores the witness from its store, and places
/// nothing beside the stub. When it then opens the stream, the unit is
/// checked as one that arrives is: it is not placed and keeps its stub,
/// and Bob keeps his level, reads and writes, across a second restart too.
/// Once Alice delivers the state, he asks for the unit again and it takes
/// its stub's place.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn a_partial_replica_opened_again_with_a_witness_behind_a_stub_keeps_the_stub() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let frank = device(6, &clock).await;
    let dana = device(9, &clock).await;
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (bob, sealed) = device_on(&platform, BOB, None).await;
    let team = alice.create_space().await.unwrap();
    let note = alice.new_document().unwrap();
    let other = alice.new_document().unwrap();
    let one = write(&alice, team, &note, "one").await;
    grant(&alice, &frank, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank]).await;
    let admitting = alice
        .grant_administrator(
            team,
            dana.public_keys().clone(),
            10,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    start(&alice, &dana, team, admitting).await;
    dana.enrol(&team).await.unwrap();
    exchange(team, &[&alice, &frank, &dana]).await;
    let admitting = grant(&alice, &bob, team, HistoryMode::FromNowOn).await;
    bob.hold_streams_only();
    start(&alice, &bob, team, admitting).await;
    write(&alice, team, &other, "two").await;
    bob.hold_stream(team, other.stream()).await.unwrap();
    exchange(team, &[&alice, &frank, &dana, &bob]).await;
    dana.remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    grant(&dana, &bob, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank, &dana]).await;
    carry_events(&alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    let sent = sync_session(team, &bob, &alice).await;
    assert_eq!(wants_of(&sent, one), 1, "asked once");
    assert_eq!(held_as(&bob, team, one).await, (false, true, true));
    drop(bob);
    let bob = reopen_partial(&platform, BOB, &sealed).await;
    assert_eq!(
        held_as(&bob, team, one).await,
        (false, true, true),
        "the witness restored, and nothing placed beside the stub"
    );

    let working = |bob: &Engine, reads: &'static str| {
        let (bob, other) = (bob.clone(), other.clone());
        async move {
            assert_eq!(held_as(&bob, team, one).await, (false, false, true));
            assert!(bob.read(&team, |r| r.entitled_to_past()).await.unwrap());
            assert_eq!(
                bob.read(&team, |r| r.level_of(&bob.device_id()))
                    .await
                    .unwrap(),
                Some(Level::Write)
            );
            assert_eq!(text(&bob, team, &other).await, Ok(reads.to_owned()));
        }
    };
    bob.hold_stream(team, note.stream()).await.unwrap();
    working(&bob, "two").await;
    assert!(
        !asks(&bob, team, one).await,
        "not asked again without a key"
    );
    let three = write(&alice, team, &other, " three").await;
    exchange(team, &[&alice, &frank]).await;
    let sent = sync_session(team, &bob, &alice).await;
    objects(&alice, &bob, team).await;
    assert_eq!(wants_of(&sent, one), 0);
    assert_eq!(class(&bob, team, three).await, "Valid");
    let written = write(&bob, team, &other, " bob").await;
    exchange(team, &[&alice, &frank, &bob]).await;
    assert_eq!(class(&frank, team, written).await, "Valid");
    working(&bob, "two three bob").await;
    drop(bob);
    let bob = reopen_partial(&platform, BOB, &sealed).await;
    bob.hold_stream(team, note.stream()).await.unwrap();
    let sent = sync_session(team, &bob, &alice).await;
    assert!(wants_of(&sent, one) <= 1, "asked at most once");
    working(&bob, "two three bob").await;

    let mut delivered = None;
    for _ in 0..8 {
        clock.advance(20);
        delivered = delivered.or(alice.maintain(team).await.unwrap().delivery);
    }
    assert!(delivered.is_some(), "Alice delivers the state he lacks");
    carry_events(&alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    assert!(asks(&bob, team, one).await, "asked again with the key");
    sync_session(team, &bob, &alice).await;
    objects(&alice, &bob, team).await;
    assert_eq!(held_as(&bob, team, one).await, (true, false, false));
    assert_eq!(class(&bob, team, one).await, "Valid");
    assert_eq!(text(&bob, team, &note).await, Ok("one".to_owned()));
}

/// A partial replica that holds the note's stream starts from a project's
/// snapshot whose base stubs the note's third unit and not the two before
/// it, in another stream. Admitted to the team "with history", it holds
/// the third unit waiting for its past; removed, and admitted again "from
/// now on", it takes a `Path` that brings that past. The unit is checked
/// as it is placed, and keeps its stub, as at any device not entitled:
/// Bob keeps his level, reads and writes, after a restart too. Admitted
/// again "with history", he asks for the unit, and it takes its stub's
/// place.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn a_path_that_brings_the_past_of_a_unit_behind_a_stub_places_it_only_where_it_is_entitled() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let frank = device(6, &clock).await;
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (bob, sealed) = device_on(&platform, BOB, None).await;
    let team = alice.create_space().await.unwrap();
    let project = alice.create_space().await.unwrap();
    let early = alice.new_document().unwrap();
    let note = alice.new_document().unwrap();
    let other = alice.new_document().unwrap();
    let one = write(&alice, team, &early, "one").await;
    let two = write(&alice, team, &early, " two").await;
    let three = write(&alice, team, &note, "three").await;
    grant(&alice, &frank, team, HistoryMode::WithHistory).await;
    exchange(team, &[&alice, &frank]).await;
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    let admitting = grant(&alice, &bob, project, HistoryMode::FromNowOn).await;
    let snapshot = alice.newcomer_snapshot(&project, admitting).await.unwrap();
    bob.hold_streams_only();
    bob.follow(project).await;
    bob.adopt_snapshot(project, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(&alice, &bob, project).await;
    for (unit, stubbed) in [(one, false), (two, false), (three, true)] {
        assert_eq!(base_of(&bob, team, unit).await, (stubbed, false));
    }
    for stream in [note.stream(), other.stream()] {
        bob.hold_stream(team, stream).await.unwrap();
    }
    grant(&alice, &bob, team, HistoryMode::WithHistory).await;
    carry_events(&alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    carry_events(&alice, &bob, team, |event| event.id() == three).await;
    assert!(
        bob.read(&team, move |r| r.is_pending(&three))
            .await
            .unwrap()
    );
    alice
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    grant(&alice, &bob, team, HistoryMode::FromNowOn).await;
    write(&alice, team, &other, "other").await;
    carry_events(&alice, &bob, team, |event| {
        event.id() != one && event.id() != two && event.id() != three
    })
    .await;
    assert!(!bob.read(&team, |r| r.entitled_to_past()).await.unwrap());
    // A `Path` from an event placed on the third unit's stub, through the
    // third unit and the second, down to the first.
    let from = child_of(&alice, team, three).await;
    assert!(places(&bob, team, from).await);
    assert!(parents_of(&alice, team, three).await.contains(&two));
    assert!(parents_of(&alice, team, two).await.contains(&one));
    let path = vec![
        signed(&alice, team, three).await,
        signed(&alice, team, two).await,
    ];
    let placed = bob.add_path(team, from, one, path).await.unwrap();
    assert!(!placed.contains(&three), "{placed:?}");

    let decided = |bob: &Engine, reads: &'static str| {
        let (bob, note, other) = (bob.clone(), note.clone(), other.clone());
        async move {
            let (placed, _, stub) = held_as(&bob, team, three).await;
            assert!(!placed && stub, "the stub stays");
            assert!(!asks(&bob, team, three).await);
            assert_eq!(
                bob.read(&team, |r| r.level_of(&bob.device_id()))
                    .await
                    .unwrap(),
                Some(Level::Write)
            );
            assert!(text(&bob, team, &note).await != Ok("three".to_owned()));
            assert_eq!(text(&bob, team, &other).await, Ok(reads.to_owned()));
        }
    };
    decided(&bob, "other").await;
    let sent = sync_session(team, &bob, &alice).await;
    assert_eq!(wants_of(&sent, three), 0);
    let written = write(&bob, team, &other, " bob").await;
    exchange(team, &[&alice, &frank, &bob]).await;
    assert_eq!(class(&frank, team, written).await, "Valid");
    decided(&bob, "other bob").await;
    drop(bob);
    let bob = reopen_partial(&platform, BOB, &sealed).await;
    bob.hold_stream(team, note.stream()).await.unwrap();
    decided(&bob, "other bob").await;
    let sent = sync_session(team, &bob, &alice).await;
    assert_eq!(wants_of(&sent, three), 0);
    decided(&bob, "other bob").await;

    alice
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    grant(&alice, &bob, team, HistoryMode::WithHistory).await;
    carry_events(&alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    assert!(bob.read(&team, |r| r.entitled_to_past()).await.unwrap());
    assert!(asks(&bob, team, three).await, "asked for again");
    sync_session(team, &bob, &alice).await;
    objects(&alice, &bob, team).await;
    assert_eq!(held_as(&bob, team, three).await, (true, false, false));
    assert_eq!(base_of(&bob, team, three).await, (false, false));
    assert_eq!(text(&bob, team, &note).await, Ok("three".to_owned()));
}

/// A partial replica witnesses the units behind two stubs while it is
/// entitled to the team's past, and is then removed and admitted again
/// "from now on". When it opens their stream, the units are not placed from
/// their witnesses: the stubs stay, as at any device not entitled. Bob
/// keeps his level, reads and writes, after a restart too, and once
/// admitted "with history" again, both units take their stubs' places.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn a_partial_replica_entitled_no_more_places_no_unit_it_witnessed_behind_a_stub() {
    let (scene, bob, second) = two_stubs().await;
    let team = scene.team;
    let other = scene.alice.new_document().unwrap();
    bob.hold_streams_only();
    grant(&scene.alice, &bob, team, HistoryMode::WithHistory).await;
    exchange(team, &[&scene.alice, &scene.frank]).await;
    carry_events(&scene.alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    objects(&scene.alice, &bob, team).await;
    sync_session(team, &bob, &scene.frank).await;
    for unit in [scene.first, second] {
        assert_eq!(held_as(&bob, team, unit).await, (false, true, true));
    }
    scene
        .alice
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    grant(&scene.alice, &bob, team, HistoryMode::FromNowOn).await;
    write(&scene.alice, team, &other, "other").await;
    carry_events(&scene.alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    objects(&scene.alice, &bob, team).await;
    assert!(!bob.read(&team, |r| r.entitled_to_past()).await.unwrap());
    bob.hold_stream(team, other.stream()).await.unwrap();
    sync_session(team, &bob, &scene.alice).await;
    objects(&scene.alice, &bob, team).await;
    bob.hold_stream(team, scene.note.stream()).await.unwrap();
    for unit in [scene.first, second] {
        let (placed, _, stub) = held_as(&bob, team, unit).await;
        assert!(!placed && stub);
    }
    let decided = |bob: &Engine, reads: &'static str| {
        let bob = bob.clone();
        let (first, note, other) = (scene.first, scene.note.clone(), other.clone());
        async move {
            for unit in [first, second] {
                assert_eq!(held_as(&bob, team, unit).await, (false, false, true));
                assert!(!asks(&bob, team, unit).await);
            }
            assert_eq!(
                bob.read(&team, |r| r.level_of(&bob.device_id()))
                    .await
                    .unwrap(),
                Some(Level::Write)
            );
            assert!(text(&bob, team, &note).await != Ok("team second".to_owned()));
            assert_eq!(text(&bob, team, &other).await, Ok(reads.to_owned()));
        }
    };
    // The parents the witnessed units waited for arrive.
    let sent = sync_session(team, &bob, &scene.alice).await;
    for unit in [scene.first, second] {
        assert_eq!(wants_of(&sent, unit), 0);
    }
    decided(&bob, "other").await;
    let written = write(&bob, team, &other, " bob").await;
    exchange(team, &[&scene.alice, &scene.frank, &bob]).await;
    assert_eq!(class(&scene.frank, team, written).await, "Valid");
    decided(&bob, "other bob").await;
    drop(bob);
    let bob = reopen_partial(&scene.bob_platform, BOB, &scene.bob_sealed).await;
    bob.hold_stream(team, scene.note.stream()).await.unwrap();
    sync_session(team, &bob, &scene.alice).await;
    decided(&bob, "other bob").await;

    scene
        .alice
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    grant(&scene.alice, &bob, team, HistoryMode::WithHistory).await;
    carry_events(&scene.alice, &bob, team, |event| event.kind() != kind::UNIT).await;
    for unit in [scene.first, second] {
        assert!(asks(&bob, team, unit).await, "asked for again");
    }
    sync_session(team, &bob, &scene.alice).await;
    objects(&scene.alice, &bob, team).await;
    for unit in [scene.first, second] {
        assert_eq!(held_as(&bob, team, unit).await, (true, false, false));
    }
    assert_eq!(
        text(&bob, team, &scene.note).await,
        Ok("team second".to_owned())
    );
}

/// A partial replica holds a stub of its base for a unit outside its
/// streams, with a false `seq` or as Alice holds it. The unit reaches it
/// unasked, or asked for once the device is entitled to the team's past,
/// when it is witnessed: either way it is checked against the stub. The
/// false stub is reported against its sender and the true one is shown
/// true, and the base keeps the stub.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn a_partial_replica_checks_a_unit_outside_its_streams_against_its_stub() {
    for (entitled, lie) in [(false, 1), (true, 1), (false, 0), (true, 0)] {
        let clock = clock();
        let alice = device(1, &clock).await;
        let dave = device(5, &clock).await;
        dave.hold_streams_only();
        let team = alice.create_space().await.unwrap();
        let other = alice.new_document().unwrap();
        let unit = write(&alice, team, &other, "other").await;
        carry_events(&alice, &dave, team, |event| event.kind() != kind::UNIT).await;
        let mut stub = entry_stub_of(&alice, team, unit).await;
        stub.seq += lie;
        take_into_base(&dave, team, vec![stub]).await;
        if entitled {
            grant(&alice, &dave, team, HistoryMode::WithHistory).await;
            carry_events(&alice, &dave, team, |event| event.kind() != kind::UNIT).await;
        }
        assert_eq!(asks(&dave, team, unit).await, entitled);
        carry(&alice, &dave, team).await;
        let (witnessed, shown) = dave
            .read(&team, |r| {
                (
                    r.log().is_some_and(|log| log.witnessed(unit).is_some()),
                    !r.unshown_base_stubs().contains(&unit),
                )
            })
            .await
            .unwrap();
        assert_eq!(witnessed, entitled);
        assert_eq!(base_of(&dave, team, unit).await, (true, lie == 1));
        assert_eq!(shown, lie == 0);
        assert!(!places(&dave, team, unit).await);
    }
}
