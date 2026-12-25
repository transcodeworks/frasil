//! A space that grants a team names, in the sealed refs of its grant, the
//! team's newest space events (roster.md, 3.11 "Known past"), which a
//! device of the granting space that holds the team's log holds: the
//! principal the grant admits is in force at a device outside the team as
//! at a member of both, and a key change that device signs reaches the
//! team. A grant signed earlier names the team's heads, which may be units;
//! a named event held only as a stub of a unit counts as held and as no
//! rotation (keys.md, 3.4 Notices and space principals). A stub of a
//! replica's own base counts so only once its unit has reached the
//! replica: until then the replica asks for the event behind it (units.md,
//! 3.9 "A base", "Named elsewhere"), and the principal is out of force.

use crate::advanced::{AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use crate::device::{GRANT_NAMES_HEADS, SIGN_UNCHECKED};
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

async fn grant(
    by: &Engine,
    to: &Engine,
    space: EventId,
    level: Level,
    history: HistoryMode,
) -> EventId {
    let keys = to.public_keys().clone();
    if level == Level::Administer {
        by.grant_administrator(space, keys, 10, history, Via::Code)
            .await
            .expect("a grant")
    } else {
        by.grant_device(space, keys, level, history, Via::Code)
            .await
            .expect("a grant")
    }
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

/// A stub of kind 4 for an event `device` holds of `space`, as a snapshot
/// would carry one of a unit.
async fn stub_of(device: &Engine, space: EventId, id: EventId) -> frasil_events::Stub {
    device
        .read(&space, |r| {
            let log = r.log().unwrap();
            let event = log.event(id).unwrap();
            frasil_events::Stub {
                id,
                author: *event.author(),
                seq: event.seq(),
                height: log.height(id).unwrap(),
                kind: kind::UNIT,
                cuts: frasil_events::Cuts::of(event),
            }
        })
        .await
        .unwrap()
}

/// Holds `stub` in `device`'s log of `space`, as a stub from a signed
/// source, then judges the space again, and every space that reads it.
async fn hold_stub(device: &Engine, space: EventId, stub: frasil_events::Stub) {
    let mut state = device.lock().await;
    state.replicas.get_mut(&space).unwrap().add_stub(stub);
    let reading = device.read_timeline(&mut state).await.unwrap();
    device
        .settle(&mut state, space, Vec::new(), reading)
        .await
        .unwrap();
}

/// Grants `granted` in `space` as `by`, naming in the grant's refs the
/// granted space's heads of any kind, as a grant signed by an earlier
/// version does.
async fn grant_space_naming_heads(by: &Engine, space: EventId, granted: EventId) -> EventId {
    GRANT_NAMES_HEADS.with(|names| names.set(true));
    let signed = by.grant_space(space, granted, Level::Write).await;
    GRANT_NAMES_HEADS.with(|names| names.set(false));
    signed.unwrap()
}

/// How a grant of the team names the team's past.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signed {
    /// The team's newest space events.
    Now,
    /// The team's heads of any kind, as an earlier version signs it.
    Earlier,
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

/// Whether `id` is a space event of `space` at `device`.
async fn is_space_event(device: &Engine, space: EventId, id: EventId) -> bool {
    device
        .read(&space, |r| {
            r.log()
                .and_then(|log| log.event(id))
                .is_some_and(|e| e.kind() == kind::SPACE)
        })
        .await
        .unwrap()
}

/// The space events of `space` at `device`.
async fn space_events(device: &Engine, space: EventId) -> Vec<EventId> {
    device
        .read(&space, |r| {
            r.log()
                .map(|log| {
                    log.frame_events()
                        .filter(|e| e.kind() == kind::SPACE)
                        .map(frasil_events::Event::id)
                        .collect()
                })
                .unwrap_or_default()
        })
        .await
        .unwrap()
}

/// Whether `earlier` is in the past of `later` in `space` at `device`.
async fn precedes(device: &Engine, space: EventId, earlier: EventId, later: EventId) -> bool {
    device
        .read(&space, |r| {
            r.log().is_some_and(|log| log.precedes(earlier, later))
        })
        .await
        .unwrap()
}

/// What the team's head is when the project grants it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Head {
    /// The team holds space events only.
    SpaceEvent,
    /// A document unit a device member wrote.
    DeviceUnit,
    /// A unit by a device of a person the team grants: the person's list
    /// copy, then an edit by the person's device.
    PersonUnit,
    /// A roster event after a unit.
    Join,
    /// A unit after a roster event that has a unit as a parent.
    UnitAfterJoin,
}

/// A team T and a project A that grants it. Alice is a member of both,
/// Frank of the team only.
struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    frank: Engine,
    team: EventId,
    project: EventId,
    team_doc: Opening,
    note: Opening,
    /// How the project's grants of the team name its past.
    signed: Signed,
    /// The team's heads when the project granted it.
    heads: Vec<EventId>,
}

impl Scene {
    async fn new(head: Head) -> Self {
        Self::signed(head, Signed::Now).await
    }

    async fn signed(head: Head, signed: Signed) -> Self {
        let clock = clock();
        let alice = device(1, &clock).await;
        let frank = device(6, &clock).await;
        let team = alice.create_space().await.unwrap();
        grant(&alice, &frank, team, Level::Write, HistoryMode::WithHistory).await;
        let team_doc = alice.new_document().unwrap();
        match head {
            Head::SpaceEvent => {}
            Head::DeviceUnit => {
                write(&alice, team, &team_doc, "team").await;
            }
            Head::Join | Head::UnitAfterJoin => {
                write(&alice, team, &team_doc, "team").await;
                let hal = device(7, &clock).await;
                grant(&alice, &hal, team, Level::Write, HistoryMode::WithHistory).await;
                if head == Head::UnitAfterJoin {
                    write(&alice, team, &team_doc, " more").await;
                }
            }
            Head::PersonUnit => {
                let pat = device(8, &clock).await;
                let person = pat.make_person(&[8; 32]).await.unwrap().person;
                alice
                    .receive_list(pat.list_events(&person).await)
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
                alice.publish_list(team, &person).await.unwrap();
                exchange(team, &[&alice, &frank, &pat]).await;
                write(&pat, team, &team_doc, "pat").await;
                carry(&pat, &alice, team).await;
            }
        }
        exchange(team, &[&alice, &frank]).await;
        let project = alice.create_space().await.unwrap();
        let heads = alice.read(&team, |r| r.citable_heads()).await.unwrap();
        match signed {
            Signed::Now => {
                alice
                    .grant_space(project, team, Level::Write)
                    .await
                    .unwrap();
            }
            Signed::Earlier => {
                grant_space_naming_heads(&alice, project, team).await;
            }
        }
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
            signed,
            heads,
        }
    }

    /// The team's head when the project granted it, when it was a unit.
    async fn unit_head(&self) -> Option<EventId> {
        let events = self.alice.events(&self.team).await;
        self.heads.iter().copied().find(|head| {
            events.iter().any(|signed| {
                frasil_events::decode(signed)
                    .is_ok_and(|e| e.id() == *head && e.kind() == kind::UNIT)
            })
        })
    }

    /// A device admitted to the project by `by` and no member of the team,
    /// started from `by`'s snapshot, then given every event of the project.
    async fn admit_by(&self, by: &Engine, key: u8, level: Level, history: HistoryMode) -> Engine {
        let dave = device(key, &self.clock).await;
        let admitting = grant(by, &dave, self.project, level, history).await;
        let snapshot = by
            .newcomer_snapshot(&self.project, admitting)
            .await
            .unwrap();
        dave.follow(self.project).await;
        dave.adopt_snapshot(self.project, &snapshot.signed, snapshot.parts())
            .await
            .unwrap();
        exchange(self.project, &[&self.alice, &self.frank, by, &dave]).await;
        dave
    }

    /// Dave, admitted to the project by Alice "from now on".
    async fn admit(&self, key: u8) -> Engine {
        self.admit_by(&self.alice, key, Level::Write, HistoryMode::FromNowOn)
            .await
    }

    /// Alice removes the team from the project and grants it again, signed
    /// as the scene's first grant was.
    async fn grant_again(&self) {
        self.alice
            .remove(self.project, MemberRef::space(self.team.0))
            .await
            .unwrap();
        match self.signed {
            Signed::Now => {
                self.alice
                    .grant_space(self.project, self.team, Level::Write)
                    .await
                    .unwrap();
            }
            Signed::Earlier => {
                grant_space_naming_heads(&self.alice, self.project, self.team).await;
            }
        }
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
}

/// The team removes Xavier, then a member writes in it, then the project
/// grants it. Xavier, who holds the project's keys as a reader, then writes
/// there through the team. The grant answers his removal at Alice, a member
/// of both, and at Dave, a newcomer to the project outside the team, alike.
#[tokio::test]
async fn an_earlier_end_is_answered_by_the_grant_at_an_outside_device() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let frank = device(6, &clock).await;
    let xavier = device(9, &clock).await;
    let team = alice.create_space().await.unwrap();
    grant(&alice, &frank, team, Level::Write, HistoryMode::WithHistory).await;
    grant(
        &alice,
        &xavier,
        team,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    let project = alice.create_space().await.unwrap();
    grant(
        &alice,
        &xavier,
        project,
        Level::Read,
        HistoryMode::WithHistory,
    )
    .await;
    exchange(team, &[&alice, &frank, &xavier]).await;
    exchange(project, &[&alice, &xavier]).await;
    let removal = alice
        .remove(team, MemberRef::device(xavier.device_id()))
        .await
        .unwrap();
    let team_doc = alice.new_document().unwrap();
    let head = write(&alice, team, &team_doc, "team").await;
    exchange(team, &[&alice, &frank]).await;
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    let named = alice.read(&project, |r| r.named_in(&team)).await.unwrap();
    assert!(!named.contains(&head));
    assert!(named.contains(&removal), "{named:?}");
    let note = alice.new_document().unwrap();
    write(&alice, project, &note, "start").await;
    exchange(project, &[&alice, &frank, &xavier]).await;
    let dave = device(4, &clock).await;
    let admitting = grant(
        &alice,
        &dave,
        project,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    let snapshot = alice.newcomer_snapshot(&project, admitting).await.unwrap();
    dave.follow(project).await;
    dave.adopt_snapshot(project, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    exchange(project, &[&alice, &frank, &xavier, &dave]).await;
    assert!(dave.read(&team, |r| r.holds(removal)).await.unwrap());
    assert!(!dave.read(&team, |r| r.holds(head)).await.unwrap());
    SIGN_UNCHECKED.with(|unchecked| unchecked.set(true));
    let out = write(&xavier, project, &note, " out").await;
    SIGN_UNCHECKED.with(|unchecked| unchecked.set(false));
    carry(&xavier, &alice, project).await;
    carry(&xavier, &dave, project).await;
    assert_eq!(class(&alice, project, out).await, "RefusedAfterResponse");
    assert_eq!(class(&dave, project, out).await, "RefusedAfterResponse");
}

/// The project's grant of the team names, in its sealed refs, the team's
/// space events that no other space event follows, not the unit that was
/// the team's head.
#[tokio::test]
async fn a_grant_of_a_space_names_its_space_events() {
    let scene = Scene::new(Head::DeviceUnit).await;
    let head = scene.unit_head().await.unwrap();
    let named = scene
        .alice
        .read(&scene.project, |r| r.named_in(&scene.team))
        .await
        .unwrap();
    assert!(!named.contains(&head), "the unit head is named");
    assert!(!named.is_empty());
    let held = space_events(&scene.alice, scene.team).await;
    for id in &named {
        assert!(is_space_event(&scene.alice, scene.team, *id).await);
        for other in &held {
            assert!(
                !precedes(&scene.alice, scene.team, *id, *other).await,
                "{id:?} is followed by {other:?}"
            );
        }
    }
}

/// Two roster events of the team that neither follows are both named.
#[tokio::test]
async fn a_grant_names_every_space_event_nothing_follows() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let hal = device(7, &clock).await;
    let team = alice.create_space().await.unwrap();
    grant(
        &alice,
        &hal,
        team,
        Level::Administer,
        HistoryMode::WithHistory,
    )
    .await;
    exchange(team, &[&alice, &hal]).await;
    let frank = device(6, &clock).await;
    let gus = device(8, &clock).await;
    let one = grant(&alice, &frank, team, Level::Write, HistoryMode::WithHistory).await;
    let two = grant(&hal, &gus, team, Level::Write, HistoryMode::WithHistory).await;
    let team_doc = alice.new_document().unwrap();
    write(&alice, team, &team_doc, "team").await;
    exchange(team, &[&alice, &hal]).await;
    assert!(!precedes(&alice, team, one, two).await);
    assert!(!precedes(&alice, team, two, one).await);
    assert_eq!(class(&alice, team, two).await, "Valid");
    let project = alice.create_space().await.unwrap();
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    let mut named = alice.read(&project, |r| r.named_in(&team)).await.unwrap();
    named.sort_unstable();
    let mut both = vec![one, two];
    both.sort_unstable();
    assert_eq!(named, both);
}

/// A newcomer to the project from now on, outside the team, counts in
/// force the principal of the team that Alice counts, whatever the team's
/// head was when the project granted it.
#[tokio::test]
async fn a_newcomer_outside_a_granted_team_holds_its_principal_when_the_teams_head_was_a_unit() {
    let mut failed = Vec::new();
    for head in [
        Head::SpaceEvent,
        Head::DeviceUnit,
        Head::PersonUnit,
        Head::Join,
        Head::UnitAfterJoin,
    ] {
        let scene = Scene::new(head).await;
        let unit = scene.unit_head().await.is_some();
        assert_eq!(
            unit,
            matches!(
                head,
                Head::DeviceUnit | Head::PersonUnit | Head::UnitAfterJoin
            ),
            "{head:?}"
        );
        let at_alice = principals(&scene.alice, scene.project).await;
        assert_eq!(at_alice.len(), 1, "{head:?}: one principal at Alice");
        let dave = scene.admit(4).await;
        let at_dave = principals(&dave, scene.project).await;
        if at_dave != at_alice {
            failed.push(format!("{head:?}: Alice {at_alice:?}, Dave {at_dave:?}"));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A newcomer to the project with history, outside the team, counts the
/// principal Alice counts.
#[tokio::test]
async fn a_newcomer_with_history_outside_the_team_holds_its_principal() {
    let scene = Scene::new(Head::DeviceUnit).await;
    let dave = scene
        .admit_by(&scene.alice, 4, Level::Write, HistoryMode::WithHistory)
        .await;
    let at_alice = principals(&scene.alice, scene.project).await;
    assert_eq!(at_alice.len(), 1);
    assert_eq!(principals(&dave, scene.project).await, at_alice);
}

/// A newcomer outside the team that heals the project seals the new key to
/// the team's principal: Frank, who reaches the project only through the
/// team, reads what the newcomer writes after it, with no delivery from
/// Alice.
#[tokio::test]
async fn an_outside_newcomer_that_heals_seals_to_the_granted_team() {
    let scene = Scene::new(Head::DeviceUnit).await;
    let dave = scene.admit(4).await;
    assert_eq!(
        text(&scene.frank, scene.project, &scene.note).await,
        "start"
    );
    dave.heal(scene.project).await.unwrap();
    write(&dave, scene.project, &scene.note, " healed").await;
    carry(&dave, &scene.frank, scene.project).await;
    carry(&dave, &scene.frank, scene.project).await;
    assert_eq!(
        text(&scene.frank, scene.project, &scene.note).await,
        "start healed"
    );
}

/// The project grants a team T, and T grants a team U, the head of each a
/// unit when it was granted: U's principal is in force in T at a newcomer
/// to the project outside both, and T's in the project, as at Alice.
#[tokio::test]
async fn a_grant_of_a_team_that_grants_a_team_holds_both_principals() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let frank = device(6, &clock).await;
    let inner = alice.create_space().await.unwrap();
    grant(
        &alice,
        &frank,
        inner,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    let inner_doc = alice.new_document().unwrap();
    write(&alice, inner, &inner_doc, "inner").await;
    let team = alice.create_space().await.unwrap();
    alice.grant_space(team, inner, Level::Write).await.unwrap();
    let team_doc = alice.new_document().unwrap();
    write(&alice, team, &team_doc, "team").await;
    let project = alice.create_space().await.unwrap();
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    let note = alice.new_document().unwrap();
    write(&alice, project, &note, "start").await;
    for space in [inner, team, project] {
        exchange(space, &[&alice, &frank]).await;
    }
    let dave = device(4, &clock).await;
    let admitting = grant(&alice, &dave, project, Level::Write, HistoryMode::FromNowOn).await;
    let snapshot = alice.newcomer_snapshot(&project, admitting).await.unwrap();
    dave.follow(project).await;
    dave.adopt_snapshot(project, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    exchange(project, &[&alice, &frank, &dave]).await;
    for (granting, granted) in [(team, inner), (project, team)] {
        let at_alice = principals(&alice, granting).await;
        assert_eq!(at_alice.len(), 1);
        assert_eq!(at_alice[0].0, granted);
        assert_eq!(principals(&dave, granting).await, at_alice);
    }
}

/// A grant signed earlier names the unit that was the team's head. The
/// team then admits Hal, and that roster event has the unit as a parent: a
/// newcomer to the project outside the team holds a stub of the unit in
/// the base of the team's log its snapshot carried. The project names that
/// stub's event, so the newcomer asks for it, and the stub holds the
/// principal out of force until the unit reaches it; then it counts the
/// principal Alice counts.
#[tokio::test]
async fn an_older_grant_counts_where_a_later_roster_event_cites_its_unit() {
    let scene = Scene::signed(Head::DeviceUnit, Signed::Earlier).await;
    let head = scene.unit_head().await.unwrap();
    assert!(
        scene
            .alice
            .read(&scene.project, |r| r.named_in(&scene.team))
            .await
            .unwrap()
            .contains(&head)
    );
    let hal = device(7, &scene.clock).await;
    let join = grant(
        &scene.alice,
        &hal,
        scene.team,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    assert!(precedes(&scene.alice, scene.team, head, join).await);
    let dave = scene.admit(4).await;
    let stubbed = dave
        .read(&scene.team, |r| {
            let log = r.log().unwrap();
            !log.contains(head) && log.stub(head).is_some() && r.base_stubs(&head)
        })
        .await
        .unwrap();
    assert!(stubbed, "the newcomer holds a stub of the named unit");
    assert!(asks(&dave, scene.team, head).await, "it asks for the unit");
    assert_eq!(principals(&dave, scene.project).await, Vec::new());
    assert!(dave.may_write(&scene.project).await);
    let at_alice = principals(&scene.alice, scene.project).await;
    assert_eq!(at_alice.len(), 1);
    let _ = dave
        .ingest(scene.team, signed_of(&scene.alice, scene.team, head).await)
        .await;
    assert!(!asks(&dave, scene.team, head).await);
    assert!(!places(&dave, scene.team, head).await);
    assert_eq!(principals(&dave, scene.project).await, at_alice);
}

/// The stub of the named unit in Dave's base shows true once the unit
/// reaches him, and the principal counts (keys.md, 3.4). Admitted to the
/// team "with history", Dave places the unit in the stub's place: the
/// stub leaves his base, he holds the unit as a member of the team does,
/// and the principal still counts, after a restart too, with nothing more
/// received.
#[tokio::test]
async fn a_named_stub_shown_true_is_released_when_the_device_joins_with_history() {
    let scene = Scene::signed(Head::DeviceUnit, Signed::Earlier).await;
    let head = scene.unit_head().await.unwrap();
    let hal = device(7, &scene.clock).await;
    grant(
        &scene.alice,
        &hal,
        scene.team,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    let platform = Platform::memory().with_clock(scene.clock.clone() as Arc<dyn Clock>);
    let (dave, sealed) =
        Engine::create(platform.clone(), &[4; 32], AdapterRegistry::with_builtins())
            .await
            .unwrap();
    dave.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    let admitting = grant(
        &scene.alice,
        &dave,
        scene.project,
        Level::Write,
        HistoryMode::FromNowOn,
    )
    .await;
    let snapshot = scene
        .alice
        .newcomer_snapshot(&scene.project, admitting)
        .await
        .unwrap();
    dave.follow(scene.project).await;
    dave.adopt_snapshot(scene.project, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    exchange(scene.project, &[&scene.alice, &scene.frank, &dave]).await;
    let at_alice = principals(&scene.alice, scene.project).await;
    assert_eq!(at_alice.len(), 1);
    let _ = dave
        .ingest(scene.team, signed_of(&scene.alice, scene.team, head).await)
        .await;
    assert_eq!(base_of(&dave, scene.team, head).await, (true, false));
    assert!(!places(&dave, scene.team, head).await);
    assert_eq!(principals(&dave, scene.project).await, at_alice);

    grant(
        &scene.alice,
        &dave,
        scene.team,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    carry(&scene.alice, &dave, scene.team).await;
    carry(&scene.alice, &dave, scene.team).await;
    assert!(places(&dave, scene.team, head).await);
    assert_eq!(base_of(&dave, scene.team, head).await, (false, false));
    assert!(!asks(&dave, scene.team, head).await);
    exchange(scene.project, &[&scene.alice, &dave]).await;
    let at_alice = principals(&scene.alice, scene.project).await;
    assert_eq!(principals(&dave, scene.project).await, at_alice);
    assert_eq!(
        text(&dave, scene.team, &scene.team_doc).await,
        text(&scene.frank, scene.team, &scene.team_doc).await
    );

    drop(dave);
    let dave = Engine::open(
        platform,
        &sealed,
        &[4; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    assert!(places(&dave, scene.team, head).await);
    assert_eq!(base_of(&dave, scene.team, head).await, (false, false));
    assert_eq!(principals(&dave, scene.project).await, at_alice);
}

/// A grant signed earlier names the unit that was the team's head. Erin is
/// admitted to the team "from now on" after it, the project answers, and
/// Erin starts the project from a snapshot Alice makes at the answer. The
/// named unit is a stub of the base Erin's team log started from, and the
/// principal Alice counts is in force at Erin.
#[tokio::test]
async fn a_member_admitted_from_now_on_counts_an_older_grants_principal() {
    let scene = Scene::signed(Head::DeviceUnit, Signed::Earlier).await;
    let head = scene.unit_head().await.unwrap();
    let erin = device(5, &scene.clock).await;
    let admitting = grant(
        &scene.alice,
        &erin,
        scene.team,
        Level::Write,
        HistoryMode::FromNowOn,
    )
    .await;
    let snapshot = scene
        .alice
        .newcomer_snapshot(&scene.team, admitting)
        .await
        .unwrap();
    erin.follow(scene.team).await;
    erin.adopt_snapshot(scene.team, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    exchange(scene.team, &[&scene.alice, &scene.frank, &erin]).await;
    let answer = scene.answer().await;
    let made = scene
        .alice
        .newcomer_snapshot(&scene.project, answer)
        .await
        .unwrap();
    erin.follow(scene.project).await;
    erin.adopt_snapshot(scene.project, &made.signed, made.parts())
        .await
        .unwrap();
    exchange(scene.project, &[&scene.alice, &scene.frank, &erin]).await;
    exchange(scene.team, &[&scene.alice, &scene.frank, &erin]).await;
    exchange(scene.project, &[&scene.alice, &scene.frank, &erin]).await;
    let stubbed = erin
        .read(&scene.team, |r| {
            let log = r.log().unwrap();
            !log.contains(head) && log.stub(head).is_some()
        })
        .await
        .unwrap();
    assert!(stubbed, "Erin holds the named unit as a stub");
    let at_alice = principals(&scene.alice, scene.project).await;
    assert_eq!(at_alice.len(), 1);
    assert_eq!(principals(&erin, scene.project).await, at_alice);
}

/// A named event the device holds neither in full nor as an undisputed stub
/// of a unit keeps the principal out of force: the device cannot tell such
/// an event from a rotation of the team. Grants signed earlier: the first
/// names a unit, which the device then holds as a stub; a second names a
/// later unit, which it does not hold. Then a stub that disagrees disputes
/// the stub of the first.
#[tokio::test]
async fn a_named_event_without_a_stub_keeps_the_principal_out_of_force() {
    // Absent.
    let scene = Scene::signed(Head::DeviceUnit, Signed::Earlier).await;
    let dave = scene.admit(4).await;
    let head = scene.unit_head().await.unwrap();
    assert_eq!(principals(&dave, scene.project).await, Vec::new(), "none");
    hold_stub(
        &dave,
        scene.team,
        stub_of(&scene.alice, scene.team, head).await,
    )
    .await;
    assert_eq!(principals(&dave, scene.project).await.len(), 1, "a stub");
    let later = write(&scene.alice, scene.team, &scene.team_doc, " later").await;
    scene.grant_again().await;
    exchange(scene.project, &[&scene.alice, &dave]).await;
    assert!(
        scene
            .alice
            .read(&scene.project, |r| r.named_in(&scene.team))
            .await
            .unwrap()
            .contains(&later)
    );
    assert_eq!(principals(&scene.alice, scene.project).await.len(), 1);
    assert_eq!(principals(&dave, scene.project).await, Vec::new(), "absent");

    // Disputed.
    let scene = Scene::signed(Head::DeviceUnit, Signed::Earlier).await;
    let dave = scene.admit(4).await;
    let head = scene.unit_head().await.unwrap();
    let stub = stub_of(&scene.alice, scene.team, head).await;
    hold_stub(&dave, scene.team, stub).await;
    assert_eq!(principals(&dave, scene.project).await.len(), 1);
    let mut other = stub;
    other.height += 1;
    hold_stub(&dave, scene.team, other).await;
    assert_eq!(
        principals(&dave, scene.project).await,
        Vec::new(),
        "disputed"
    );
}

/// The event a stub stands for, once it reaches the device, is read as
/// itself. The named unit leaves the principal in force. A rotation of the
/// team is read as a rotation once the device holds it, whatever stub it
/// held of it: the device counts the principal the project's later grant
/// names, as Alice does. Grants signed earlier.
#[tokio::test]
async fn an_event_placed_later_replaces_its_stub() {
    // The unit.
    let scene = Scene::signed(Head::DeviceUnit, Signed::Earlier).await;
    let dave = scene.admit(4).await;
    let head = scene.unit_head().await.unwrap();
    let at_alice = principals(&scene.alice, scene.project).await;
    hold_stub(
        &dave,
        scene.team,
        stub_of(&scene.alice, scene.team, head).await,
    )
    .await;
    assert_eq!(principals(&dave, scene.project).await, at_alice, "the stub");
    let unit: Vec<Vec<u8>> = scene
        .alice
        .events(&scene.team)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| e.id() == head))
        .collect();
    assert_eq!(unit.len(), 1);
    let _ = dave.ingest(scene.team, unit).await;
    assert!(dave.read(&scene.team, |r| r.holds(head)).await.unwrap());
    assert_eq!(principals(&dave, scene.project).await, at_alice, "the unit");

    // A rotation.
    let scene = Scene::signed(Head::DeviceUnit, Signed::Earlier).await;
    let dave = scene.admit(4).await;
    let head = scene.unit_head().await.unwrap();
    hold_stub(
        &dave,
        scene.team,
        stub_of(&scene.alice, scene.team, head).await,
    )
    .await;
    let first = principals(&scene.alice, scene.project).await;
    assert_eq!(principals(&dave, scene.project).await, first);
    let removal = scene
        .alice
        .remove(scene.team, MemberRef::device(scene.frank.device_id()))
        .await
        .unwrap();
    scene.grant_again().await;
    let after = principals(&scene.alice, scene.project).await;
    assert_eq!(after, vec![(scene.team, removal)]);
    exchange(scene.project, &[&scene.alice, &dave]).await;
    // Dave holds the project's events, not the team's removal.
    assert!(!dave.read(&scene.team, |r| r.holds(removal)).await.unwrap());
    assert_eq!(principals(&dave, scene.project).await, Vec::new());
    hold_stub(
        &dave,
        scene.team,
        stub_of(&scene.alice, scene.team, removal).await,
    )
    .await;
    // The removal reaches Dave, with its body key, as a member of the team
    // that cites it hands it on.
    let signed: Vec<Vec<u8>> = scene
        .alice
        .events(&scene.team)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| e.id() == removal))
        .collect();
    assert_eq!(signed.len(), 1);
    let _ = dave.ingest(scene.team, signed).await;
    assert!(dave.read(&scene.team, |r| r.holds(removal)).await.unwrap());
    let key = scene
        .alice
        .read(&scene.team, |r| r.body_key(&removal).map(|key| *key))
        .await
        .unwrap()
        .unwrap();
    {
        let mut state = dave.lock().await;
        state
            .replicas
            .get_mut(&scene.team)
            .unwrap()
            .keep_bodies(&[(removal, key)]);
        let reading = dave.read_timeline(&mut state).await.unwrap();
        dave.settle(&mut state, scene.team, Vec::new(), reading)
            .await
            .unwrap();
    }
    assert_eq!(principals(&dave, scene.project).await, after, "a rotation");
}

/// A stub of a named unit that reaches a device after the project's grant
/// was judged there brings the principal into force at once: the project is
/// judged again as what it reads of the team changed. A grant signed
/// earlier.
#[tokio::test]
async fn a_stub_arriving_later_judges_the_granting_space_again() {
    let scene = Scene::signed(Head::DeviceUnit, Signed::Earlier).await;
    let dave = scene.admit(4).await;
    let head = scene.unit_head().await.unwrap();
    assert_eq!(principals(&dave, scene.project).await, Vec::new());
    hold_stub(
        &dave,
        scene.team,
        stub_of(&scene.alice, scene.team, head).await,
    )
    .await;
    assert_eq!(
        principals(&dave, scene.project).await,
        principals(&scene.alice, scene.project).await
    );
}

/// The team's newest space event is a key event, a heal, and a unit follows
/// it: the grant names the key event, and a newcomer to the project outside
/// the team, "from now on" or with history, holds it and counts the
/// principal Alice counts.
#[tokio::test]
async fn a_grant_names_a_key_event_that_is_the_teams_newest_space_event() {
    for history in [HistoryMode::FromNowOn, HistoryMode::WithHistory] {
        let clock = clock();
        let alice = device(1, &clock).await;
        let frank = device(6, &clock).await;
        let team = alice.create_space().await.unwrap();
        grant(&alice, &frank, team, Level::Write, HistoryMode::WithHistory).await;
        exchange(team, &[&alice, &frank]).await;
        let heal = frank.heal(team).await.unwrap();
        exchange(team, &[&alice, &frank]).await;
        let team_doc = alice.new_document().unwrap();
        let unit = write(&alice, team, &team_doc, "team").await;
        exchange(team, &[&alice, &frank]).await;
        let project = alice.create_space().await.unwrap();
        alice
            .grant_space(project, team, Level::Write)
            .await
            .unwrap();
        let named = alice.read(&project, |r| r.named_in(&team)).await.unwrap();
        assert_eq!(named, vec![heal], "{history:?}");
        assert!(!named.contains(&unit));
        let note = alice.new_document().unwrap();
        write(&alice, project, &note, "start").await;
        let dave = device(4, &clock).await;
        let admitting = grant(&alice, &dave, project, Level::Write, history).await;
        let snapshot = alice.newcomer_snapshot(&project, admitting).await.unwrap();
        dave.follow(project).await;
        dave.adopt_snapshot(project, &snapshot.signed, snapshot.parts())
            .await
            .unwrap();
        exchange(project, &[&alice, &dave]).await;
        assert!(dave.read(&team, |r| r.holds(heal)).await.unwrap());
        let at_alice = principals(&alice, project).await;
        assert_eq!(at_alice, vec![(team, heal)], "{history:?}");
        assert_eq!(principals(&dave, project).await, at_alice, "{history:?}");
    }
}

/// A grant that names a space event of the team that a device outside the
/// team does not hold keeps the principal out of force there: the team
/// gained a roster event after the device's snapshot, and the project
/// grants the team again.
#[tokio::test]
async fn a_named_space_event_a_device_lacks_keeps_the_principal_out_of_force() {
    let scene = Scene::new(Head::DeviceUnit).await;
    let dave = scene.admit(4).await;
    assert_eq!(
        principals(&dave, scene.project).await,
        principals(&scene.alice, scene.project).await
    );
    write(&scene.alice, scene.team, &scene.team_doc, " more").await;
    let hal = device(7, &scene.clock).await;
    let joined = grant(
        &scene.alice,
        &hal,
        scene.team,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    scene.grant_again().await;
    exchange(scene.project, &[&scene.alice, &dave]).await;
    let named = scene
        .alice
        .read(&scene.project, |r| r.named_in(&scene.team))
        .await
        .unwrap();
    assert!(named.contains(&joined), "{named:?}");
    assert!(!dave.read(&scene.team, |r| r.holds(joined)).await.unwrap());
    assert_eq!(principals(&scene.alice, scene.project).await.len(), 1);
    assert_eq!(principals(&dave, scene.project).await, Vec::new());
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

/// Whether `device` asks for `id` behind a stub of its base of `space`
/// (units.md, 3.9 "A base", "Named elsewhere"): among the stubs it asks
/// for, and among the events it wants.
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

/// The signed event `id` of `space` as `device` holds it.
async fn signed_of(device: &Engine, space: EventId, id: EventId) -> Vec<Vec<u8>> {
    let signed: Vec<Vec<u8>> = device
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| e.id() == id))
        .collect();
    assert_eq!(signed.len(), 1);
    signed
}

/// A grant of a team signed while the team's first checkpoint waits names
/// the checkpoint among the team's newest space events, and a notice of
/// the one rotation beside it: the principal is in force nowhere until a
/// key change of the team follows both, and the project answers it.
#[tokio::test]
async fn a_grant_signed_while_the_teams_checkpoint_waits_admits_no_principal_yet() {
    let clock = clock();
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let team = alice.create_space().await.unwrap();
    grant(
        &alice,
        &bob,
        team,
        Level::Administer,
        HistoryMode::WithHistory,
    )
    .await;
    exchange(team, &[&alice, &bob]).await;
    let checkpoint = alice.propose_checkpoint(team).await.unwrap();
    // Bob changes the team's keys before he holds the checkpoint.
    let beside = bob.heal(team).await.unwrap();
    exchange(team, &[&alice, &bob]).await;
    let project = alice.create_space().await.unwrap();
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    let named = alice.read(&project, |r| r.named_in(&team)).await.unwrap();
    assert!(named.contains(&checkpoint), "{named:?}");
    let current = alice
        .read(&team, |r| r.grant_current().map(|g| g.ids().to_vec()))
        .await
        .unwrap();
    assert_eq!(current, Some(vec![beside]));
    assert_eq!(principals(&alice, project).await, Vec::new());
    exchange(project, &[&alice, &bob]).await;
    assert_eq!(principals(&bob, project).await, Vec::new());
    // No response is owed for the rotation beside the checkpoint: its
    // notice would be stale.
    assert_eq!(alice.owed_responses(&project).await, Vec::new());
    // The checkpoint takes effect, and the project answers the team's key
    // change that follows it.
    for _ in 0..3 {
        for at in [&alice, &bob] {
            exchange(team, &[&alice, &bob]).await;
            let _ = at.acknowledge_checkpoint(team).await;
        }
    }
    exchange(team, &[&alice, &bob]).await;
    for _ in 0..300 {
        for at in [&alice, &bob] {
            let _ = at.maintain(team).await;
            let _ = at.maintain(project).await;
        }
        exchange(team, &[&alice, &bob]).await;
        exchange(project, &[&alice, &bob]).await;
        if !principals(&alice, project).await.is_empty() {
            break;
        }
        clock.advance(1);
    }
    let at_alice = principals(&alice, project).await;
    let [(granted, rotation)] = at_alice[..] else {
        panic!("one principal of the team: {at_alice:?}");
    };
    assert_eq!(granted, team);
    assert!(rotation == checkpoint || precedes(&alice, team, checkpoint, rotation).await);
    assert_eq!(principals(&bob, project).await, at_alice);
}

/// What one side of a sync session sent the other.
type Sent = Vec<frasil_units::messages::SyncMessage>;

/// Runs a sync session of `space` between `a` and `b`, members of it, over
/// a member connection, until neither has more to send; `b`'s side serves
/// as `serving`. With `answers` false, nothing `b` sends reaches `a`, as
/// from a side that does not answer. Gives what `a` sent.
async fn session(
    space: EventId,
    a: &Engine,
    b: &Engine,
    serving: frasil_transport::roster::Serving,
    answers: bool,
) -> Sent {
    use crate::outbox::Acknowledger;
    use crate::sync::SyncSession;
    let mut a_session = SyncSession::new(space);
    let mut b_session = SyncSession::new(space);
    b_session.set_serving(serving);
    let mut to_b = a.sync_start(&mut a_session).await.unwrap();
    let mut to_a = b.sync_start(&mut b_session).await.unwrap();
    if !answers {
        to_a.clear();
    }
    let mut sent = Vec::new();
    for _ in 0..64 {
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
        sent.extend(to_b.iter().cloned());
        for message in std::mem::take(&mut to_b) {
            let replies = b
                .sync_receive(
                    &mut b_session,
                    Acknowledger::Member(a.device_id().0),
                    message,
                )
                .await
                .unwrap();
            if answers {
                to_a.extend(replies);
            }
        }
        for message in std::mem::take(&mut to_a) {
            to_b.extend(
                a.sync_receive(
                    &mut a_session,
                    Acknowledger::Member(b.device_id().0),
                    message,
                )
                .await
                .unwrap(),
            );
        }
    }
    sent
}

/// How many times `sent` asks for `id` in a `Want`.
fn wants(sent: &Sent, id: EventId) -> usize {
    sent.iter()
        .filter(|m| match &m.message {
            frasil_units::messages::Message::Want { ids, .. } => ids.contains(&id),
            _ => false,
        })
        .count()
}

/// A device on `platform`, opened again if `sealed` is given.
async fn device_on(platform: &Platform, key: u8, sealed: Option<&[u8]>) -> (Engine, Vec<u8>) {
    let (device, sealed) = match sealed {
        None => {
            let (device, sealed) = Engine::create(
                platform.clone(),
                &[key; 32],
                AdapterRegistry::with_builtins(),
            )
            .await
            .expect("a device");
            (device, sealed.to_vec())
        }
        Some(sealed) => (
            Engine::open(
                platform.clone(),
                sealed,
                &[key; 32],
                AdapterRegistry::with_builtins(),
            )
            .await
            .expect("the device opened again"),
            sealed.to_vec(),
        ),
    };
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    (device, sealed)
}

/// Erin is admitted to the team "from now on" after a grant signed earlier
/// named the unit that was its head; the project answers, and Erin starts
/// the project from a snapshot Alice makes at the answer. Her base of the
/// team holds a stub of the named unit, which she asks for; she has
/// exchanged nothing of the team since.
async fn erin_asks(scene: &Scene, erin: &Engine) -> EventId {
    let head = scene.unit_head().await.unwrap();
    let admitting = grant(
        &scene.alice,
        erin,
        scene.team,
        Level::Write,
        HistoryMode::FromNowOn,
    )
    .await;
    let snapshot = scene
        .alice
        .newcomer_snapshot(&scene.team, admitting)
        .await
        .unwrap();
    erin.follow(scene.team).await;
    erin.adopt_snapshot(scene.team, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    // Erin takes what the members hold of the team but the unit behind her
    // base, which a sync session does not send her unasked: the unit, as
    // it arrives, would show her stub true (units.md, 3.9 "A base",
    // "Provisional").
    for from in [&scene.alice, &scene.frank] {
        let signed = from
            .events(&scene.team)
            .await
            .into_iter()
            .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| e.id() != head))
            .collect();
        erin.ingest(scene.team, signed).await.unwrap();
    }
    // The team alone names nothing of its base: Erin asks for nothing.
    assert!(!asks(erin, scene.team, head).await);
    let answer = scene.answer().await;
    let made = scene
        .alice
        .newcomer_snapshot(&scene.project, answer)
        .await
        .unwrap();
    erin.follow(scene.project).await;
    erin.adopt_snapshot(scene.project, &made.signed, made.parts())
        .await
        .unwrap();
    exchange(scene.project, &[&scene.alice, &scene.frank, erin]).await;
    let (stubbed, held) = base_of(erin, scene.team, head).await;
    assert!(stubbed && !held, "Erin holds the named unit as a base stub");
    assert!(!places(erin, scene.team, head).await);
    assert!(asks(erin, scene.team, head).await, "Erin asks for the unit");
    assert_eq!(principals(erin, scene.project).await, Vec::new());
    head
}

/// Erin asks a member of the team for the unit behind a named stub of her
/// base over a member connection, with no peer: the unit arrives, matches
/// the stub, and the principal Alice counts is in force at Erin. She asks
/// once, and the unit is not placed.
#[tokio::test]
async fn a_newcomer_asks_a_member_for_the_unit_behind_a_named_stub() {
    let scene = Scene::signed(Head::DeviceUnit, Signed::Earlier).await;
    let erin = device(5, &scene.clock).await;
    let head = erin_asks(&scene, &erin).await;
    assert!(erin.may_write(&scene.project).await);
    let sent = session(
        scene.team,
        &erin,
        &scene.frank,
        frasil_transport::roster::Serving::Everything,
        true,
    )
    .await;
    assert_eq!(wants(&sent, head), 1);
    assert!(!asks(&erin, scene.team, head).await);
    assert!(!places(&erin, scene.team, head).await);
    let at_alice = principals(&scene.alice, scene.project).await;
    assert_eq!(at_alice.len(), 1);
    assert_eq!(principals(&erin, scene.project).await, at_alice);
    // A later session asks for it no more.
    let sent = session(
        scene.team,
        &erin,
        &scene.alice,
        frasil_transport::roster::Serving::Everything,
        true,
    )
    .await;
    assert_eq!(wants(&sent, head), 0);
}

/// A stub of Dave's base stands for a space event of the team, a key
/// change, as a unit, and the project, granting the team again, names that
/// event: Dave asks for it, and the principal is out of force while he
/// does, as no rotation he could tell from the stub. The event arrives: it
/// shows the stub false, takes its place, and once Dave reads it the
/// principal Alice counts is in force.
#[tokio::test]
async fn a_named_stub_the_event_shows_false_counts_no_principal() {
    let scene = Scene::new(Head::SpaceEvent).await;
    let dave = scene.admit(4).await;
    let first = principals(&scene.alice, scene.project).await;
    assert_eq!(principals(&dave, scene.project).await, first);
    exchange(scene.team, &[&scene.alice, &scene.frank]).await;
    let heal = scene.frank.heal(scene.team).await.unwrap();
    exchange(scene.team, &[&scene.alice, &scene.frank]).await;
    scene.grant_again().await;
    let after = principals(&scene.alice, scene.project).await;
    assert_eq!(after, vec![(scene.team, heal)]);
    take_into_base(
        &dave,
        scene.team,
        entry_stub_of(&scene.alice, scene.team, heal).await,
    )
    .await;
    exchange(scene.project, &[&scene.alice, &dave]).await;
    assert!(
        scene
            .alice
            .read(&scene.project, |r| r.named_in(&scene.team))
            .await
            .unwrap()
            .contains(&heal)
    );
    assert_eq!(base_of(&dave, scene.team, heal).await, (true, false));
    assert!(asks(&dave, scene.team, heal).await);
    assert_eq!(principals(&dave, scene.project).await, Vec::new());
    assert!(dave.may_write(&scene.project).await);
    let _ = dave
        .ingest(scene.team, signed_of(&scene.alice, scene.team, heal).await)
        .await;
    assert!(places(&dave, scene.team, heal).await);
    assert_eq!(base_of(&dave, scene.team, heal).await, (false, true));
    assert!(!asks(&dave, scene.team, heal).await);
    assert_eq!(principals(&dave, scene.project).await, Vec::new());
    let key = scene
        .alice
        .read(&scene.team, |r| r.body_key(&heal).map(|key| *key))
        .await
        .unwrap()
        .unwrap();
    {
        let mut state = dave.lock().await;
        state
            .replicas
            .get_mut(&scene.team)
            .unwrap()
            .keep_bodies(&[(heal, key)]);
        let reading = dave.read_timeline(&mut state).await.unwrap();
        dave.settle(&mut state, scene.team, Vec::new(), reading)
            .await
            .unwrap();
    }
    assert_eq!(principals(&dave, scene.project).await, after);
}

/// No side Erin meets serves the unit behind the named stub: each answers
/// `Missing` once, is not asked again while Erin runs, and the principal
/// stays out of force. Erin still writes in the project and seals to what
/// she counts there. A side that serves it ends the ask.
#[tokio::test]
async fn a_stub_no_side_serves_is_asked_once_of_each_and_counts_nothing() {
    use frasil_transport::roster::Serving;
    let scene = Scene::signed(Head::DeviceUnit, Signed::Earlier).await;
    let erin = device(5, &scene.clock).await;
    let head = erin_asks(&scene, &erin).await;
    for _ in 0..2 {
        for side in [&scene.alice, &scene.frank] {
            let sent = session(scene.team, &erin, side, Serving::Nothing, true).await;
            assert!(wants(&sent, head) <= 1);
        }
    }
    // Each side was asked once, and is asked no more.
    for side in [&scene.alice, &scene.frank] {
        let unserved = erin
            .read(&scene.team, |r| r.unserved_by(&side.device_id().0))
            .await
            .unwrap();
        assert!(unserved.contains(&head));
        let sent = session(scene.team, &erin, side, Serving::Nothing, true).await;
        assert_eq!(wants(&sent, head), 0);
    }
    assert!(asks(&erin, scene.team, head).await);
    assert_eq!(principals(&erin, scene.project).await, Vec::new());
    assert!(erin.may_write(&scene.project).await);
    write(&erin, scene.project, &scene.note, " erin").await;
    exchange(scene.project, &[&scene.alice, &erin]).await;
    assert_eq!(
        text(&scene.alice, scene.project, &scene.note).await,
        "start erin"
    );
    // A third member that holds it ends the ask.
    let gwen = device(9, &scene.clock).await;
    grant(
        &scene.alice,
        &gwen,
        scene.team,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    exchange(scene.team, &[&scene.alice, &gwen]).await;
    let sent = session(scene.team, &erin, &gwen, Serving::Everything, true).await;
    assert_eq!(wants(&sent, head), 1);
    assert!(!asks(&erin, scene.team, head).await);
    assert_eq!(
        principals(&erin, scene.project).await,
        principals(&scene.alice, scene.project).await
    );
}

/// A side that sends nothing back, as a side that does not answer the ask:
/// Erin is not held back, and asks again on a later session, which brings
/// the unit.
#[tokio::test]
async fn a_side_that_does_not_answer_leaves_the_newcomer_asking() {
    use frasil_transport::roster::Serving;
    let scene = Scene::signed(Head::DeviceUnit, Signed::Earlier).await;
    let erin = device(5, &scene.clock).await;
    let head = erin_asks(&scene, &erin).await;
    let sent = session(scene.team, &erin, &scene.alice, Serving::Everything, false).await;
    assert_eq!(sent.len(), 1, "Erin's opening alone: {sent:?}");
    assert!(asks(&erin, scene.team, head).await);
    assert!(erin.may_write(&scene.project).await);
    assert_eq!(principals(&erin, scene.project).await, Vec::new());
    let sent = session(scene.team, &erin, &scene.alice, Serving::Everything, true).await;
    assert_eq!(wants(&sent, head), 1);
    assert_eq!(
        principals(&erin, scene.project).await,
        principals(&scene.alice, scene.project).await
    );
}

/// Erin restarts while she asks: opened again she asks again, and the
/// principal is out of force until the unit arrives. What the unit showed
/// is not stored: after a later restart she asks once more.
#[tokio::test]
async fn a_newcomer_that_restarts_while_it_asks_asks_again() {
    use frasil_transport::roster::Serving;
    let scene = Scene::signed(Head::DeviceUnit, Signed::Earlier).await;
    let platform = Platform::memory().with_clock(scene.clock.clone() as Arc<dyn Clock>);
    let (erin, sealed) = device_on(&platform, 5, None).await;
    let head = erin_asks(&scene, &erin).await;
    erin.keep_reading().await.unwrap();
    drop(erin);
    let (erin, _) = device_on(&platform, 5, Some(&sealed)).await;
    assert_eq!(base_of(&erin, scene.team, head).await, (true, false));
    assert!(asks(&erin, scene.team, head).await);
    assert_eq!(principals(&erin, scene.project).await, Vec::new());
    let sent = session(scene.team, &erin, &scene.alice, Serving::Everything, true).await;
    assert_eq!(wants(&sent, head), 1);
    let at_alice = principals(&scene.alice, scene.project).await;
    assert_eq!(principals(&erin, scene.project).await, at_alice);
    erin.keep_reading().await.unwrap();
    drop(erin);
    let (erin, _) = device_on(&platform, 5, Some(&sealed)).await;
    assert!(asks(&erin, scene.team, head).await);
    assert_eq!(principals(&erin, scene.project).await, Vec::new());
    let sent = session(scene.team, &erin, &scene.frank, Serving::Everything, true).await;
    assert_eq!(wants(&sent, head), 1);
    assert_eq!(principals(&erin, scene.project).await, at_alice);
}

/// A grant signed earlier names the unit that was the team's head, which
/// Erin, admitted to the team "from now on" after it, holds only as a stub
/// of her base: the principal is in force as she sees it, and the stub
/// holds back no response. When Frank leaves the team, Erin knows the
/// removal cost the project Frank: she writes nothing there until the
/// project has rotated, and makes the rotation herself (keys.md, 3.10
/// Cascades, "The response" and "Before the cascade").
#[tokio::test]
async fn a_named_unit_held_as_a_stub_holds_back_no_response() {
    let scene = Scene::signed(Head::DeviceUnit, Signed::Earlier).await;
    let (project, team) = (scene.project, scene.team);
    let head = scene.unit_head().await.unwrap();
    let erin = device(5, &scene.clock).await;
    let admitting = grant(
        &scene.alice,
        &erin,
        team,
        Level::Write,
        HistoryMode::FromNowOn,
    )
    .await;
    let snapshot = scene
        .alice
        .newcomer_snapshot(&team, admitting)
        .await
        .unwrap();
    erin.follow(team).await;
    erin.adopt_snapshot(team, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    exchange(team, &[&scene.alice, &scene.frank, &erin]).await;
    let answer = scene.answer().await;
    let made = scene
        .alice
        .newcomer_snapshot(&project, answer)
        .await
        .unwrap();
    erin.follow(project).await;
    erin.adopt_snapshot(project, &made.signed, made.parts())
        .await
        .unwrap();
    for space in [project, team, project] {
        exchange(space, &[&scene.alice, &scene.frank, &erin]).await;
    }
    assert!(
        erin.read(&team, move |r| {
            let log = r.log().unwrap();
            !log.contains(head) && log.stub(head).is_some()
        })
        .await
        .unwrap(),
        "Erin holds the named unit as a stub"
    );
    assert_eq!(principals(&erin, project).await.len(), 1);
    scene
        .alice
        .remove(team, MemberRef::device(scene.frank.device_id()))
        .await
        .unwrap();
    exchange(team, &[&scene.alice, &erin]).await;
    exchange(project, &[&scene.alice, &erin]).await;
    let frank = scene.frank.device_id().0;
    for d in [&scene.alice, &erin] {
        let state = d.lock().await;
        assert!(!crate::maintenance::names_unjudged(
            state.replicas.get(&project).unwrap(),
            state.replicas.get(&team).unwrap(),
            &team,
        ));
        let owed = d.owed(&state, &project);
        assert!(
            owed.iter().any(|o| o.rotates && o.lost.contains(&frank)),
            "the removal cost the project Frank: {owed:?}"
        );
    }
    let edit = |d: &Engine| {
        let d = d.clone();
        let note = scene.note.clone();
        async move {
            d.edit_document(project, &note, |doc| {
                let body = doc.get_text("body");
                body.insert(body.len_unicode(), " more").unwrap();
            })
            .await
            .map(|_| ())
        }
    };
    assert!(matches!(edit(&erin).await, Err(crate::Error::RotationDue)));
    let mut rotated = false;
    for _ in 0..200 {
        rotated |= erin.maintain(project).await.unwrap().rotation.is_some();
        if rotated {
            break;
        }
        scene.clock.advance(1);
    }
    assert!(rotated, "Erin answers the removal in the project");
    edit(&erin).await.expect("Erin writes after the rotation");
    carry(&erin, &scene.frank, project).await;
    assert_eq!(
        text(&scene.frank, project, &scene.note).await,
        "start",
        "Frank reads nothing written since"
    );
}
