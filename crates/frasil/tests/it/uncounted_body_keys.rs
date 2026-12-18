//! Body keys of space events that no delivery reaches (roster.md, 3.9
//! Space events a replica cannot open, "Body keys of states no delivery
//! reaches"): a removal or a lowering is sealed under the state it makes,
//! and when a checkpoint leaves it late, or it is void, the key graph
//! counts that state for nothing, so a member admitted afterwards is never
//! handed it. A member that opened such an event publishes its body key
//! once, in a `frasil:body-keys` unit of the system stream: the newcomer
//! then opens it, takes the checkpoint into effect, reaches the verdicts
//! and the member list every other device reaches, and writes. Only devices
//! that hold the space's current state open the unit. A checkpoint whose
//! past holds such an event is held at the newcomer until then, not bad
//! (roster.md, 3.15.2, step 8).
#![cfg(feature = "adapter-loro")]

use frasil::CheckpointPolicy;
use frasil::advanced::platform::ManualClock;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::{EventId, kind};
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::collections::BTreeMap;
use std::sync::Arc;

const KEEP: CheckpointPolicy = CheckpointPolicy::MANUAL.forgetting(false);

async fn device(key: u8, clock: &Arc<ManualClock>, policy: CheckpointPolicy) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone());
    let (engine, _) = Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .unwrap();
    engine.set_checkpoint_policy(policy);
    engine
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &object).await.unwrap();
        }
    }
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    match device.document(&space, &doc.stream()).await {
        Ok(doc) => doc.get_text("body").to_string(),
        Err(_) => String::new(),
    }
}

/// An event's verdict at a device: `Valid`, a class name, or `none`.
async fn class_of(device: &Engine, space: EventId, id: EventId) -> String {
    device
        .read(&space, |r| match r.status(&id) {
            None => "none".to_owned(),
            Some(status) => status.class().map_or("Valid".to_owned(), |class| {
                frasil_base::errors::Class::name(class).to_owned()
            }),
        })
        .await
        .unwrap()
}

/// The verdict of every event a device holds of a space.
async fn verdicts(device: &Engine, space: EventId) -> BTreeMap<EventId, String> {
    let mut out = BTreeMap::new();
    for signed in device.events(&space).await {
        let id = frasil_events::decode(&signed).unwrap().id();
        out.insert(id, class_of(device, space, id).await);
    }
    out
}

async fn in_effect(device: &Engine, space: EventId) -> bool {
    device
        .checkpoint_status(&space)
        .await
        .unwrap()
        .in_effect
        .is_some()
}

/// What sort of change a checkpoint leaves late.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Late {
    /// Administrator 1 removes Bob; administrator 2 adds him back; 1 takes
    /// the return and removes him again. The checkpoint has seen the
    /// first removal only: the return and the second removal are late.
    ReturnAndRemoval,
    /// Administrator 1 lowers Bob to `read`, unseen by the checkpoint.
    Lowering,
    /// Administrator 1 removes Bob, unseen by the checkpoint.
    Removal,
}

/// Alice (0), administrators 1 and 2, Bob (3) and Dora (4) at `write`, in
/// the space under test; with `above`, it is a team that a space above
/// grants at `write`, where the document lives. One clock, moved by the
/// test alone.
struct Scene {
    d: Vec<Engine>,
    team: EventId,
    above: Option<EventId>,
    doc: Opening,
    clock: Arc<ManualClock>,
    /// The `frasil:body-keys` units each device's upkeep wrote, in order.
    published: std::cell::RefCell<Vec<(usize, EventId)>>,
}

const BOB: usize = 3;

async fn scene(above: bool, policy: CheckpointPolicy) -> Scene {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let mut d = Vec::new();
    for k in 0..5u8 {
        d.push(device(10 + k, &clock, policy).await);
    }
    let team = d[0].create_space().await.unwrap();
    for (i, dev) in d.iter().enumerate().skip(1) {
        let keys = dev.public_keys().clone();
        if i <= 2 {
            d[0].grant_administrator(team, keys, 10, HistoryMode::WithHistory, Via::Code)
                .await
                .unwrap();
        } else {
            d[0].grant_device(
                team,
                keys,
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        }
    }
    let doc = d[0].new_document().unwrap();
    let above = if above {
        let a = d[0].create_space().await.unwrap();
        d[0].grant_space(a, team, Level::Write).await.unwrap();
        Some(a)
    } else {
        None
    };
    d[0].edit_document(above.unwrap_or(team), &doc, |x| {
        x.get_text("body").insert(0, "start ").unwrap();
    })
    .await
    .unwrap();
    let s = Scene {
        d,
        team,
        above,
        doc,
        clock,
        published: std::cell::RefCell::new(Vec::new()),
    };
    s.exchange(&s.all()).await;
    s
}

impl Scene {
    fn all(&self) -> Vec<usize> {
        (0..self.d.len()).collect()
    }

    fn spaces(&self) -> Vec<EventId> {
        let mut v = vec![self.team];
        v.extend(self.above);
        v
    }

    /// The space the document lives in.
    fn home(&self) -> EventId {
        self.above.unwrap_or(self.team)
    }

    async fn exchange(&self, among: &[usize]) {
        for _ in 0..2 {
            for &a in among {
                for &b in among {
                    if a != b {
                        for space in self.spaces() {
                            carry(&self.d[a], &self.d[b], space).await;
                        }
                    }
                }
            }
        }
    }

    /// A driver's upkeep at each device of `by` in every space, as the
    /// client runs it: upkeep, then the body keys owed (`Engine::top_up`);
    /// then every device of `among` exchanges, and `step` seconds pass. A
    /// step below the rank delay's lets the writer first in rank order that
    /// holds the key publish before the next one is due.
    async fn upkeep(&self, by: &[usize], among: &[usize], rounds: usize, step: u64) {
        for _ in 0..rounds {
            for &i in by {
                for space in self.spaces() {
                    let _ = self.d[i].maintain(space).await;
                    if let Ok(units) = self.d[i].top_up(space).await {
                        let mut published = self.published.borrow_mut();
                        published.extend(units.into_iter().map(|u| (i, u)));
                    }
                }
            }
            self.exchange(among).await;
            self.clock.advance(step);
        }
    }

    /// Alice proposes a checkpoint of the team and the three
    /// administrators vote it into effect among themselves.
    async fn checkpoint(&self) {
        self.d[0].propose_checkpoint(self.team).await.unwrap();
        for _ in 0..3 {
            for a in 0..3 {
                for b in 0..3 {
                    if a != b {
                        carry(&self.d[a], &self.d[b], self.team).await;
                    }
                }
                let _ = self.d[a].acknowledge_checkpoint(self.team).await;
            }
        }
    }

    async fn level(&self, at: usize, who: &Engine) -> Option<Level> {
        let id = who.device_id();
        self.d[at]
            .read(&self.team, |r| r.level_of(&id))
            .await
            .unwrap()
    }

    /// The levels in the team, at device `at`, of every device of the
    /// scene.
    async fn member_list(&self, at: usize) -> Vec<Option<Level>> {
        let mut out = Vec::new();
        for who in &self.d {
            out.push(self.level(at, who).await);
        }
        out
    }

    /// The change `late` made unseen by a checkpoint that then takes effect
    /// at every device: returns the late rotation, as Alice holds it.
    async fn late_under_a_checkpoint(&self, late: Late) -> EventId {
        let changed = self.late_before_upkeep(late).await;
        let all = self.all();
        self.upkeep(&all, &all, 12, 1).await;
        assert!(in_effect(&self.d[0], self.team).await, "in effect at Alice");
        assert_eq!(
            class_of(&self.d[0], self.team, changed).await,
            "Late",
            "the change is late"
        );
        changed
    }

    /// The same, up to the point where every device holds the checkpoint
    /// and no upkeep has run since.
    async fn late_before_upkeep(&self, late: Late) -> EventId {
        let bob = MemberRef::device(self.d[BOB].device_id());
        let rest = [0, 1, 2, 4];
        let changed = match late {
            Late::ReturnAndRemoval => {
                self.d[1].remove(self.team, bob).await.unwrap();
                self.exchange(&rest).await;
                self.upkeep(&[0], &rest, 4, 10).await;
                self.d[2]
                    .grant_device(
                        self.team,
                        self.d[BOB].public_keys().clone(),
                        Level::Write,
                        HistoryMode::WithHistory,
                        Via::Code,
                    )
                    .await
                    .unwrap();
                carry(&self.d[2], &self.d[1], self.team).await;
                self.d[1].remove(self.team, bob).await.unwrap()
            }
            Late::Lowering => self.d[1]
                .set_level(self.team, bob, Level::Read)
                .await
                .unwrap(),
            Late::Removal => self.d[1].remove(self.team, bob).await.unwrap(),
        };
        self.checkpoint().await;
        for space in self.spaces() {
            carry(&self.d[2], &self.d[BOB], space).await;
        }
        for _ in 0..2 {
            self.exchange(&self.all()).await;
        }
        changed
    }

    /// Alice grants a newcomer `history`; it joins, and every device runs
    /// upkeep: returns its index.
    async fn newcomer(&mut self, history: HistoryMode, policy: CheckpointPolicy) -> usize {
        let newcomer = device(77, &self.clock, policy).await;
        let admitting = self.d[0]
            .grant_device(
                self.team,
                newcomer.public_keys().clone(),
                Level::Write,
                history,
                Via::Code,
            )
            .await
            .unwrap();
        if history == HistoryMode::FromNowOn {
            // Its snapshot, and the events that are not units.
            let snapshot = self.d[0]
                .newcomer_snapshot(&self.team, admitting)
                .await
                .unwrap();
            newcomer
                .adopt_snapshot(self.team, &snapshot.signed, snapshot.parts())
                .await
                .unwrap();
            let frame: Vec<Vec<u8>> = self.d[0]
                .events(&self.team)
                .await
                .into_iter()
                .filter(|signed| {
                    frasil_events::decode(signed).is_ok_and(|e| e.kind() != kind::UNIT)
                })
                .collect();
            newcomer.ingest(self.team, frame).await.unwrap();
        }
        self.d.push(newcomer);
        self.settle().await;
        self.d.len() - 1
    }

    /// Every device exchanges and runs upkeep, over half an hour.
    async fn settle(&self) {
        let all = self.all();
        for _ in 0..3 {
            self.exchange(&all).await;
        }
        self.upkeep(&all, &all, 12, 1).await;
        for _ in 0..3 {
            self.upkeep(&all, &all, 2, 10).await;
            self.clock.advance(600);
        }
    }

    /// The newcomer at `g` reaches what Alice reaches: the checkpoint in
    /// effect, every verdict of the team, the member list, its own
    /// `write`; what it writes is valid at Alice and both read the same.
    async fn agrees(&self, g: usize, what: &str) {
        let (alice, newcomer) = (&self.d[0], &self.d[g]);
        assert!(
            in_effect(newcomer, self.team).await,
            "{what}: the checkpoint is in effect at the newcomer; its verdicts {:?}",
            classes(&verdicts(newcomer, self.team).await)
        );
        assert_eq!(
            verdicts(newcomer, self.team).await,
            verdicts(alice, self.team).await,
            "{what}: every verdict of the team"
        );
        self.writes_and_lists(g, what).await;
    }

    /// The newcomer at `g` shows Alice's member list and its own `write`;
    /// what it writes is valid at Alice and both read the same.
    async fn writes_and_lists(&self, g: usize, what: &str) {
        let (alice, newcomer) = (&self.d[0], &self.d[g]);
        assert_eq!(
            self.member_list(g).await,
            self.member_list(0).await,
            "{what}: the member list"
        );
        assert_eq!(self.level(g, newcomer).await, Some(Level::Write), "{what}");
        let home = self.home();
        let unit = newcomer
            .edit_document(home, &self.doc, |x| {
                x.get_text("body").insert(0, "newcomer ").unwrap();
            })
            .await
            .unwrap_or_else(|e| panic!("{what}: the newcomer writes: {e}"));
        self.exchange(&self.all()).await;
        assert_eq!(class_of(alice, home, unit).await, "Valid", "{what}");
        assert_eq!(
            text(alice, home, &self.doc).await,
            text(newcomer, home, &self.doc).await,
            "{what}"
        );
        assert!(text(alice, home, &self.doc).await.starts_with("newcomer "));
    }

    /// The body-keys units written by upkeep so far.
    fn published(&self) -> Vec<(usize, EventId)> {
        self.published.borrow().clone()
    }
}

fn classes(map: &BTreeMap<EventId, String>) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for c in map.values() {
        *out.entry(c.clone()).or_insert(0) += 1;
    }
    out
}

/// The reduced scene: a removal, a return and a second removal, the last
/// two late under a team checkpoint. A newcomer granted afterwards "with
/// history" takes the checkpoint into effect and agrees with Alice; the
/// second removal's body key went out once, by one device.
#[tokio::test]
async fn a_newcomer_after_a_checkpoint_that_left_a_removal_late_agrees() {
    let mut s = scene(true, KEEP).await;
    let late = s.late_under_a_checkpoint(Late::ReturnAndRemoval).await;
    let g = s.newcomer(HistoryMode::WithHistory, KEEP).await;
    s.agrees(g, "late return and removal").await;
    assert_eq!(class_of(&s.d[g], s.team, late).await, "Late");
    let published = s.published();
    assert_eq!(published.len(), 1, "one unit, by one device: {published:?}");
}

/// A late lowering, which also changes the key.
#[tokio::test]
async fn a_newcomer_after_a_checkpoint_that_left_a_lowering_late_agrees() {
    let mut s = scene(true, KEEP).await;
    s.late_under_a_checkpoint(Late::Lowering).await;
    let g = s.newcomer(HistoryMode::WithHistory, KEEP).await;
    s.agrees(g, "late lowering").await;
    assert_eq!(s.published().len(), 1, "{:?}", s.published());
}

/// An ordinary space, granted to no other, with the reduced scene and with
/// one late removal alone.
#[tokio::test]
async fn a_newcomer_to_an_ordinary_space_agrees() {
    for late in [Late::ReturnAndRemoval, Late::Removal] {
        let mut s = scene(false, KEEP).await;
        s.late_under_a_checkpoint(late).await;
        let g = s.newcomer(HistoryMode::WithHistory, KEEP).await;
        s.agrees(g, &format!("ordinary space, {late:?}")).await;
        assert_eq!(s.published().len(), 1, "{late:?}: {:?}", s.published());
    }
}

/// A writer's `frasil:body-keys` unit that names the late removal with a
/// key that is not its own carries nothing (keys.md, "Body keys"): the
/// event stays owed, a writer that opened it hands the real key, and the
/// newcomer agrees.
#[tokio::test]
async fn a_unit_with_a_wrong_key_does_not_count_as_carried() {
    let mut s = scene(false, KEEP).await;
    let changed = s.late_before_upkeep(Late::Removal).await;
    let content = frasil_units::own::body_keys_content(&[(changed, [7u8; 32])]);
    let wrong = s.d[4]
        .write_system(s.team, frasil_units::types::BODY_KEYS, content)
        .await
        .unwrap();
    s.exchange(&s.all()).await;
    assert_eq!(class_of(&s.d[0], s.team, wrong).await, "Valid");
    let g = s.newcomer(HistoryMode::WithHistory, KEEP).await;
    s.agrees(g, "a wrong key first").await;
    assert_eq!(s.published().len(), 1, "{:?}", s.published());
}

/// A newcomer admitted "from now on" starts from a snapshot that carries
/// the body key of every space event its sender opened, the late removal's
/// too, so it never depended on the unit: it holds nothing unjudged, the
/// removal is late there as well, and it writes.
#[tokio::test]
async fn a_newcomer_from_now_on_agrees() {
    let mut s = scene(false, KEEP).await;
    let late = s.late_under_a_checkpoint(Late::ReturnAndRemoval).await;
    let g = s.newcomer(HistoryMode::FromNowOn, KEEP).await;
    assert!(in_effect(&s.d[g], s.team).await);
    // Such a newcomer judges the events of the checkpoint's past from its
    // snapshot, not as Alice does, with or without a late event.
    let held = verdicts(&s.d[g], s.team).await;
    assert!(
        held.values().all(|c| c == "Valid" || c == "Late"),
        "{:?}",
        classes(&held)
    );
    assert_eq!(class_of(&s.d[g], s.team, late).await, "Late");
    s.writes_and_lists(g, "from now on").await;
}

/// A new device of a member that is a person granted "with history": the
/// person's device list admits it after the checkpoint, and it agrees.
#[tokio::test]
async fn a_members_new_device_agrees() {
    let mut s = scene(false, KEEP).await;
    // Dora (4) leaves as a device and returns as a person.
    let dora = &s.d[4];
    let person = dora.make_person(&[14; 32]).await.unwrap().person;
    s.d[0]
        .receive_list(dora.list_events(&person).await)
        .await
        .unwrap();
    s.d[0]
        .grant_person(
            s.team,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    s.d[0].publish_list(s.team, &person).await.unwrap();
    s.d[0]
        .remove(s.team, MemberRef::device(dora.device_id()))
        .await
        .unwrap();
    s.exchange(&s.all()).await;
    assert_eq!(s.level(0, &s.d[4]).await, Some(Level::Write));
    s.late_under_a_checkpoint(Late::ReturnAndRemoval).await;
    // Dora's phone joins her list.
    let phone = device(78, &s.clock, KEEP).await;
    let (keys, proof) = phone.list_keys(&person, &s.d[4].device_id());
    s.d[4].add_device(keys, proof).await.unwrap();
    phone
        .adopt_person(person, s.d[4].list_events(&person).await, &[78; 32])
        .await
        .unwrap();
    s.d.push(phone);
    s.settle().await;
    let g = s.d.len() - 1;
    s.agrees(g, "a member's new device").await;
    assert_eq!(s.published().len(), 1, "{:?}", s.published());
}

/// The removed member, who holds no state after the checkpoint, does not
/// open the unit that hands the late removal's body key; the members do.
#[tokio::test]
async fn the_removed_member_cannot_open_the_published_key() {
    let s = scene(true, KEEP).await;
    s.late_under_a_checkpoint(Late::ReturnAndRemoval).await;
    let published = s.published();
    let [(_, unit)] = published[..] else {
        panic!("one unit: {published:?}");
    };
    assert_eq!(s.level(0, &s.d[BOB]).await, None, "Bob is out");
    // The unit is sealed under a state Bob holds no rotation key of.
    let signed = s.d[0]
        .events(&s.team)
        .await
        .into_iter()
        .find(|signed| frasil_events::decode(signed).is_ok_and(|e| e.id() == unit))
        .expect("the unit at Alice");
    let event = frasil_events::decode(&signed).unwrap();
    let frasil_units::body::KeyReference::Set(state) = frasil_units::unit::Unit::from_event(event)
        .unwrap()
        .body
        .reference
    else {
        panic!("a plain key reference");
    };
    let held = s.d[BOB]
        .read(&s.team, |r| {
            state.ids().iter().filter(|id| r.secrets_held(id)).count()
        })
        .await
        .unwrap();
    assert_eq!(held, 0, "Bob holds no rotation of the unit's state");
    assert_ne!(class_of(&s.d[BOB], s.team, unit).await, "Valid");
    for i in [0, 1, 2, 4] {
        assert_eq!(class_of(&s.d[i], s.team, unit).await, "Valid", "{i}");
    }
}

/// Every device forgets what came before the checkpoint once it is in
/// effect: the late removal is no part of that past, and its key is
/// handed all the same; the newcomer forgets as well.
#[tokio::test]
async fn devices_that_forget_still_hand_the_key() {
    let forgetting = CheckpointPolicy::MANUAL;
    let mut s = scene(true, forgetting).await;
    s.late_under_a_checkpoint(Late::ReturnAndRemoval).await;
    for i in s.all() {
        s.d[i].forget_before_checkpoint(s.team).await.unwrap();
    }
    let g = s.newcomer(HistoryMode::WithHistory, forgetting).await;
    s.d[g].forget_before_checkpoint(s.team).await.unwrap();
    s.settle().await;
    s.agrees(g, "forgetting").await;
    assert_eq!(s.published().len(), 1, "{:?}", s.published());
}

/// A second checkpoint after the first: the late removal stays owed to
/// newcomers, and a newcomer after both agrees.
#[tokio::test]
async fn a_newcomer_after_a_second_checkpoint_agrees() {
    let mut s = scene(true, KEEP).await;
    s.late_under_a_checkpoint(Late::ReturnAndRemoval).await;
    s.checkpoint().await;
    s.settle().await;
    let g = s.newcomer(HistoryMode::WithHistory, KEEP).await;
    s.agrees(g, "second checkpoint").await;
    assert_eq!(s.published().len(), 1, "{:?}", s.published());
}

/// A rotation that is void in the checkpoint's own past: administrator 2
/// removes Bob while Alice removes administrator 2, unseen by each other,
/// so the removal of Bob is void; Alice grants a device after it and
/// proposes a checkpoint. A newcomer granted before any body key goes out
/// cannot open the void removal and holds the checkpoint, never reporting
/// it bad; once the key arrives, it takes it into effect and agrees.
#[tokio::test]
async fn a_void_removal_in_the_checkpoint_past() {
    let mut s = scene(false, KEEP).await;
    let bob = MemberRef::device(s.d[BOB].device_id());
    let second = MemberRef::device(s.d[2].device_id());
    s.d[0].remove(s.team, second).await.unwrap();
    let void = s.d[2].remove(s.team, bob).await.unwrap();
    for _ in 0..2 {
        s.exchange(&s.all()).await;
    }
    assert_eq!(class_of(&s.d[0], s.team, void).await, "RemovedConcurrently");
    let extra = device(99, &s.clock, KEEP).await;
    s.d[0]
        .grant_device(
            s.team,
            extra.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    s.d[0].propose_checkpoint(s.team).await.unwrap();
    for _ in 0..3 {
        for (a, b) in [(0, 1), (1, 0)] {
            carry(&s.d[a], &s.d[b], s.team).await;
            let _ = s.d[b].acknowledge_checkpoint(s.team).await;
        }
    }
    let newcomer = device(77, &s.clock, KEEP).await;
    s.d[0]
        .grant_device(
            s.team,
            newcomer.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    s.d.push(newcomer);
    let g = s.d.len() - 1;
    for _ in 0..2 {
        s.exchange(&s.all()).await;
    }
    assert!(in_effect(&s.d[0], s.team).await);
    let status = s.d[g].checkpoint_status(&s.team).await.unwrap();
    assert_eq!(
        (status.bad.len(), status.in_effect.is_some()),
        (0, false),
        "before the key: held, not bad; {:?}",
        classes(&verdicts(&s.d[g], s.team).await)
    );
    s.settle().await;
    assert_eq!(
        s.d[g].checkpoint_status(&s.team).await.unwrap().bad.len(),
        0
    );
    assert_eq!(class_of(&s.d[g], s.team, void).await, "RemovedConcurrently");
    s.agrees(g, "void removal").await;
}
