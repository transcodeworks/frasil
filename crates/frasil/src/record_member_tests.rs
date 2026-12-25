//! What a member of a checkpoint's record is owed of the states before the
//! checkpoint (keys.md, 3.17 Keys after a checkpoint, "States before the
//! checkpoint", "Delivering states before the checkpoint").
//!
//! Such a member is entitled to the states before the checkpoint that its
//! past entitled it to, the past read stretch by stretch as the view that
//! judges each: for good when it was in the roster of a state's place or a
//! "with history" grant of it follows the state, and only while its entry
//! in the record is in force when what gave it the state was a "with
//! history" grant concurrent with the state's rotation. A replica that
//! holds that past hands each device of the member the states it is
//! entitled to and derives neither from the view nor from the stretches'
//! own deliveries, each delivery counted for the devices it was made for.
//! A device its person added after the checkpoint so gets what the same
//! history gives with no checkpoint. One case gets less, on the safe side:
//! a member removed before the checkpoint and admitted again "from now
//! on" after it is not in the record, and is entitled to no state before
//! it until a later checkpoint's record holds it. A replica that forgot
//! the past counts a member of the record as entitled to none of them, so
//! where every device forgot, none is delivered.
//!
//! Every device of a scene takes every event of the space, also when it is
//! not or no longer a member: what it holds is then exactly what was
//! wrapped for it or linked under a state it holds.
//!
//! Names: Alice administers the space. Frank is a member "with history"
//! from the start. The person starts with a laptop and adds a phone. Each
//! of `dev0`, `dev1` and `dev2` is a device member of its own.

use crate::advanced::{Acknowledger, AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use HistoryMode::{FromNowOn as Fno, WithHistory as With};

/// A device that can be opened again.
struct Device {
    engine: Engine,
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

impl Device {
    async fn new(key: u8, clock: &Arc<ManualClock>) -> Self {
        let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
        let (engine, sealed) = Engine::create(
            platform.clone(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("a device");
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        Self {
            engine,
            platform,
            sealed: sealed.to_vec(),
            key,
        }
    }

    async fn reopen(&mut self) {
        let engine = Engine::open(
            self.platform.clone(),
            &self.sealed,
            &[self.key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("opened again");
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        self.engine = engine;
    }
}

async fn write(device: &Engine, space: EventId, doc: &Opening, words: &str) {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), words).unwrap();
        })
        .await
        .expect("an edit");
}

/// The document's text as `device` reads it, or `None`.
async fn text(device: &Engine, space: EventId, doc: &Opening) -> Option<String> {
    device
        .document(&space, &doc.stream())
        .await
        .ok()
        .map(|d| d.get_text("body").to_string())
}

/// `to` takes every event and object of `space` that `from` holds.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let _ = to.ingest(space, from.events(&space).await).await;
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &stored).await;
        }
    }
}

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

/// A checkpoint of Alice's takes effect, every member acknowledging it.
async fn checkpoint(space: EventId, alice: &Engine, others: &[&Engine], all: &[&Engine]) {
    exchange(space, all).await;
    alice.propose_checkpoint(space).await.expect("a checkpoint");
    let _ = alice.acknowledge_checkpoint(space).await;
    exchange(space, all).await;
    for other in others {
        let _ = other.acknowledge_checkpoint(space).await;
    }
    exchange(space, all).await;
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert!(status.in_effect.is_some(), "the checkpoint is in effect");
}

/// The device forgets what came before the checkpoint in effect.
async fn forget(device: &Engine, space: EventId) {
    let pending = device.outbox(&space).await;
    let _ = device
        .acknowledge(space, Acknowledger::Peer([1; 32]), &pending)
        .await;
    device
        .forget_before_checkpoint(space)
        .await
        .expect("forgot");
}

/// Rounds of upkeep by `members`, three passes each, until a round writes
/// no event: the rounds it took, at most `limit`.
async fn upkeep(
    clock: &ManualClock,
    space: EventId,
    members: &[&Engine],
    all: &[&Engine],
    limit: usize,
) -> usize {
    let mut events = members[0].events(&space).await.len();
    for round in 1..=limit {
        for _ in 0..3 {
            clock.advance(120);
            for member in members {
                let _ = member.top_up(space).await;
                let _ = member.maintain(space).await;
            }
            exchange(space, all).await;
        }
        let now = members[0].events(&space).await.len();
        if now == events {
            return round;
        }
        events = now;
    }
    limit + 1
}

/// The smallest scene: a person admitted "with history" on a laptop, a
/// device admitted "from now on", a checkpoint, then the person adds a
/// phone. The person is a member of the checkpoint's record, and its past
/// entitled it to every state, the genesis among them, which the break cut
/// off from the current state. The phone reads what the laptop and Alice
/// read, after upkeep and after it opened again.
#[tokio::test]
async fn a_persons_new_device_after_a_checkpoint_reads_what_an_older_member_reads() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = Device::new(1, &clock).await;
    let laptop = Device::new(5, &clock).await;
    let mut phone = Device::new(6, &clock).await;
    let other = Device::new(30, &clock).await;
    let (a, l, o) = (&alice.engine, &laptop.engine, &other.engine);
    let person = l.make_person(&[50; 32]).await.unwrap().person;
    let space = a.create_space().await.unwrap();
    let note = a.new_document().unwrap();
    write(a, space, &note, "w").await;
    a.receive_list(l.list_events(&person).await).await.unwrap();
    a.grant_person(space, person, Level::Write, With, Via::Code)
        .await
        .unwrap();
    exchange(space, &[a, l]).await;
    write(a, space, &note, " w").await;
    a.grant_device(space, o.public_keys().clone(), Level::Write, Fno, Via::Code)
        .await
        .unwrap();
    write(a, space, &note, " w").await;
    checkpoint(space, a, &[l, o], &[a, l, o]).await;
    write(a, space, &note, " end").await;
    let p = &phone.engine;
    let (keys, proof) = p.list_keys(&person, &l.device_id());
    l.add_device(keys, proof).await.unwrap();
    p.adopt_person(person, l.list_events(&person).await, &[6; 32])
        .await
        .unwrap();
    a.receive_list(l.list_events(&person).await).await.unwrap();
    let all = [a, l, o, p];
    let rounds = upkeep(&clock, space, &[a, l, p], &all, 6).await;
    assert!(rounds <= 6, "upkeep ends quiet");
    let alices = text(a, space, &note).await;
    assert_eq!(alices.as_deref(), Some("w w w end"));
    assert_eq!(text(l, space, &note).await, alices, "the laptop");
    assert!(
        p.read(&space, |r| r.secrets_held(&space)).await.unwrap(),
        "the phone holds the genesis"
    );
    assert_eq!(text(p, space, &note).await, alices, "the phone");
    phone.reopen().await;
    assert_eq!(
        text(&phone.engine, space, &note).await,
        alices,
        "the phone, opened again"
    );
}

/// A step of a scene. `usize` names `dev0`, `dev1` or `dev2`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    /// Alice writes a word.
    Write,
    /// Alice admits a device member.
    Admit(usize, HistoryMode),
    /// Alice removes it.
    Remove(usize),
    /// Alice admits the person, on the laptop.
    Person(HistoryMode),
    /// Alice removes the person.
    RemovePerson,
    /// The person adds the phone.
    Phone,
    /// Alice admits a device member "from now on" while Frank, an
    /// administrator, admits the person "with history", neither having
    /// seen the other's: the break's state is concurrent with the person's
    /// grant.
    Concurrent(usize),
    /// A checkpoint of Alice's takes effect. Left out of the run without
    /// checkpoints.
    Checkpoint,
    /// The members run upkeep until it writes no event.
    Upkeep,
}

use Step::{Admit, Checkpoint, Concurrent, Person, Phone, Remove, RemovePerson, Upkeep, Write};

/// The steps whose rotations a device holds the content key of: each
/// rotation is named by the step at which it first shows in the current
/// state, the genesis by -1. A checkpoint's own rotation is not named.
type Held = BTreeSet<i32>;

/// What a run shows.
struct Run {
    /// By device, the rotations it holds ([`Held`]).
    held: BTreeMap<&'static str, Held>,
    /// By device, what it reads of the document.
    texts: BTreeMap<&'static str, Option<String>>,
    /// What the phone reads after it opened again.
    phone_reopened: Option<String>,
    /// The events upkeep wrote after one more checkpoint took effect,
    /// when the run took one.
    after_another: Option<usize>,
}

/// Runs the steps, with Frank a member "with history" from the start, then
/// Alice writes and upkeep runs until it writes no event. The checkpoints
/// are taken with `checkpoints` only. With `another`, one more checkpoint
/// takes effect at the end, and upkeep runs again.
async fn run(steps: &[Step], checkpoints: bool, another: bool) -> Run {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = Device::new(1, &clock).await;
    let frank = Device::new(7, &clock).await;
    let laptop = Device::new(5, &clock).await;
    let mut phone = Device::new(6, &clock).await;
    let others = [
        Device::new(30, &clock).await,
        Device::new(31, &clock).await,
        Device::new(32, &clock).await,
    ];
    let (a, f, l, p) = (&alice.engine, &frank.engine, &laptop.engine, &phone.engine);
    let person = l.make_person(&[50; 32]).await.unwrap().person;
    let space = a.create_space().await.unwrap();
    let note = a.new_document().unwrap();
    write(a, space, &note, "w").await;
    if steps.iter().any(|s| matches!(s, Concurrent(_))) {
        a.grant_administrator(space, f.public_keys().clone(), 10, With, Via::Code)
            .await
            .unwrap();
    } else {
        a.grant_device(
            space,
            f.public_keys().clone(),
            Level::Write,
            With,
            Via::Code,
        )
        .await
        .unwrap();
    }
    a.receive_list(l.list_events(&person).await).await.unwrap();
    f.receive_list(l.list_events(&person).await).await.unwrap();
    let all: Vec<&Engine> = [a, f, l, p]
        .into_iter()
        .chain(others.iter().map(|d| &d.engine))
        .collect();
    // The members in now, which acknowledge checkpoints and keep up.
    let mut members: Vec<&Engine> = vec![a, f];
    let mut label: BTreeMap<EventId, i32> = BTreeMap::from([(space, -1)]);
    let mut unlabelled: BTreeSet<EventId> = BTreeSet::new();
    for (i, step) in steps.iter().enumerate() {
        match *step {
            Write => write(a, space, &note, " w").await,
            Admit(n, history) => {
                let o = &others[n].engine;
                a.grant_device(
                    space,
                    o.public_keys().clone(),
                    Level::Write,
                    history,
                    Via::Code,
                )
                .await
                .unwrap();
                members.push(o);
            }
            Remove(n) => {
                let o = &others[n].engine;
                a.remove(space, MemberRef::device(o.device_id()))
                    .await
                    .unwrap();
                members.retain(|m| !std::ptr::eq(*m, o));
            }
            Person(history) => {
                a.grant_person(space, person, Level::Write, history, Via::Code)
                    .await
                    .unwrap();
                members.push(l);
            }
            RemovePerson => {
                a.remove(space, MemberRef::person(person)).await.unwrap();
                members.retain(|m| !std::ptr::eq(*m, l) && !std::ptr::eq(*m, p));
            }
            Phone => {
                let (keys, proof) = p.list_keys(&person, &l.device_id());
                l.add_device(keys, proof).await.unwrap();
                p.adopt_person(person, l.list_events(&person).await, &[6; 32])
                    .await
                    .unwrap();
                a.receive_list(l.list_events(&person).await).await.unwrap();
                f.receive_list(l.list_events(&person).await).await.unwrap();
                if members.iter().any(|m| std::ptr::eq(*m, l)) {
                    members.push(p);
                }
            }
            Concurrent(n) => {
                let o = &others[n].engine;
                a.grant_device(space, o.public_keys().clone(), Level::Write, Fno, Via::Code)
                    .await
                    .unwrap();
                f.grant_person(space, person, Level::Write, With, Via::Code)
                    .await
                    .unwrap();
                members.extend([o, l]);
            }
            Checkpoint if checkpoints => checkpoint(space, a, &members[1..], &all).await,
            Checkpoint => {}
            Upkeep => {
                let rounds = upkeep(&clock, space, &members, &all, 6).await;
                assert!(rounds <= 6, "upkeep ends quiet");
            }
        }
        exchange(space, &all).await;
        let current = a.read(&space, |r| r.current().cloned()).await.unwrap();
        for id in current.iter().flat_map(|state| state.ids().iter().copied()) {
            if *step == Checkpoint {
                unlabelled.insert(id);
            } else if !unlabelled.contains(&id) {
                label.entry(id).or_insert(i as i32);
            }
        }
    }
    write(a, space, &note, " end").await;
    exchange(space, &all).await;
    let rounds = upkeep(&clock, space, &members, &all, 6).await;
    assert!(rounds <= 6, "upkeep ends quiet");
    let mut held = BTreeMap::new();
    let mut texts = BTreeMap::new();
    let named = [("frank", f), ("laptop", l), ("phone", p)]
        .into_iter()
        .chain(
            ["dev0", "dev1", "dev2"]
                .into_iter()
                .zip(all[4..].iter().copied()),
        );
    for (name, engine) in named {
        let holds: Held = engine
            .read(&space, |r| {
                label
                    .iter()
                    .filter(|(id, _)| r.secrets_held(id))
                    .map(|(_, step)| *step)
                    .collect()
            })
            .await
            .unwrap_or_default();
        held.insert(name, holds);
        texts.insert(name, text(engine, space, &note).await);
    }
    let after_another = if another {
        checkpoint(space, a, &members[1..], &all).await;
        let before = a.events(&space).await.len();
        let rounds = upkeep(&clock, space, &members, &all, 6).await;
        assert!(rounds <= 6, "upkeep ends quiet");
        Some(a.events(&space).await.len() - before)
    } else {
        None
    };
    drop(all);
    drop(members);
    phone.reopen().await;
    let phone_reopened = text(&phone.engine, space, &note).await;
    Run {
        held,
        texts,
        phone_reopened,
        after_another,
    }
}

/// Runs `steps` with their checkpoints and without them, and asserts that
/// each device named in `expected` holds exactly those rotations with the
/// checkpoints, and the phone reads the same after it opened again. With
/// `same`, every device holds and reads the same in both runs. Returns the
/// run without checkpoints.
async fn scene(steps: &[Step], expected: &[(&str, &[i32])], same: bool) -> Run {
    let with = run(steps, true, false).await;
    let without = run(steps, false, false).await;
    for (device, rotations) in expected {
        let rotations: Held = rotations.iter().copied().collect();
        assert_eq!(with.held[device], rotations, "{device}, with checkpoints");
    }
    assert_eq!(
        with.phone_reopened, with.texts["phone"],
        "the phone reopened"
    );
    if same {
        assert_eq!(with.held, without.held, "a checkpoint changes what is held");
        assert_eq!(
            with.texts, without.texts,
            "a checkpoint changes what is read"
        );
    }
    without
}

/// A device admitted "from now on", then a later break, then a checkpoint:
/// the device holds nothing from before its admission, the later one
/// nothing from before its own.
#[tokio::test]
async fn a_device_admitted_from_now_on_is_handed_nothing_earlier() {
    scene(
        &[
            Write,
            Admit(0, Fno),
            Write,
            Admit(1, Fno),
            Write,
            Checkpoint,
            Write,
        ],
        &[("frank", &[-1, 1, 3]), ("dev0", &[1, 3]), ("dev1", &[3])],
        true,
    )
    .await;
}

/// A person admitted "from now on", a later break, a checkpoint, then the
/// phone: the phone holds what the laptop holds, the states from the
/// admission on, and nothing earlier.
#[tokio::test]
async fn a_new_device_of_a_member_admitted_from_now_on_is_handed_nothing_earlier() {
    scene(
        &[
            Write,
            Person(Fno),
            Write,
            Admit(1, Fno),
            Write,
            Checkpoint,
            Write,
            Phone,
        ],
        &[
            ("frank", &[-1, 1, 3]),
            ("laptop", &[1, 3]),
            ("phone", &[1, 3]),
            ("dev1", &[3]),
        ],
        true,
    )
    .await;
}

/// A person admitted "with history", a break, a checkpoint, then the
/// phone: the phone holds every state, the device of the break nothing
/// earlier.
#[tokio::test]
async fn a_new_device_of_a_member_with_history_is_handed_every_state() {
    let without = scene(
        &[
            Write,
            Person(With),
            Write,
            Admit(1, Fno),
            Write,
            Checkpoint,
            Write,
            Phone,
        ],
        &[
            ("frank", &[-1, 3]),
            ("laptop", &[-1, 3]),
            ("phone", &[-1, 3]),
            ("dev1", &[3]),
        ],
        true,
    )
    .await;
    assert_eq!(without.texts["phone"].as_deref(), Some("w w w w w end"));
}

/// A chain of two checkpoints, a break in each stretch: the phone holds
/// every state, each device of a break nothing before its admission.
#[tokio::test]
async fn under_two_checkpoints_a_new_device_is_handed_every_state() {
    let without = scene(
        &[
            Write,
            Person(With),
            Write,
            Admit(1, Fno),
            Write,
            Checkpoint,
            Write,
            Admit(2, Fno),
            Write,
            Checkpoint,
            Write,
            Phone,
        ],
        &[
            ("frank", &[-1, 3, 7]),
            ("laptop", &[-1, 3, 7]),
            ("phone", &[-1, 3, 7]),
            ("dev1", &[3, 7]),
            ("dev2", &[7]),
        ],
        true,
    )
    .await;
    assert_eq!(without.texts["phone"].as_deref(), Some("w w w w w w w end"));
}

/// A person removed and admitted again "from now on", all before the
/// checkpoint: neither of its devices holds a state of the time it was
/// out, the removal's and the break's while out.
#[tokio::test]
async fn a_new_device_of_a_member_admitted_again_is_handed_nothing_from_its_time_out() {
    scene(
        &[
            Write,
            Person(With),
            Write,
            RemovePerson,
            Write,
            Admit(1, Fno),
            Write,
            Person(Fno),
            Write,
            Checkpoint,
            Write,
            Phone,
        ],
        &[
            ("frank", &[-1, 3, 5, 7]),
            ("laptop", &[-1, 7]),
            ("phone", &[-1, 7]),
            ("dev1", &[5, 7]),
        ],
        true,
    )
    .await;
}

/// The same for a device member, removed and admitted again "from now
/// on" before the checkpoint.
#[tokio::test]
async fn a_device_admitted_again_is_handed_nothing_from_its_time_out() {
    scene(
        &[
            Write,
            Admit(0, With),
            Write,
            Remove(0),
            Write,
            Admit(1, Fno),
            Write,
            Admit(0, Fno),
            Write,
            Checkpoint,
            Write,
        ],
        &[
            ("frank", &[-1, 3, 5, 7]),
            ("dev0", &[-1, 7]),
            ("dev1", &[5, 7]),
        ],
        true,
    )
    .await;
}

/// A person removed after the checkpoint and admitted again "from now on":
/// the record holds it, but its entry is no longer in force. The phone
/// holds what the laptop holds, and neither the state of the time out.
#[tokio::test]
async fn a_member_removed_after_the_checkpoint_is_handed_nothing_from_its_time_out() {
    scene(
        &[
            Write,
            Person(With),
            Write,
            Admit(1, Fno),
            Write,
            Checkpoint,
            Write,
            RemovePerson,
            Write,
            Person(Fno),
            Write,
            Phone,
        ],
        &[
            ("frank", &[-1, 3, 7, 9]),
            ("laptop", &[-1, 3, 9]),
            ("phone", &[-1, 3, 9]),
            ("dev1", &[3, 7, 9]),
        ],
        true,
    )
    .await;
}

/// A person removed before the checkpoint and never admitted again: the
/// phone it adds holds nothing.
#[tokio::test]
async fn a_new_device_of_a_member_removed_before_the_checkpoint_is_handed_nothing() {
    scene(
        &[
            Write,
            Person(With),
            Write,
            Admit(1, Fno),
            Write,
            RemovePerson,
            Write,
            Checkpoint,
            Write,
            Phone,
        ],
        &[
            ("frank", &[-1, 3, 5]),
            ("laptop", &[-1, 3]),
            ("phone", &[]),
            ("dev1", &[3, 5]),
        ],
        true,
    )
    .await;
}

/// A person removed before the checkpoint and admitted again "from now on"
/// after it is no member of the record: its new phone holds only the state
/// from its admission on. With no checkpoint, the phone also holds the
/// states of the person's first time in. The laptop keeps what it had.
#[tokio::test]
async fn a_member_the_record_does_not_hold_is_handed_less_than_with_no_checkpoint() {
    let without = scene(
        &[
            Write,
            Person(With),
            Write,
            Admit(1, Fno),
            Write,
            RemovePerson,
            Write,
            Checkpoint,
            Write,
            Person(Fno),
            Write,
            Phone,
        ],
        &[
            ("frank", &[-1, 3, 5, 9]),
            ("laptop", &[-1, 3, 9]),
            ("phone", &[9]),
            ("dev1", &[3, 5, 9]),
        ],
        false,
    )
    .await;
    assert_eq!(
        without.held["phone"],
        Held::from([-1, 3, 9]),
        "with no checkpoint"
    );
    assert_eq!(
        without.held["laptop"],
        Held::from([-1, 3, 9]),
        "with no checkpoint"
    );
}

/// The same person once one more checkpoint took effect: the record of
/// that checkpoint holds it, and the stretch of its first time in is part
/// of its past, so its new phone holds the states of that time too, as
/// with no checkpoint, and none of its time out.
#[tokio::test]
async fn a_member_a_later_record_holds_is_handed_the_states_of_its_first_time_in() {
    scene(
        &[
            Write,
            Person(With),
            Write,
            Admit(1, Fno),
            Write,
            RemovePerson,
            Write,
            Checkpoint,
            Write,
            Person(Fno),
            Write,
            Checkpoint,
            Write,
            Phone,
        ],
        &[
            ("frank", &[-1, 3, 5, 9]),
            ("laptop", &[-1, 3, 9]),
            ("phone", &[-1, 3, 9]),
            ("dev1", &[3, 5, 9]),
        ],
        true,
    )
    .await;
}

/// A state that only a "with history" grant concurrent with its rotation
/// entitled the person to, cut off by a later break: the person is
/// entitled to it while that grant is in force, and across a checkpoint,
/// while its entry in the record is. The phone it adds while in holds it,
/// under one checkpoint or two.
#[tokio::test]
async fn a_state_concurrent_with_a_grant_is_handed_while_the_entry_is_in_force() {
    for steps in [
        &[
            Write,
            Concurrent(0),
            Write,
            Admit(1, Fno),
            Write,
            Checkpoint,
            Write,
            Phone,
        ][..],
        &[
            Write,
            Concurrent(0),
            Write,
            Admit(1, Fno),
            Write,
            Checkpoint,
            Write,
            Checkpoint,
            Write,
            Phone,
        ],
    ] {
        scene(
            steps,
            &[
                ("frank", &[-1, 1, 3]),
                ("laptop", &[-1, 1, 3]),
                ("phone", &[-1, 1, 3]),
                ("dev0", &[1, 3]),
                ("dev1", &[3]),
            ],
            true,
        )
        .await;
    }
}

/// The same state, once the person's entry is no longer in force: removed
/// after the checkpoint and admitted again "from now on", its new phone
/// holds the states the person is entitled to for good and not that one,
/// as with no checkpoint. The laptop, handed it by upkeep while in, keeps
/// it.
#[tokio::test]
async fn a_state_concurrent_with_a_grant_is_not_handed_once_the_entry_is_out_of_force() {
    scene(
        &[
            Write,
            Concurrent(0),
            Write,
            Admit(1, Fno),
            Write,
            Upkeep,
            Checkpoint,
            Write,
            RemovePerson,
            Write,
            Person(Fno),
            Write,
            Phone,
        ],
        &[
            ("frank", &[-1, 1, 3, 8, 10]),
            ("laptop", &[-1, 1, 3, 10]),
            ("phone", &[-1, 3, 10]),
            ("dev0", &[1, 3, 8, 10]),
            ("dev1", &[3, 8, 10]),
        ],
        true,
    )
    .await;
}

/// The same state, where the person was out and admitted again "from now
/// on" in a stretch before the last checkpoint: the record of that
/// checkpoint holds the person and its entry there is in force, but the
/// person did not stay in through the stretch before it, so the phone it
/// adds holds the states it is entitled to for good and not that one, as
/// with no checkpoint.
#[tokio::test]
async fn a_state_concurrent_with_a_grant_is_not_handed_to_a_member_out_in_a_later_stretch() {
    scene(
        &[
            Write,
            Concurrent(0),
            Write,
            Admit(1, Fno),
            Write,
            Upkeep,
            Checkpoint,
            Write,
            RemovePerson,
            Write,
            Person(Fno),
            Write,
            Checkpoint,
            Write,
            Phone,
        ],
        &[
            ("frank", &[-1, 1, 3, 8, 10]),
            ("laptop", &[-1, 1, 3, 10]),
            ("phone", &[-1, 3, 10]),
            ("dev0", &[1, 3, 8, 10]),
            ("dev1", &[3, 8, 10]),
        ],
        true,
    )
    .await;
}

/// A person admitted "with history" with a break before the checkpoint, in
/// three orders of break, admission and checkpoints: the phone reads what
/// Frank and the laptop read, after upkeep and after it opened again; the
/// delivery to it is counted in the stretch before one more checkpoint,
/// after which upkeep hands nothing more.
#[tokio::test]
async fn a_new_device_is_handed_the_states_once() {
    for steps in [
        &[
            Person(With),
            Write,
            Admit(0, Fno),
            Write,
            Checkpoint,
            Write,
            Phone,
        ][..],
        &[
            Write,
            Admit(0, Fno),
            Write,
            Person(With),
            Write,
            Checkpoint,
            Write,
            Phone,
        ],
        &[
            Person(With),
            Write,
            Admit(0, Fno),
            Write,
            Checkpoint,
            Write,
            Admit(1, Fno),
            Write,
            Checkpoint,
            Write,
            Phone,
        ],
    ] {
        let outcome = run(steps, true, true).await;
        let franks = outcome.texts["frank"].as_deref().expect("Frank reads");
        assert!(franks.ends_with(" end"), "Frank reads {franks:?}");
        assert_eq!(
            outcome.texts["laptop"], outcome.texts["frank"],
            "the laptop"
        );
        assert_eq!(outcome.texts["phone"], outcome.texts["frank"], "the phone");
        assert_eq!(outcome.phone_reopened, outcome.texts["frank"], "reopened");
        assert_eq!(outcome.held["phone"], outcome.held["laptop"]);
        assert_eq!(outcome.after_another, Some(0), "nothing after another");
    }
}

/// The wraps the events of `space` that `device` holds and `seen` does
/// not carry, and the number of those events that carry any.
async fn wraps(device: &Engine, space: EventId, seen: &BTreeSet<Vec<u8>>) -> (usize, usize) {
    let (mut wraps, mut events) = (0, 0);
    for signed in device.events(&space).await {
        if seen.contains(&signed) {
            continue;
        }
        let Ok(event) = frasil_events::decode(&signed) else {
            continue;
        };
        let Some(visible) = crate::replica::visible(&event) else {
            continue;
        };
        let n: usize = visible.deliveries.iter().map(|d| d.wrap_count()).sum();
        if n > 0 {
            wraps += n;
            events += 1;
        }
    }
    (wraps, events)
}

/// What a person's new phone costs in a space of `n` members, `breaks` of
/// them admitted "from now on", with a checkpoint before the phone or
/// none: the wraps and the events that carry them until upkeep writes
/// nothing for two rounds, and whether the phone then reads what Frank
/// reads. Only Alice, Frank and the person's devices run; the other
/// members are in the roster, receive wraps and stay offline.
async fn phone_cost(n: usize, breaks: usize, checkpoint: bool) -> ((usize, usize), bool) {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = Device::new(1, &clock).await;
    let frank = Device::new(7, &clock).await;
    let laptop = Device::new(5, &clock).await;
    let phone = Device::new(6, &clock).await;
    let (a, f, l, p) = (&alice.engine, &frank.engine, &laptop.engine, &phone.engine);
    let person = l.make_person(&[50; 32]).await.unwrap().person;
    let space = a.create_space().await.unwrap();
    let note = a.new_document().unwrap();
    write(a, space, &note, "w").await;
    a.grant_device(
        space,
        f.public_keys().clone(),
        Level::Write,
        With,
        Via::Code,
    )
    .await
    .unwrap();
    a.receive_list(l.list_events(&person).await).await.unwrap();
    f.receive_list(l.list_events(&person).await).await.unwrap();
    a.grant_person(space, person, Level::Write, With, Via::Code)
        .await
        .unwrap();
    let rest = n - 3;
    let every = rest / breaks.max(1);
    for i in 0..rest {
        let other = Device::new(40 + i as u8, &clock).await;
        let fno = breaks > 0 && i % every == 0 && i / every < breaks;
        let history = if fno { Fno } else { With };
        a.grant_device(
            space,
            other.engine.public_keys().clone(),
            Level::Write,
            history,
            Via::Code,
        )
        .await
        .unwrap();
        if i % 8 == 0 {
            write(a, space, &note, " w").await;
        }
    }
    let members = [a, f, l];
    exchange(space, &members).await;
    if checkpoint {
        self::checkpoint(space, a, &[f, l], &members).await;
    }
    write(a, space, &note, " end").await;
    exchange(space, &members).await;
    // Upkeep with nobody new first, so that what follows is the phone's.
    for _ in 0..3 {
        clock.advance(120);
        for m in &members {
            let _ = m.top_up(space).await;
            let _ = m.maintain(space).await;
        }
        exchange(space, &members).await;
    }
    let seen: BTreeSet<Vec<u8>> = a.events(&space).await.into_iter().collect();
    let (keys, proof) = p.list_keys(&person, &l.device_id());
    l.add_device(keys, proof).await.unwrap();
    p.adopt_person(person, l.list_events(&person).await, &[6; 32])
        .await
        .unwrap();
    a.receive_list(l.list_events(&person).await).await.unwrap();
    f.receive_list(l.list_events(&person).await).await.unwrap();
    let members = [a, f, l, p];
    let mut quiet = 0;
    let mut before = seen.len();
    for _ in 0..40 {
        clock.advance(120);
        for m in &members {
            let _ = m.top_up(space).await;
            let _ = m.maintain(space).await;
        }
        exchange(space, &members).await;
        let now = a.events(&space).await.len();
        quiet = if now == before { quiet + 1 } else { 0 };
        before = now;
        if quiet == 2 {
            break;
        }
    }
    assert_eq!(quiet, 2, "upkeep ends quiet");
    let reads = text(p, space, &note).await == text(f, space, &note).await;
    (wraps(a, space, &seen).await, reads)
}

/// A new phone in a space of 20 members with 4 breaks before the
/// checkpoint is handed each state a break cut off, and the current one,
/// by no more than the three devices that deliver, each once, and reads
/// what Frank reads: the cost follows the breaks, not the members or the
/// checkpoint. Which of the three deliver a state in the same round
/// differs from run to run, so the bound leaves one state to spare.
#[tokio::test]
async fn a_new_device_after_a_checkpoint_costs_a_delivery_of_each_cut_state_by_each_writer() {
    let (members, breaks, writers) = (20, 4, 3);
    let ((wraps, events), reads) = phone_cost(members, breaks, true).await;
    assert!(reads, "the phone reads");
    assert!(
        events <= writers * (breaks + 2) && wraps <= events * (members + 1),
        "{wraps} wraps in {events} events"
    );
}

/// A limit: where every device forgot what came before the checkpoint, a
/// person's new device is handed none of those states. The record carries
/// nothing per device, and a replica that forgot counts a member of the
/// record as entitled to none of them. With one member that kept the past,
/// the device is handed them.
#[tokio::test]
async fn where_every_device_forgot_the_past_a_new_device_is_handed_none_of_it() {
    for frank_keeps in [false, true] {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let alice = Device::new(1, &clock).await;
        let frank = Device::new(7, &clock).await;
        let laptop = Device::new(5, &clock).await;
        let phone = Device::new(6, &clock).await;
        let other = Device::new(30, &clock).await;
        let (a, f, l, p, o) = (
            &alice.engine,
            &frank.engine,
            &laptop.engine,
            &phone.engine,
            &other.engine,
        );
        let person = l.make_person(&[50; 32]).await.unwrap().person;
        let space = a.create_space().await.unwrap();
        let note = a.new_document().unwrap();
        write(a, space, &note, "w").await;
        a.grant_device(
            space,
            f.public_keys().clone(),
            Level::Write,
            With,
            Via::Code,
        )
        .await
        .unwrap();
        a.receive_list(l.list_events(&person).await).await.unwrap();
        f.receive_list(l.list_events(&person).await).await.unwrap();
        a.grant_person(space, person, Level::Write, With, Via::Code)
            .await
            .unwrap();
        let all = [a, f, l, o, p];
        exchange(space, &all).await;
        write(a, space, &note, " w").await;
        a.grant_device(space, o.public_keys().clone(), Level::Write, Fno, Via::Code)
            .await
            .unwrap();
        exchange(space, &all).await;
        write(a, space, &note, " w").await;
        checkpoint(space, a, &[f, l, o], &all).await;
        write(a, space, &note, " end").await;
        exchange(space, &all).await;
        let forgetting: &[&Engine] = if frank_keeps {
            &[a, l, o]
        } else {
            &[a, f, l, o]
        };
        for device in forgetting {
            forget(device, space).await;
        }
        let (keys, proof) = p.list_keys(&person, &l.device_id());
        l.add_device(keys, proof).await.unwrap();
        p.adopt_person(person, l.list_events(&person).await, &[6; 32])
            .await
            .unwrap();
        a.receive_list(l.list_events(&person).await).await.unwrap();
        f.receive_list(l.list_events(&person).await).await.unwrap();
        let rounds = upkeep(&clock, space, &[a, f, l, o, p], &all, 6).await;
        assert!(rounds <= 6, "upkeep ends quiet");
        let genesis = |engine: &Engine| {
            let engine = engine.clone();
            async move {
                engine
                    .read(&space, |r| r.secrets_held(&space))
                    .await
                    .unwrap_or(false)
            }
        };
        assert!(genesis(l).await, "the laptop holds the genesis");
        assert_eq!(
            genesis(p).await,
            frank_keeps,
            "the phone holds the genesis only where Frank kept the past"
        );
    }
}
