//! What a member admitted "with history" after a checkpoint receives of
//! the states before it: a member with such a grant is entitled to every
//! state before the checkpoint, and a replica that holds that past
//! delivers them (keys.md, 3.17 Keys after a checkpoint, "States before
//! the checkpoint"); one that forgot delivers the keys it kept ("What is
//! kept"). The links of the checkpoints lead back as far as a break, so a
//! state a break cut off is wrapped as it is in a view with no checkpoint
//! (keys.md, 3.13 Deliveries, items 2 and 5).
//!
//! A member of the checkpoint's record is entitled to the states before it
//! that its past entitled it to, and a replica that holds that past hands
//! it those it never received (`record_member_tests` covers the rest).
//!
//! Names: Alice administers the space, and is its only administrator
//! unless a scene says otherwise. Frank is a member "with history" from
//! the start, whose reading is the reference. Hal is a fresh device that
//! Alice admits "with history" after the steps of a scene, or among them.
//! Each "from now on" admission is of a fresh device of its own.

use crate::advanced::{Acknowledger, AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::stream::Opening;
use std::sync::Arc;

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

async fn exchange(spaces: &[EventId], devices: &[&Engine]) {
    for _ in 0..2 {
        for &space in spaces {
            for from in devices {
                for to in devices {
                    if !std::ptr::eq(*from, *to) {
                        carry(from, to, space).await;
                    }
                }
            }
        }
    }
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

/// Where a scene runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Setup {
    /// In an ordinary space.
    Plain,
    /// In a restricted space under the team, of which every device of the
    /// scene is a member "with history" (ext-restricted-spaces.md).
    #[cfg(feature = "ext-restricted-spaces")]
    Restricted,
    /// In an ordinary space that grants a crew, a space with a member of
    /// its own, "with history", before the first step.
    Granted,
}

/// A step of a scene.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Alice writes a word.
    Write,
    /// Alice admits a fresh device "from now on": a break.
    Break,
    /// Alice and Frank, both administrators, each admit a fresh device
    /// "from now on" before either has seen the other's: two breaks, whose
    /// states merge.
    Concurrent,
    /// A checkpoint of Alice's takes effect.
    Checkpoint,
    /// Alice forgets what came before the checkpoint in effect.
    AliceForgets,
    /// Frank forgets it.
    FrankForgets,
    /// Alice admits Hal "with history" here, not after the last step.
    Hal,
    /// From here on Alice and Frank plan their deliveries without the
    /// states before the checkpoint (`true`), as a replica that does not
    /// deliver them does, or with them (`false`); each is opened again.
    LeavesOut(bool),
}

/// What a scene shows.
struct Outcome {
    /// The states Alice found owed beside the current one, before she
    /// admitted Hal.
    owed: usize,
    /// What Frank reads at the end.
    franks: Option<String>,
    /// What Hal reads once he took what Alice and Frank hold, with no
    /// upkeep.
    at_once: Option<String>,
    /// What Hal reads after a few rounds of upkeep.
    kept_up: Option<String>,
    /// What Hal reads after he opened again.
    reopened: Option<String>,
    /// Whether Hal judges his own grant valid, after he opened again.
    judges_his_grant: bool,
    /// What Hal, Frank and Alice read after Hal wrote, if he could.
    after_hal_wrote: Option<[Option<String>; 3]>,
}

impl Outcome {
    /// Hal reads what Frank reads, after upkeep and after he opened again,
    /// and the others take what he then writes.
    fn assert_reads_all(&self) {
        let franks = self.franks.as_deref().expect("Frank reads");
        assert!(franks.ends_with(" end"), "Frank reads {franks:?}");
        assert!(self.judges_his_grant, "Hal judges his grant");
        assert_eq!(self.kept_up, self.franks, "after upkeep");
        assert_eq!(self.reopened, self.franks, "after Hal opened again");
        let [hal, frank, alice] = self.after_hal_wrote.clone().expect("Hal writes");
        assert!(hal.as_deref().is_some_and(|t| t.ends_with(" hal")));
        assert_eq!(frank, hal, "Frank takes Hal's edit");
        assert_eq!(alice, hal, "Alice takes Hal's edit");
    }

    /// As [`Self::assert_reads_all`], and Hal reads at once, from what the
    /// granter handed him with his grant.
    fn assert_reads_all_at_once(&self) {
        assert_eq!(self.at_once, self.franks, "at once");
        self.assert_reads_all();
    }
}

/// A few rounds of upkeep: each member tops up and maintains after the
/// rank delay, and Hal takes what they hold.
async fn upkeep(
    clock: &ManualClock,
    spaces: &[EventId],
    space: EventId,
    members: &[&Engine],
    hal: &Engine,
) {
    for _ in 0..4 {
        clock.advance(120);
        for member in members {
            let _ = member.top_up(space).await;
            let _ = member.maintain(space).await;
        }
        exchange(spaces, members).await;
        for &space in spaces {
            for member in members {
                carry(member, hal, space).await;
            }
        }
    }
}

fn leave_out(leaves_out: bool) {
    crate::replica::LEAVES_OUT_STATES_BEFORE_CHECKPOINT.with(|flag| flag.set(leaves_out));
}

/// Runs the steps, with Frank a member "with history" from the start, then
/// Alice admits Hal "with history", unless a step did. Hal takes what
/// Alice and Frank hold, then upkeep runs, Hal opens again and writes.
async fn scene(setup: Setup, steps: &[Step]) -> Outcome {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let mut alice = Device::new(1, &clock).await;
    let mut frank = Device::new(6, &clock).await;
    let mut hal = Device::new(8, &clock).await;
    let crew_member = Device::new(9, &clock).await;
    let frank_administers = steps.contains(&Step::Concurrent);
    let with = HistoryMode::WithHistory;
    let (a, f) = (&alice.engine, &frank.engine);
    // The space the steps run in, and every space the devices exchange.
    let (space, spaces) = match setup {
        Setup::Plain => {
            let team = a.create_space().await.unwrap();
            (team, vec![team])
        }
        #[cfg(feature = "ext-restricted-spaces")]
        Setup::Restricted => {
            let team = a.create_space().await.unwrap();
            for to in [f, &hal.engine] {
                grant(a, to, team, with).await;
            }
            let restricted = a.create_restricted(team).await.unwrap();
            (restricted, vec![team, restricted])
        }
        Setup::Granted => {
            let team = a.create_space().await.unwrap();
            let crew = a.create_space().await.unwrap();
            grant(a, &crew_member.engine, crew, with).await;
            a.grant_space(team, crew, Level::Write).await.unwrap();
            (team, vec![crew, team])
        }
    };
    let note = a.new_document().unwrap();
    write(a, space, &note, "w").await;
    if frank_administers {
        a.grant_administrator(space, f.public_keys().clone(), 10, with, Via::Code)
            .await
            .unwrap();
    } else {
        grant(a, f, space, with).await;
    }
    exchange(&spaces, &[a, f]).await;
    let mut fresh = Vec::new();
    let mut admitting = None;
    let mut owed = 0;
    for (i, step) in steps.iter().enumerate() {
        let (a, f) = (&alice.engine, &frank.engine);
        #[cfg(feature = "ext-restricted-spaces")]
        let parent = (setup == Setup::Restricted).then(|| spaces[0]);
        #[cfg(not(feature = "ext-restricted-spaces"))]
        let parent: Option<EventId> = None;
        // A device "from now on", which in a restricted space must reach
        // the parent too.
        let fresh_device = |key: u8| {
            let clock = clock.clone();
            async move {
                let device = Device::new(key, &clock).await;
                if let Some(parent) = parent {
                    grant(a, &device.engine, parent, with).await;
                }
                device
            }
        };
        match step {
            Step::Write => write(a, space, &note, " w").await,
            Step::Break => {
                let other = fresh_device(20 + i as u8).await;
                grant(a, &other.engine, space, HistoryMode::FromNowOn).await;
                fresh.push(other);
            }
            Step::Concurrent => {
                let one = fresh_device(20 + i as u8).await;
                let two = fresh_device(50 + i as u8).await;
                if let Some(parent) = parent {
                    exchange(&[parent], &[a, f]).await;
                }
                grant(a, &one.engine, space, HistoryMode::FromNowOn).await;
                grant(f, &two.engine, space, HistoryMode::FromNowOn).await;
                fresh.extend([one, two]);
                exchange(&spaces, &[a, f]).await;
                write(a, space, &note, " w").await;
            }
            Step::Checkpoint => {
                exchange(&spaces, &[a, f]).await;
                a.propose_checkpoint(space).await.expect("a checkpoint");
                let _ = a.acknowledge_checkpoint(space).await;
                exchange(&spaces, &[a, f]).await;
                let _ = f.acknowledge_checkpoint(space).await;
                exchange(&spaces, &[a, f]).await;
                let status = a.checkpoint_status(&space).await.unwrap();
                assert!(status.in_effect.is_some(), "the checkpoint is in effect");
            }
            Step::AliceForgets => forget(a, space).await,
            Step::FrankForgets => forget(f, space).await,
            Step::Hal => {
                owed = a
                    .read(&space, |r| r.with_history_owed().len())
                    .await
                    .unwrap();
                admitting = Some(grant(a, &hal.engine, space, with).await);
                exchange(&spaces, &[a, f]).await;
                for &space in &spaces {
                    carry(a, &hal.engine, space).await;
                }
            }
            Step::LeavesOut(leaves_out) => {
                leave_out(*leaves_out);
                alice.reopen().await;
                frank.reopen().await;
            }
        }
        exchange(&spaces, &[&alice.engine, &frank.engine]).await;
    }
    let (a, f) = (&alice.engine, &frank.engine);
    write(a, space, &note, " end").await;
    exchange(&spaces, &[a, f]).await;
    let admitting = match admitting {
        Some(admitting) => admitting,
        None => {
            owed = a
                .read(&space, |r| r.with_history_owed().len())
                .await
                .unwrap();
            grant(a, &hal.engine, space, with).await
        }
    };
    exchange(&spaces, &[a, f]).await;
    for _ in 0..3 {
        for &space in &spaces {
            carry(a, &hal.engine, space).await;
            carry(f, &hal.engine, space).await;
        }
    }
    let franks = text(f, space, &note).await;
    let at_once = text(&hal.engine, space, &note).await;
    upkeep(&clock, &spaces, space, &[a, f], &hal.engine).await;
    let kept_up = text(&hal.engine, space, &note).await;
    hal.reopen().await;
    let reopened = text(&hal.engine, space, &note).await;
    let judges_his_grant = hal
        .engine
        .read(&space, |r| {
            r.status(&admitting).is_some_and(|s| s.is_valid())
        })
        .await
        .unwrap_or(false);
    let mut after_hal_wrote = None;
    let wrote = hal
        .engine
        .edit_document(space, &note, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), " hal").unwrap();
        })
        .await;
    if wrote.is_ok() {
        exchange(&spaces, &[&alice.engine, &frank.engine, &hal.engine]).await;
        after_hal_wrote = Some([
            text(&hal.engine, space, &note).await,
            text(&frank.engine, space, &note).await,
            text(&alice.engine, space, &note).await,
        ]);
    }
    drop(crew_member);
    Outcome {
        owed,
        franks,
        at_once,
        kept_up,
        reopened,
        judges_his_grant,
        after_hal_wrote,
    }
}

#[cfg(feature = "ext-restricted-spaces")]
use Setup::Restricted;
use Setup::{Granted, Plain};
use Step::{AliceForgets, Break, Checkpoint, Concurrent, FrankForgets, Hal, LeavesOut, Write};

/// With no "from now on" admission, nothing beside the current state is
/// owed, with checkpoints or without: each checkpoint links back.
#[tokio::test]
async fn with_no_break_a_checkpoint_owes_nothing_more() {
    for steps in [
        &[Write, Write][..],
        &[Write, Checkpoint, Write],
        &[Write, Checkpoint, Write, Checkpoint, Write],
    ] {
        let outcome = scene(Plain, steps).await;
        assert_eq!(outcome.owed, 0);
        outcome.assert_reads_all_at_once();
    }
}

/// The smallest scene: the state a break before the checkpoint cut off is
/// handed to the newcomer with his grant, one wrap for the break.
#[tokio::test]
async fn a_break_before_a_checkpoint_is_handed_over() {
    let outcome = scene(Plain, &[Write, Break, Write, Checkpoint, Write]).await;
    assert_eq!(outcome.owed, 1);
    outcome.assert_reads_all_at_once();
}

/// Under two and three checkpoints, the break in the first stretch is
/// still one wrap.
#[tokio::test]
async fn a_break_under_several_checkpoints_is_handed_over() {
    let two = [Write, Break, Write, Checkpoint, Write, Checkpoint, Write];
    let three = [
        Write, Break, Write, Checkpoint, Write, Checkpoint, Write, Checkpoint, Write,
    ];
    for steps in [&two[..], &three] {
        let outcome = scene(Plain, steps).await;
        assert_eq!(outcome.owed, 1);
        outcome.assert_reads_all_at_once();
    }
}

/// One wrap for each break before the last checkpoint, in one stretch or
/// in several.
#[tokio::test]
async fn each_break_before_the_last_checkpoint_is_handed_over() {
    for steps in [
        &[Write, Break, Write, Break, Write, Checkpoint, Write][..],
        &[Break, Write, Checkpoint, Break, Write, Checkpoint, Write],
    ] {
        let outcome = scene(Plain, steps).await;
        assert_eq!(outcome.owed, 2);
        outcome.assert_reads_all_at_once();
    }
}

/// A granter that forgot the past hands the keys it kept, one wrap for
/// each kept rotation that the current state does not lead to, whether
/// another member kept the past or none did. With one break, that is the
/// genesis: the checkpoint links back to the break's state. With two, the
/// first break's state too.
#[tokio::test]
async fn a_granter_that_forgot_hands_the_keys_it_kept() {
    for (steps, owed) in [
        (
            &[Write, Break, Write, Checkpoint, AliceForgets, Write][..],
            1,
        ),
        (
            &[
                Write,
                Break,
                Write,
                Checkpoint,
                AliceForgets,
                FrankForgets,
                Write,
            ],
            1,
        ),
        (
            &[
                Write,
                Break,
                Write,
                Break,
                Write,
                Checkpoint,
                AliceForgets,
                Write,
            ],
            2,
        ),
    ] {
        let outcome = scene(Plain, steps).await;
        assert_eq!(outcome.owed, owed);
        outcome.assert_reads_all_at_once();
    }
}

/// A member admitted "with history" by a granter that left out the states
/// before the checkpoint reads nothing. Once its granter and the other
/// member deliver them, upkeep hands them over, and the member reads.
#[tokio::test]
async fn a_member_admitted_without_them_is_mended_by_upkeep() {
    let outcome = scene(
        Plain,
        &[
            LeavesOut(true),
            Write,
            Break,
            Write,
            Checkpoint,
            Write,
            Hal,
            Write,
            LeavesOut(false),
        ],
    )
    .await;
    leave_out(false);
    assert_eq!(outcome.owed, 0, "nothing is handed over with the grant");
    outcome.assert_reads_all();
}

/// A member admitted "with history" by a granter that left out the states
/// before the checkpoint, and that then passed another checkpoint, is
/// mended too. It is now a member of that checkpoint's record, and its
/// past, the "with history" grant in the stretch before, entitled it to
/// every state before that grant (keys.md, 3.17, "States before the
/// checkpoint"); no delivery of that stretch reached it, so a replica that
/// holds that past hands them over.
#[tokio::test]
async fn a_member_admitted_without_them_that_passed_another_checkpoint_is_mended() {
    let outcome = scene(
        Plain,
        &[
            LeavesOut(true),
            Write,
            Break,
            Write,
            Checkpoint,
            Write,
            Hal,
            Write,
            Checkpoint,
            Write,
            LeavesOut(false),
        ],
    )
    .await;
    leave_out(false);
    assert_eq!(outcome.owed, 0, "nothing is handed over with the grant");
    outcome.assert_reads_all();
}

/// A merge of two concurrent breaks before the checkpoint: the gate lets
/// no link from the merged state reach either break, so each input of the
/// merge is a wrap, and so is the state both breaks cut off. That is what
/// the same history owes with no checkpoint.
#[tokio::test]
async fn concurrent_breaks_before_a_checkpoint_are_handed_over() {
    let without = scene(Plain, &[Write, Concurrent, Write, Write]).await;
    let outcome = scene(Plain, &[Write, Concurrent, Write, Checkpoint, Write]).await;
    assert_eq!(without.owed, 3);
    assert_eq!(outcome.owed, without.owed);
    without.assert_reads_all_at_once();
    outcome.assert_reads_all_at_once();
}

/// In a restricted space, the same: the state of its own a break cut off
/// is handed over.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn a_break_before_a_checkpoint_of_a_restricted_space_is_handed_over() {
    let outcome = scene(Restricted, &[Write, Break, Write, Checkpoint, Write]).await;
    assert_eq!(outcome.owed, 1);
    outcome.assert_reads_all_at_once();
}

/// In a space that granted another space before the checkpoint, the same.
#[tokio::test]
async fn a_break_before_a_checkpoint_beside_a_granted_space_is_handed_over() {
    let outcome = scene(Granted, &[Write, Break, Write, Checkpoint, Write]).await;
    assert_eq!(outcome.owed, 1);
    outcome.assert_reads_all_at_once();
}

/// A unit sealed under the state of a void rotation before the checkpoint
/// stays readable. Bob heals while Alice removes him, each unseen by the
/// other, so his rotation is void; Frank had taken it as the current
/// state and wrote under it. No link leads to that state and no body key
/// of a unit is handed over, so it is wrapped for Hal, by a granter that
/// kept the past and by one that forgot it, which kept the key because the
/// unit is sealed under it. Without it Hal would lose that edit and every
/// later one of the document.
#[tokio::test]
async fn a_unit_under_a_void_rotation_before_a_checkpoint_is_read() {
    for forgets in [false, true] {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let alice = Device::new(1, &clock).await;
        let frank = Device::new(6, &clock).await;
        let bob = Device::new(2, &clock).await;
        let mut hal = Device::new(8, &clock).await;
        let (a, f, b) = (&alice.engine, &frank.engine, &bob.engine);
        let with = HistoryMode::WithHistory;
        let space = a.create_space().await.unwrap();
        let spaces = [space];
        let note = a.new_document().unwrap();
        write(a, space, &note, "w").await;
        grant(a, f, space, with).await;
        grant(a, b, space, with).await;
        exchange(&spaces, &[a, f, b]).await;
        let void = b.heal(space).await.expect("Bob heals");
        a.remove(space, frasil_space::MemberRef::device(b.device_id()))
            .await
            .expect("Alice removes Bob");
        carry(b, f, space).await;
        let under = f
            .read(&space, |r| r.current().cloned())
            .await
            .unwrap()
            .expect("a current state");
        assert_eq!(under.ids(), [void], "Frank seals under Bob's rotation");
        write(f, space, &note, " under").await;
        exchange(&spaces, &[a, f]).await;
        let is_void = a
            .read(&space, |r| r.status(&void).is_some_and(|s| !s.is_valid()))
            .await
            .unwrap();
        assert!(is_void, "Bob's rotation is void");
        write(a, space, &note, " w").await;
        exchange(&spaces, &[a, f]).await;
        a.propose_checkpoint(space).await.expect("a checkpoint");
        let _ = a.acknowledge_checkpoint(space).await;
        exchange(&spaces, &[a, f]).await;
        let _ = f.acknowledge_checkpoint(space).await;
        exchange(&spaces, &[a, f]).await;
        let status = a.checkpoint_status(&space).await.unwrap();
        assert!(status.in_effect.is_some(), "the checkpoint is in effect");
        if forgets {
            forget(a, space).await;
        }
        write(a, space, &note, " end").await;
        exchange(&spaces, &[a, f]).await;
        let owed = a.read(&space, |r| r.with_history_owed()).await.unwrap();
        assert!(owed.contains(&under), "forgets: {forgets}; owed {owed:?}");
        grant(a, &hal.engine, space, with).await;
        exchange(&spaces, &[a, f]).await;
        for _ in 0..3 {
            carry(a, &hal.engine, space).await;
            carry(f, &hal.engine, space).await;
        }
        let franks = text(f, space, &note).await;
        assert_eq!(franks.as_deref(), Some("w under w end"));
        assert_eq!(text(&hal.engine, space, &note).await, franks, "at once");
        upkeep(&clock, &spaces, space, &[a, f], &hal.engine).await;
        assert_eq!(text(&hal.engine, space, &note).await, franks, "kept up");
        hal.reopen().await;
        assert_eq!(text(&hal.engine, space, &note).await, franks, "reopened");
    }
}

/// A granter that holds none of the past when it grants. A replica that
/// forgot takes the past again from a member that kept it, as the scenes
/// above let it, and then counts both ways; here Alice forgets and meets
/// nobody before she admits Hal. She hands the keys she kept, one wrap for
/// each kept rotation the current state does not lead to: the genesis and
/// the break's rotation, where a replica that holds the past wraps the
/// genesis alone, since the removal after the break links back to it. Hal
/// reads once he holds the events of the past, which Frank kept.
#[tokio::test]
async fn a_granter_that_holds_no_past_hands_the_keys_it_kept() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = Device::new(1, &clock).await;
    let frank = Device::new(6, &clock).await;
    let other = Device::new(2, &clock).await;
    let mut hal = Device::new(8, &clock).await;
    let (a, f) = (&alice.engine, &frank.engine);
    let with = HistoryMode::WithHistory;
    let space = a.create_space().await.unwrap();
    let spaces = [space];
    let note = a.new_document().unwrap();
    write(a, space, &note, "w").await;
    grant(a, f, space, with).await;
    exchange(&spaces, &[a, f]).await;
    grant(a, &other.engine, space, HistoryMode::FromNowOn).await;
    write(a, space, &note, " w").await;
    a.remove(
        space,
        frasil_space::MemberRef::device(other.engine.device_id()),
    )
    .await
    .expect("a removal");
    write(a, space, &note, " w").await;
    exchange(&spaces, &[a, f]).await;
    a.propose_checkpoint(space).await.expect("a checkpoint");
    let _ = a.acknowledge_checkpoint(space).await;
    exchange(&spaces, &[a, f]).await;
    let _ = f.acknowledge_checkpoint(space).await;
    exchange(&spaces, &[a, f]).await;
    let status = a.checkpoint_status(&space).await.unwrap();
    assert!(status.in_effect.is_some(), "the checkpoint is in effect");
    let owed = |engine: &Engine| {
        let engine = engine.clone();
        async move {
            engine
                .read(&space, |r| r.with_history_owed().len())
                .await
                .unwrap()
        }
    };
    assert_eq!(owed(a).await, 1, "with the past");
    let held = a.events(&space).await.len();
    forget(a, space).await;
    let kept = a.events(&space).await.len();
    assert!(kept < held, "Alice dropped the past");
    write(a, space, &note, " end").await;
    assert_eq!(
        a.events(&space).await.len(),
        kept + 1,
        "and holds none of it"
    );
    assert_eq!(owed(a).await, 2, "without the past");
    grant(a, &hal.engine, space, with).await;
    exchange(&spaces, &[a, f]).await;
    for _ in 0..3 {
        carry(a, &hal.engine, space).await;
        carry(f, &hal.engine, space).await;
    }
    let franks = text(f, space, &note).await;
    assert_eq!(franks.as_deref(), Some("w w w end"));
    assert_eq!(text(&hal.engine, space, &note).await, franks, "at once");
    upkeep(&clock, &spaces, space, &[a, f], &hal.engine).await;
    assert_eq!(text(&hal.engine, space, &note).await, franks, "kept up");
    hal.reopen().await;
    assert_eq!(text(&hal.engine, space, &note).await, franks, "reopened");
}
