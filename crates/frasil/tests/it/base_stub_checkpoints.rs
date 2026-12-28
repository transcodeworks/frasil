//! A member that started from a base and the checkpoints whose past holds
//! a unit from before it (roster.md, 3.15.2, "A replica that started from a
//! base", and 3.15.7, "Proposing"; units.md, 3.9, "A base").
//!
//! Alice administers, Bob writes. Bob's one edit lies before Dave's base,
//! and Alice's grant to Carol names it as a parent, so Dave, admitted
//! "from now on", holds it as a stub of his base. A replica that holds the
//! edit counts it in the next checkpoint's tips and heights; Dave cannot.
//! He does not propose that checkpoint, and holds one Alice proposes as
//! `Pending`, never refused, until he holds the edit.
#![cfg(feature = "adapter-loro")]

use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil::{CheckpointPolicy, Error};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Status, Via};
use frasil_units::stream::Opening;

/// A device and what opens it again.
struct Device {
    engine: Engine,
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

impl Device {
    async fn create(key: u8) -> Self {
        let platform = Platform::memory();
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

    async fn open_again(self) -> Self {
        let Self {
            engine,
            platform,
            sealed,
            key,
        } = self;
        drop(engine);
        let engine = Engine::open(
            platform.clone(),
            &sealed,
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("opened again");
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        Self {
            engine,
            platform,
            sealed,
            key,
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

/// Everything `from` holds of the space, then the objects `to` lacks.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &stored).await;
        }
    }
}

async fn status(device: &Engine, space: EventId, id: EventId) -> Option<Status> {
    device
        .read(&space, move |r| r.status(&id).copied())
        .await
        .unwrap()
}

/// The name of an event's class, if it is void.
async fn class(device: &Engine, space: EventId, id: EventId) -> Option<&'static str> {
    status(device, space, id)
        .await
        .and_then(|s| s.class())
        .map(frasil_base::errors::Class::name)
}

async fn valid(device: &Engine, space: EventId, id: EventId) -> bool {
    matches!(status(device, space, id).await, Some(Status::Valid(_)))
}

/// Whether the checkpoint is held at the device: `Pending`, not among the
/// refused, not in effect, not judged valid and waiting for votes, and the
/// device asks for nothing on its account.
async fn held(device: &Engine, space: EventId, c: EventId, bobs: EventId) -> bool {
    let pending = class(device, space, c).await == Some("Pending");
    let chain = device.checkpoint_status(&space).await.unwrap();
    let refused = chain.bad.iter().any(|id| *id.as_bytes() == c.0);
    let in_effect = chain.in_effect.is_some_and(|id| *id.as_bytes() == c.0);
    let asks = device
        .read(&space, move |r| r.wanted().contains(&bobs))
        .await
        .unwrap();
    let waits_for_votes = chain.pending.iter().any(|p| *p.id.as_bytes() == c.0);
    pending && !refused && !in_effect && !asks && !waits_for_votes
}

/// Who Dave is in the scene.
#[derive(Clone, Copy)]
enum Dave {
    /// An administrator, so in the electorate.
    Administrator,
    /// A writer, as every guest is.
    Writer,
}

/// The scene: with `after_one`, a checkpoint of Alice's is in effect
/// before Bob's edit, so the next names it as its predecessor.
struct Scene {
    alice: Device,
    carol: Device,
    dave: Device,
    space: EventId,
    bobs: EventId,
}

async fn scene(dave_is: Dave, history: HistoryMode, after_one: bool) -> Scene {
    let alice = Device::create(1).await;
    let bob = Device::create(2).await;
    let carol = Device::create(3).await;
    let dave = Device::create(4).await;
    let space = alice.engine.create_space().await.unwrap();
    alice
        .engine
        .grant_device(
            space,
            bob.engine.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.engine.new_document().unwrap();
    write(&alice.engine, space, &doc, "0").await;
    if after_one {
        alice.engine.propose_checkpoint(space).await.unwrap();
        alice.engine.acknowledge_checkpoint(space).await.unwrap();
        assert!(
            alice
                .engine
                .checkpoint_status(&space)
                .await
                .unwrap()
                .in_effect
                .is_some()
        );
    }
    carry(&alice.engine, &bob.engine, space).await;
    let bobs = write(&bob.engine, space, &doc, " b").await;
    carry(&bob.engine, &alice.engine, space).await;
    // Alice's grant to Carol names Bob's edit as a parent.
    alice
        .engine
        .grant_device(
            space,
            carol.engine.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carry(&alice.engine, &carol.engine, space).await;
    let keys = dave.engine.public_keys().clone();
    let admitting = match dave_is {
        Dave::Administrator => {
            alice
                .engine
                .grant_administrator(space, keys, 10, history, Via::Code)
                .await
        }
        Dave::Writer => {
            alice
                .engine
                .grant_device(space, keys, Level::Write, history, Via::Code)
                .await
        }
    }
    .unwrap();
    let snapshot = alice
        .engine
        .newcomer_snapshot(&space, admitting)
        .await
        .unwrap();
    dave.engine.follow(space).await;
    dave.engine
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    let _ = dave.engine.enrol(&space).await;
    for _ in 0..2 {
        carry(&alice.engine, &dave.engine, space).await;
        carry(&dave.engine, &alice.engine, space).await;
    }
    carry(&alice.engine, &carol.engine, space).await;
    let based = dave
        .engine
        .read(&space, move |r| {
            let log = r.log().expect("the log");
            log.stub(bobs).is_some() && !log.contains(bobs)
        })
        .await
        .unwrap();
    assert_eq!(
        based,
        history == HistoryMode::FromNowOn,
        "Bob's edit is a stub of Dave's base only when he came from now on"
    );
    Scene {
        alice,
        carol,
        dave,
        space,
        bobs,
    }
}

impl Scene {
    /// Alice proposes and votes; everyone takes what she holds.
    async fn alice_proposes(&self) -> EventId {
        let c = self
            .alice
            .engine
            .propose_checkpoint(self.space)
            .await
            .unwrap();
        let _ = self.alice.engine.acknowledge_checkpoint(self.space).await;
        for other in [&self.carol, &self.dave] {
            carry(&self.alice.engine, &other.engine, self.space).await;
        }
        c
    }

    /// Alice writes, then proposes the checkpoint after `c`.
    async fn alice_proposes_again(&self) -> EventId {
        let doc = self.alice.engine.new_document().unwrap();
        write(&self.alice.engine, self.space, &doc, "x").await;
        self.alice_proposes().await
    }
}

fn refused_over_base(result: &frasil::Result<EventId>) -> bool {
    matches!(result, Err(Error::NotAllowed(why)) if why.contains("before this device's base"))
}

/// Whether a proposal was refused because its record would give an
/// administrator no slot entry while the skeleton holds a slot for it
/// (roster.md, 3.15.7, "A record that leaves out an administrator's
/// slot"): Dave, admitted as an administrator after the checkpoint in
/// effect.
fn refused_for_a_slot(result: &frasil::Result<EventId>) -> bool {
    matches!(result, Err(Error::NotAllowed(why)) if why.contains("cannot name it"))
}

/// roster.md, 3.15.7, "Proposing": an administrator admitted "from now on"
/// does not propose the first checkpoint over a stub of its base, and asks
/// for nothing on its account.
#[tokio::test]
async fn a_member_from_a_base_does_not_propose_the_first_checkpoint_over_its_base_stubs() {
    let s = scene(Dave::Administrator, HistoryMode::FromNowOn, false).await;
    let proposed = s.dave.engine.propose_checkpoint(s.space).await;
    assert!(refused_over_base(&proposed), "{proposed:?}");
    let bobs = s.bobs;
    let asks = s
        .dave
        .engine
        .read(&s.space, move |r| r.wanted().contains(&bobs))
        .await
        .unwrap();
    assert!(!asks, "a base stops it: it does not ask for the edit");
}

/// The same with a checkpoint in effect before Bob's edit.
#[tokio::test]
async fn a_member_from_a_base_does_not_propose_a_later_checkpoint_over_its_base_stubs() {
    let s = scene(Dave::Administrator, HistoryMode::FromNowOn, true).await;
    let proposed = s.dave.engine.propose_checkpoint(s.space).await;
    assert!(refused_over_base(&proposed), "{proposed:?}");
}

/// The control: admitted "with history", Dave holds Bob's edit, proposes,
/// and Alice and Carol take his checkpoint. With a checkpoint in effect
/// before he was admitted, the next record would give him no slot entry:
/// he proposes none.
#[tokio::test]
async fn a_member_with_history_proposes_and_full_replicas_take_it() {
    for after_one in [false, true] {
        let s = scene(Dave::Administrator, HistoryMode::WithHistory, after_one).await;
        if after_one {
            let proposed = s.dave.engine.propose_checkpoint(s.space).await;
            assert!(refused_for_a_slot(&proposed), "{proposed:?}");
            continue;
        }
        let c = s.dave.engine.propose_checkpoint(s.space).await.unwrap();
        for other in [&s.alice, &s.carol] {
            carry(&s.dave.engine, &other.engine, s.space).await;
        }
        assert!(valid(&s.dave.engine, s.space, c).await);
        assert!(
            valid(&s.alice.engine, s.space, c).await,
            "after one: {after_one}"
        );
        assert!(
            valid(&s.carol.engine, s.space, c).await,
            "after one: {after_one}"
        );
    }
}

/// roster.md, 3.15.2, "A replica that started from a base": the first
/// checkpoint, whose past names Bob's edit, is held at Dave, an
/// administrator or a writer, and valid at the replicas that hold every
/// event; the same once Dave opens again.
#[tokio::test]
async fn a_member_from_a_base_holds_the_first_checkpoint_pending_not_refused() {
    for dave_is in [Dave::Administrator, Dave::Writer] {
        let s = scene(dave_is, HistoryMode::FromNowOn, false).await;
        let c = s.alice_proposes().await;
        assert!(valid(&s.alice.engine, s.space, c).await);
        assert!(valid(&s.carol.engine, s.space, c).await);
        assert!(held(&s.dave.engine, s.space, c, s.bobs).await);
        let Scene {
            alice,
            dave,
            space,
            bobs,
            ..
        } = s;
        let dave = dave.open_again().await;
        carry(&alice.engine, &dave.engine, space).await;
        assert!(held(&dave.engine, space, c, bobs).await, "opened again");
    }
}

/// The same for a checkpoint with a predecessor in effect at Dave, whose
/// window holds Bob's edit: held, not `BadCheckpoint`, before and after
/// Dave opens again. Where Dave administers, admitted after that
/// predecessor, the next record would give him no slot entry: Alice
/// proposes none.
#[tokio::test]
async fn a_member_from_a_base_holds_a_later_checkpoint_pending_not_refused() {
    for dave_is in [Dave::Administrator, Dave::Writer] {
        let s = scene(dave_is, HistoryMode::FromNowOn, true).await;
        if matches!(dave_is, Dave::Administrator) {
            let proposed = s.alice.engine.propose_checkpoint(s.space).await;
            assert!(refused_for_a_slot(&proposed), "{proposed:?}");
            continue;
        }
        let c = s.alice_proposes().await;
        assert!(valid(&s.alice.engine, s.space, c).await);
        assert!(valid(&s.carol.engine, s.space, c).await);
        assert!(held(&s.dave.engine, s.space, c, s.bobs).await);
        let Scene {
            alice,
            dave,
            space,
            bobs,
            ..
        } = s;
        let dave = dave.open_again().await;
        carry(&alice.engine, &dave.engine, space).await;
        assert!(held(&dave.engine, space, c, bobs).await, "opened again");
    }
}

/// A full replica's verdicts are unchanged: Carol and Alice hold every
/// event, and the checkpoint takes effect at both where Dave is a writer,
/// outside the electorate.
#[tokio::test]
async fn full_replicas_take_the_checkpoint_a_member_from_a_base_holds() {
    for after_one in [false, true] {
        let s = scene(Dave::Writer, HistoryMode::FromNowOn, after_one).await;
        let c = s.alice_proposes().await;
        carry(&s.alice.engine, &s.carol.engine, s.space).await;
        for full in [&s.alice, &s.carol] {
            let chain = full.engine.checkpoint_status(&s.space).await.unwrap();
            assert_eq!(chain.in_effect.map(|id| *id.as_bytes()), Some(c.0));
            assert!(chain.bad.is_empty());
        }
    }
}

/// The checkpoint after one Dave holds is held too, not refused for a
/// predecessor that is not valid: Dave does not know it void. Dave writes,
/// so the first takes effect without his vote.
#[tokio::test]
async fn a_member_from_a_base_holds_the_successor_of_a_held_checkpoint_pending() {
    for after_one in [false, true] {
        let s = scene(Dave::Writer, HistoryMode::FromNowOn, after_one).await;
        let c = s.alice_proposes().await;
        let next = s.alice_proposes_again().await;
        assert!(held(&s.dave.engine, s.space, c, s.bobs).await);
        assert!(held(&s.dave.engine, s.space, next, s.bobs).await);
        assert!(valid(&s.carol.engine, s.space, next).await);
        let Scene {
            alice,
            dave,
            space,
            bobs,
            ..
        } = s;
        let dave = dave.open_again().await;
        carry(&alice.engine, &dave.engine, space).await;
        assert!(held(&dave.engine, space, next, bobs).await, "opened again");
    }
}

/// A held checkpoint is judged again as the member's view changes: Dave,
/// removed and admitted again "with history", is entitled to the space's
/// past, takes Bob's edit in its stub's place (units.md, 3.9, "A base",
/// "Entitled to the past"), and finds the checkpoint and its successor
/// valid.
#[tokio::test]
async fn a_member_from_a_base_judges_the_held_checkpoint_again_once_it_holds_the_unit() {
    for after_one in [false, true] {
        let s = scene(Dave::Writer, HistoryMode::FromNowOn, after_one).await;
        let c = s.alice_proposes().await;
        let next = s.alice_proposes_again().await;
        assert!(held(&s.dave.engine, s.space, c, s.bobs).await);
        assert!(held(&s.dave.engine, s.space, next, s.bobs).await);
        let dave = s.dave.engine.device_id();
        s.alice
            .engine
            .remove(s.space, frasil_space::MemberRef::device(dave))
            .await
            .unwrap();
        carry(&s.alice.engine, &s.dave.engine, s.space).await;
        s.alice
            .engine
            .grant_device(
                s.space,
                s.dave.engine.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        for _ in 0..3 {
            carry(&s.alice.engine, &s.dave.engine, s.space).await;
        }
        let bobs = s.bobs;
        let holds = s
            .dave
            .engine
            .read(&s.space, move |r| r.log().unwrap().contains(bobs))
            .await
            .unwrap();
        assert!(holds, "after one: {after_one}");
        assert!(
            valid(&s.dave.engine, s.space, c).await,
            "after one: {after_one}"
        );
        assert!(
            valid(&s.dave.engine, s.space, next).await,
            "after one: {after_one}"
        );
    }
}

/// roster.md, 3.15.7, "Proposing": a stub of the base that precedes the
/// checkpoint in effect is outside the next record's window. Bob's edit
/// lies before Alice's checkpoint and Dave's base; Bob's next edit, after
/// both, names it as its `prev`. Dave's base does not stop his proposal:
/// it is refused only later, at the record's slot entries, as he was
/// admitted as an administrator after that checkpoint and the next record
/// would give him no slot entry (3.15.7, "A record that leaves out an
/// administrator's slot").
#[tokio::test]
async fn a_member_from_a_base_proposes_over_a_base_stub_before_the_checkpoint_in_effect() {
    let alice = Device::create(1).await;
    let bob = Device::create(2).await;
    let carol = Device::create(3).await;
    let dave = Device::create(4).await;
    let space = alice.engine.create_space().await.unwrap();
    for other in [&bob, &carol] {
        alice
            .engine
            .grant_device(
                space,
                other.engine.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let doc = alice.engine.new_document().unwrap();
    write(&alice.engine, space, &doc, "0").await;
    carry(&alice.engine, &bob.engine, space).await;
    let bobs = write(&bob.engine, space, &doc, " b").await;
    carry(&bob.engine, &alice.engine, space).await;
    alice.engine.propose_checkpoint(space).await.unwrap();
    alice.engine.acknowledge_checkpoint(space).await.unwrap();
    let admitting = alice
        .engine
        .grant_administrator(
            space,
            dave.engine.public_keys().clone(),
            10,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice
        .engine
        .newcomer_snapshot(&space, admitting)
        .await
        .unwrap();
    dave.engine.follow(space).await;
    dave.engine
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    let _ = dave.engine.enrol(&space).await;
    for _ in 0..2 {
        carry(&alice.engine, &dave.engine, space).await;
        carry(&dave.engine, &alice.engine, space).await;
    }
    carry(&alice.engine, &bob.engine, space).await;
    let next = write(&bob.engine, space, &doc, " b2").await;
    for other in [&alice, &carol, &dave] {
        carry(&bob.engine, &other.engine, space).await;
    }
    carry(&alice.engine, &carol.engine, space).await;
    let (stub, holds_next) = dave
        .engine
        .read(&space, move |r| {
            let log = r.log().expect("the log");
            (
                log.stub(bobs).is_some() && !log.contains(bobs),
                log.contains(next),
            )
        })
        .await
        .unwrap();
    assert!(stub && holds_next);
    let proposed = dave.engine.propose_checkpoint(space).await;
    assert!(refused_for_a_slot(&proposed), "{proposed:?}");
}
