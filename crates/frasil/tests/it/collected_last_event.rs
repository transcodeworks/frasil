//! A device's own last event under a settled snapshot (units.md, 3.7
//! Collecting, "At a replica"): its next event names it as `prev`, so the
//! device keeps it while it keeps no signed stub for it. Opened again
//! after collecting, it writes on, with a checkpoint in the space or
//! none, and what it writes shows at once and reaches the other members.
//!
//! Names: Alice administers the space and compacts the document. Bob
//! writes one unit, " two", which only Alice's next unit names; her
//! snapshot covers both.
#![cfg(feature = "adapter-loro")]

use crate::compacted_reopen::{Stored, append, carry, clock, durable, grant, objects, read};
use frasil::advanced::{Engine, ManualClock};
use frasil::{
    CheckpointPolicy, Device, Error, Options, Result, SpaceId, WriteRefusal, WriteState, WriteWait,
};
use frasil_events::EventId;
use frasil_space::MemberRef;
use frasil_units::stream::Opening;
use std::sync::Arc;

const DAY: u64 = 86_400;

/// The space a scene runs in.
#[derive(Clone, Copy)]
enum Kind {
    /// An ordinary space.
    Ordinary,
    /// Restricted under another space that grants Bob.
    #[cfg(feature = "ext-restricted-spaces")]
    Restricted,
}

/// Every event of the space both ways, twice, so that what a device signs
/// on arrival travels too.
async fn sync(a: &Engine, b: &Engine, space: EventId) {
    for _ in 0..2 {
        carry(a, b, space).await;
        carry(b, a, space).await;
    }
}

/// A scene: both devices, where Bob opens again from, the space, the
/// document, Bob's last unit, and the clock.
struct Scene {
    alice: Engine,
    bob: Engine,
    at: Stored,
    at_alice: Stored,
    space: EventId,
    doc: Opening,
    last: EventId,
    clock: Arc<ManualClock>,
}

/// Alice's space with Bob at `write`, a document "Draft two!?" whose
/// " two" is Bob's last unit. With `between`, Alice's "!" names it and her
/// snapshot covers both, so no stub stands for it; without, her snapshot
/// unit names it and carries its stub.
async fn scene(kind: Kind, between: bool) -> Scene {
    let clock = clock();
    let (alice, at_alice) = Stored::create(1, &clock).await;
    let (bob, at) = Stored::create(2, &clock).await;
    let space = match kind {
        Kind::Ordinary => alice.create_space().await.unwrap(),
        #[cfg(feature = "ext-restricted-spaces")]
        Kind::Restricted => {
            let above = alice.create_space().await.unwrap();
            grant(&alice, above, &bob).await;
            carry(&alice, &bob, above).await;
            alice.create_restricted(above).await.unwrap()
        }
    };
    grant(&alice, space, &bob).await;
    carry(&alice, &bob, space).await;
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "Draft").await;
    carry(&alice, &bob, space).await;
    append(&bob, space, &doc, " two").await;
    let last = last_of(&bob, space).await;
    sync(&alice, &bob, space).await;
    if between {
        append(&alice, space, &doc, "!").await;
    }
    alice.compact(space, doc.stream()).await.unwrap();
    append(&alice, space, &doc, "?").await;
    sync(&alice, &bob, space).await;
    Scene {
        alice,
        bob,
        at,
        at_alice,
        space,
        doc,
        last,
        clock,
    }
}

/// The device's own latest event in the space.
async fn last_of(device: &Engine, space: EventId) -> EventId {
    let me = device.device_id();
    device
        .read(&space, |r| r.log().and_then(|log| log.latest(&me)))
        .await
        .unwrap()
        .expect("an event of its own")
}

/// Alice's checkpoint of the space, in effect at both.
async fn checkpoint(scene: &Scene) {
    let c = scene.alice.propose_checkpoint(scene.space).await.unwrap();
    sync(&scene.alice, &scene.bob, scene.space).await;
    let at_bob = scene
        .bob
        .checkpoint_status(&scene.space)
        .await
        .unwrap()
        .in_effect;
    assert_eq!(at_bob.map(|id| *id.as_bytes()), Some(c.0));
}

/// Bob collects once the snapshot settled and is opened again from his
/// store. Returns what he collected.
async fn collect_and_reopen(scene: &mut Scene) -> Vec<EventId> {
    durable(&scene.bob, scene.space).await;
    scene.clock.advance(8 * DAY);
    let gone = scene.bob.collect(scene.space).await.unwrap();
    assert!(!gone.is_empty(), "the cover is collected");
    durable(&scene.bob, scene.space).await;
    let bob = scene.at.open().await;
    drop(std::mem::replace(&mut scene.bob, bob));
    gone
}

/// Bob writes `word` to the document.
async fn write(scene: &Scene, word: &str) -> Result<EventId> {
    scene
        .bob
        .edit_document(scene.space, &scene.doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), word).unwrap();
        })
        .await
}

/// Bob's write after collecting and opening again goes through, shows at
/// his device before any sync, and reaches Alice.
async fn writes_on(scene: &Scene, expected: &str) {
    let written: std::result::Result<EventId, Error> = write(scene, "#").await;
    assert!(written.is_ok(), "Bob writes: {written:?}");
    assert_eq!(read(&scene.bob, scene.space, &scene.doc).await, expected);
    sync(&scene.alice, &scene.bob, scene.space).await;
    assert_eq!(read(&scene.alice, scene.space, &scene.doc).await, expected);
    assert_eq!(read(&scene.bob, scene.space, &scene.doc).await, expected);
}

async fn kept_under_a_checkpoint(kind: Kind) {
    let mut scene = scene(kind, true).await;
    checkpoint(&scene).await;
    let gone = collect_and_reopen(&mut scene).await;
    assert!(!gone.contains(&scene.last), "Bob keeps his last unit");
    writes_on(&scene, "Draft two!?#").await;
}

#[tokio::test]
async fn a_device_that_collected_writes_on_after_opening_again_under_a_checkpoint() {
    kept_under_a_checkpoint(Kind::Ordinary).await;
}

#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn a_device_that_collected_writes_on_in_a_restricted_space_under_a_checkpoint() {
    kept_under_a_checkpoint(Kind::Restricted).await;
}

/// The same once Bob forgot the checkpoint's past before he collected.
#[tokio::test]
async fn a_device_that_forgot_and_collected_writes_on_after_opening_again() {
    let mut scene = scene(Kind::Ordinary, true).await;
    checkpoint(&scene).await;
    durable(&scene.bob, scene.space).await;
    assert!(
        scene
            .bob
            .forget_before_checkpoint(scene.space)
            .await
            .unwrap()
            > 0
    );
    let gone = collect_and_reopen(&mut scene).await;
    assert!(!gone.contains(&scene.last), "Bob keeps his last unit");
    writes_on(&scene, "Draft two!?#").await;
}

/// With no checkpoint in the space, what Bob writes after collecting and
/// opening again shows at his device at once: it waits for no parent.
#[tokio::test]
async fn what_a_device_writes_after_collecting_shows_at_once() {
    let mut scene = scene(Kind::Ordinary, true).await;
    let gone = collect_and_reopen(&mut scene).await;
    assert!(!gone.contains(&scene.last), "Bob keeps his last unit");
    let asked = scene.bob.read(&scene.space, |r| r.wanted()).await.unwrap();
    assert!(asked.is_empty(), "he asks for nothing he holds: {asked:?}");
    writes_on(&scene, "Draft two!?#").await;
    let waiting = scene.bob.read(&scene.space, |r| r.wanted()).await.unwrap();
    assert!(waiting.is_empty(), "nothing waits for a parent");
}

/// Bob's last unit ends a run of his own units, each of which names the
/// one before as `prev`, and Alice's snapshot covers them with no stub
/// for any: Bob keeps the run with his last unit, which places on it
/// when he opens again.
#[tokio::test]
async fn a_device_keeps_the_units_of_its_own_that_its_last_unit_rests_on() {
    let clock = clock();
    let (alice, at_alice) = Stored::create(1, &clock).await;
    let (bob, at) = Stored::create(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob).await;
    carry(&alice, &bob, space).await;
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "Draft").await;
    carry(&alice, &bob, space).await;
    let mut run = Vec::new();
    for word in [" one", " two", " three"] {
        append(&bob, space, &doc, word).await;
        run.push(last_of(&bob, space).await);
    }
    sync(&alice, &bob, space).await;
    append(&alice, space, &doc, "!").await;
    alice.compact(space, doc.stream()).await.unwrap();
    append(&alice, space, &doc, "?").await;
    sync(&alice, &bob, space).await;
    let mut scene = Scene {
        alice,
        bob,
        at,
        at_alice,
        space,
        doc,
        last: run[2],
        clock,
    };
    let gone = collect_and_reopen(&mut scene).await;
    for id in &run {
        assert!(!gone.contains(id), "Bob keeps the run");
        assert!(holds(&scene.bob, scene.space, *id).await, "placed again");
    }
    writes_on(&scene, "Draft one two three!?#").await;
}

/// Alice collected Bob's last unit too. Bob, who kept it, serves it with
/// his next edit, which shows at Alice.
#[tokio::test]
async fn the_author_serves_its_last_unit_to_a_member_that_collected_it() {
    let mut scene = scene(Kind::Ordinary, true).await;
    durable(&scene.alice, scene.space).await;
    scene.clock.advance(8 * DAY);
    let by_alice = scene.alice.collect(scene.space).await.unwrap();
    assert!(
        by_alice.contains(&scene.last),
        "Alice, who did not write it, collects Bob's last unit"
    );
    let gone = collect_and_reopen(&mut scene).await;
    assert!(!gone.contains(&scene.last), "Bob keeps his last unit");
    writes_on(&scene, "Draft two!?#").await;
}

/// A last unit the snapshot unit names carries a signed stub there: Bob
/// collects it, and writes on from the stub.
#[tokio::test]
async fn a_last_unit_a_signed_stub_stands_for_is_collected() {
    let mut scene = scene(Kind::Ordinary, false).await;
    checkpoint(&scene).await;
    let gone = collect_and_reopen(&mut scene).await;
    assert!(gone.contains(&scene.last), "the stub stands for it");
    let asked = scene.bob.read(&scene.space, |r| r.wanted()).await.unwrap();
    assert!(!asked.contains(&scene.last), "and he does not ask for it");
    writes_on(&scene, "Draft two?#").await;
}

/// Runs sync sessions between two devices until neither has anything to
/// send, every message encoded and read again as a connection would carry
/// it. Returns the IDs each asked the other for by `Want`, `a`'s first.
async fn converge(a: &Engine, b: &Engine, space: EventId) -> (Vec<EventId>, Vec<EventId>) {
    use frasil::advanced::Acknowledger;
    use frasil::advanced::sync::SyncSession;
    use frasil_units::messages::{Message, SyncMessage};
    fn asked(messages: &[SyncMessage], into: &mut Vec<EventId>) {
        for message in messages {
            if let Message::Want { ids, .. } = &message.message {
                into.extend(ids.iter().copied());
            }
        }
    }
    let (mut asked_by_a, mut asked_by_b) = (Vec::new(), Vec::new());
    let (mut at_a, mut at_b) = (SyncSession::new(space), SyncSession::new(space));
    let mut to_b = a.sync_start(&mut at_a).await.unwrap();
    let mut to_a = b.sync_start(&mut at_b).await.unwrap();
    for _ in 0..32 {
        asked(&to_b, &mut asked_by_a);
        asked(&to_a, &mut asked_by_b);
        if to_a.is_empty() && to_b.is_empty() {
            return (asked_by_a, asked_by_b);
        }
        let mut next_to_a = Vec::new();
        for message in std::mem::take(&mut to_b) {
            let message = frasil::advanced::intake::read_sync(&message.encode())
                .unwrap()
                .unwrap();
            next_to_a.extend(
                b.sync_receive(&mut at_b, Acknowledger::Member(a.device_id().0), message)
                    .await
                    .unwrap(),
            );
        }
        let mut next_to_b = Vec::new();
        for message in std::mem::take(&mut to_a) {
            let message = frasil::advanced::intake::read_sync(&message.encode())
                .unwrap()
                .unwrap();
            next_to_b.extend(
                a.sync_receive(&mut at_a, Acknowledger::Member(b.device_id().0), message)
                    .await
                    .unwrap(),
            );
        }
        to_a = next_to_a;
        to_b = next_to_b;
    }
    panic!("the sessions did not settle");
}

/// Whether the device's log holds the event.
async fn holds(device: &Engine, space: EventId, id: EventId) -> bool {
    device
        .read(&space, |r| r.log().is_some_and(|log| log.contains(id)))
        .await
        .unwrap()
}

/// The units the device's log holds in the space, placed or waiting.
async fn units_held(device: &Engine, space: EventId) -> usize {
    device
        .read(&space, |r| {
            r.log().map_or(0, |log| {
                log.events()
                    .chain(log.pending())
                    .filter(|e| e.kind() == frasil_events::kind::UNIT)
                    .count()
            })
        })
        .await
        .unwrap()
}

/// The scene of [`scene`], with Bob collecting his last unit as a client
/// without the rule that keeps it did, opened again from that store.
async fn stuck(kind: Kind, checkpointed: bool) -> Scene {
    let mut scene = scene(kind, true).await;
    if checkpointed {
        checkpoint(&scene).await;
    }
    scene.bob.collect_own_last_event(true);
    let gone = collect_and_reopen(&mut scene).await;
    assert!(gone.contains(&scene.last), "Bob collected his last unit");
    assert!(!holds(&scene.bob, scene.space, scene.last).await);
    scene
}

/// The device's write state in the space, and whether it is write-ready.
async fn write_state(device: &Engine, space: EventId) -> (WriteState, bool) {
    let device = Device::from_engine(device.clone(), Options::new()).unwrap();
    let space = device.space(SpaceId::from_bytes(space.0)).await.unwrap();
    (
        space.write_state().await.unwrap(),
        space.is_write_ready().await,
    )
}

/// A device whose store lost its own last unit asks a member for it in a
/// sync session, and writes on once it holds it again. It asks no more
/// once it holds it, and holds it once opened again.
async fn heals_from_a_member(kind: Kind, checkpointed: bool) {
    let mut scene = stuck(kind, checkpointed).await;
    if checkpointed {
        // Bob cannot tell which checkpoints his next unit follows without
        // his own last one: he is told that his edits wait for it.
        assert_eq!(
            write_state(&scene.bob, scene.space).await,
            (WriteState::Waiting(WriteWait::OwnChanges), false)
        );
        let written = write(&scene, "#").await;
        assert!(
            matches!(
                written,
                Err(Error::NotAllowed(
                    "the device waits for a parent of the event it signs"
                ))
            ),
            "{written:?}"
        );
    }
    let (_, asked) = converge(&scene.alice, &scene.bob, scene.space).await;
    assert!(asked.contains(&scene.last), "Bob asks for his last unit");
    assert!(holds(&scene.bob, scene.space, scene.last).await, "healed");
    assert_eq!(
        write_state(&scene.bob, scene.space).await,
        (WriteState::Ready, true)
    );
    let (_, asked) = converge(&scene.alice, &scene.bob, scene.space).await;
    assert!(!asked.contains(&scene.last), "asked no more: {asked:?}");
    durable(&scene.bob, scene.space).await;
    let bob = scene.at.open().await;
    drop(std::mem::replace(&mut scene.bob, bob));
    assert!(holds(&scene.bob, scene.space, scene.last).await, "kept");
    let (_, asked) = converge(&scene.alice, &scene.bob, scene.space).await;
    assert!(!asked.contains(&scene.last), "asked no more: {asked:?}");
    writes_on(&scene, "Draft two!?#").await;
}

#[tokio::test]
async fn a_device_that_lost_its_last_unit_heals_from_a_member_under_a_checkpoint() {
    heals_from_a_member(Kind::Ordinary, true).await;
}

#[tokio::test]
async fn a_device_that_lost_its_last_unit_heals_from_a_member() {
    heals_from_a_member(Kind::Ordinary, false).await;
}

#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn a_device_that_lost_its_last_unit_heals_in_a_restricted_space() {
    heals_from_a_member(Kind::Restricted, true).await;
}

/// With no checkpoint in the space, a device whose store lost its last
/// unit signs its next edit, which waits at the device for that parent.
/// Once a member serves the unit, the edit places at the device and at
/// the member, and nothing shows the author as forked.
#[tokio::test]
async fn an_edit_that_waited_for_the_last_unit_places_once_it_returns() {
    let scene = stuck(Kind::Ordinary, false).await;
    write(&scene, "#").await.unwrap();
    let before = read(&scene.bob, scene.space, &scene.doc).await;
    assert_eq!(before, "Draft two!?", "the edit waits at its author");
    let (_, asked) = converge(&scene.alice, &scene.bob, scene.space).await;
    assert!(asked.contains(&scene.last), "Bob asks for his last unit");
    assert!(holds(&scene.bob, scene.space, scene.last).await, "healed");
    converge(&scene.alice, &scene.bob, scene.space).await;
    for device in [&scene.alice, &scene.bob] {
        assert_eq!(read(device, scene.space, &scene.doc).await, "Draft two!?#");
        let bob = scene.bob.device_id();
        let forked = device.read(&scene.space, |r| r.forked(&bob)).await;
        assert!(!forked.unwrap(), "one event at each `seq`");
        let waiting = device.read(&scene.space, |r| r.wanted()).await.unwrap();
        assert!(waiting.is_empty(), "nothing waits: {waiting:?}");
    }
}

/// Where no member it syncs with holds the unit, the device asks each
/// once each time it opens, and stays as it is.
#[tokio::test]
async fn a_device_whose_last_unit_nobody_holds_asks_each_member_once() {
    let mut scene = stuck(Kind::Ordinary, true).await;
    durable(&scene.alice, scene.space).await;
    let gone = scene.alice.collect(scene.space).await.unwrap();
    assert!(gone.contains(&scene.last), "Alice collects it too");
    let alice = scene.at_alice.open().await;
    drop(std::mem::replace(&mut scene.alice, alice));
    let (_, asked) = converge(&scene.alice, &scene.bob, scene.space).await;
    assert!(asked.contains(&scene.last), "Bob asks Alice");
    let (_, asked) = converge(&scene.alice, &scene.bob, scene.space).await;
    assert!(!asked.contains(&scene.last), "and not again: {asked:?}");
    assert!(!holds(&scene.bob, scene.space, scene.last).await);
    assert!(write(&scene, "#").await.is_err());
}

/// A device with a store of its own, which it can be opened again from,
/// under a checkpoint policy given again at each open.
struct Reopenable {
    platform: frasil::advanced::Platform,
    sealed: Vec<u8>,
    key: u8,
    policy: CheckpointPolicy,
}

impl Reopenable {
    async fn create(key: u8, clock: &Arc<ManualClock>, policy: CheckpointPolicy) -> (Engine, Self) {
        use frasil::advanced::{AdapterRegistry, Clock, MemorySlot, MemoryStore, Platform};
        let store: Arc<dyn frasil_store::Store> = Arc::new(MemoryStore::new());
        let slot: Arc<dyn frasil_store::DeviceBoundSlot> = Arc::new(MemorySlot::new());
        let platform = Platform::new(store, slot).with_clock(clock.clone() as Arc<dyn Clock>);
        let (engine, sealed) = Engine::create(
            platform.clone(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        engine.set_checkpoint_policy(policy);
        let at = Self {
            platform,
            sealed: sealed.to_vec(),
            key,
            policy,
        };
        (engine, at)
    }

    async fn open(&self) -> Engine {
        let engine = Engine::open(
            self.platform.clone(),
            &self.sealed,
            &[self.key; 32],
            frasil::advanced::AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        engine.set_checkpoint_policy(self.policy);
        engine
    }
}

/// One pass of a device's upkeep, as the client runs it in the background.
async fn upkeep(device: &Engine) {
    let _ = device.maintain_all().await;
}

/// Members sync in sessions and objects travel by their own routes
/// (transport.md), a peer acknowledges what each sends, and each runs its
/// upkeep.
async fn settle(alice: &Engine, bob: &Engine, space: EventId) {
    converge(alice, bob, space).await;
    objects(alice, bob, space).await;
    objects(bob, alice, space).await;
    for device in [alice, bob] {
        upkeep(device).await;
        durable(device, space).await;
    }
    converge(alice, bob, space).await;
}

/// Where a checkpoint comes in a scene of [`under`].
#[derive(Clone, Copy, Debug)]
enum Checkpoint {
    /// None.
    No,
    /// Alice proposes one while Carol, who administers too, is away, so it
    /// waits for her vote while Bob collects.
    Waiting,
    /// Alice proposes one once Bob collected and was opened again.
    After,
}

/// [`under`] the default policy, which proposes and forgets nothing.
async fn under_defaults(kind: Kind, checkpoint: Checkpoint) -> usize {
    under(CheckpointPolicy::default(), kind, checkpoint).await
}

/// `policy` and nothing an application would not do: Bob writes one unit,
/// Alice writes over it and compacts, and time passes with the upkeep
/// running; a checkpoint comes as `checkpoint` says. Bob is opened again,
/// writes on, and what he writes shows at once and reaches Alice. Returns
/// the units Bob holds once opened again.
async fn under(policy: CheckpointPolicy, kind: Kind, checkpoint: Checkpoint) -> usize {
    let clock = clock();
    let (alice, _) = Reopenable::create(1, &clock, policy).await;
    let (bob, at) = Reopenable::create(2, &clock, policy).await;
    let (carol, _) = Reopenable::create(3, &clock, policy).await;
    let space = match kind {
        Kind::Ordinary => alice.create_space().await.unwrap(),
        #[cfg(feature = "ext-restricted-spaces")]
        Kind::Restricted => {
            let above = alice.create_space().await.unwrap();
            grant(&alice, above, &bob).await;
            carry(&alice, &bob, above).await;
            alice.create_restricted(above).await.unwrap()
        }
    };
    grant(&alice, space, &bob).await;
    if matches!(checkpoint, Checkpoint::Waiting) {
        alice
            .grant_administrator(
                space,
                carol.public_keys().clone(),
                1,
                frasil_space::HistoryMode::WithHistory,
                frasil_space::Via::Code,
            )
            .await
            .unwrap();
    }
    drop(carol);
    carry(&alice, &bob, space).await;
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "Draft").await;
    settle(&alice, &bob, space).await;
    append(&bob, space, &doc, " two").await;
    let last = last_of(&bob, space).await;
    settle(&alice, &bob, space).await;
    append(&alice, space, &doc, "!").await;
    alice.compact(space, doc.stream()).await.unwrap();
    append(&alice, space, &doc, "?").await;
    settle(&alice, &bob, space).await;
    if matches!(checkpoint, Checkpoint::Waiting) {
        alice.propose_checkpoint(space).await.unwrap();
        settle(&alice, &bob, space).await;
        let status = bob.checkpoint_status(&space).await.unwrap();
        assert!(status.in_effect.is_none() && !status.pending.is_empty());
    }
    for _ in 0..3 {
        clock.advance(3 * DAY);
        settle(&alice, &bob, space).await;
    }
    drop(bob);
    let bob = at.open().await;
    upkeep(&bob).await;
    assert!(holds(&bob, space, last).await, "Bob keeps his last unit");
    let held = units_held(&bob, space).await;
    if matches!(checkpoint, Checkpoint::Waiting) {
        let status = bob.checkpoint_status(&space).await.unwrap();
        assert!(status.in_effect.is_none() && !status.pending.is_empty());
    }
    if matches!(checkpoint, Checkpoint::After) {
        let c = alice.propose_checkpoint(space).await.unwrap();
        settle(&alice, &bob, space).await;
        settle(&alice, &bob, space).await;
        let status = bob.checkpoint_status(&space).await.unwrap();
        assert_eq!(status.in_effect.map(|id| *id.as_bytes()), Some(c.0));
        // Bob forgot under it only when the policy forgets.
        assert_eq!(status.forgot, policy.forget);
    }
    let written = bob
        .edit_document(space, &doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), "#").unwrap();
        })
        .await;
    assert!(written.is_ok(), "Bob writes: {written:?}");
    assert_eq!(read(&bob, space, &doc).await, "Draft two!?#");
    converge(&alice, &bob, space).await;
    assert_eq!(read(&alice, space, &doc).await, "Draft two!?#");
    held
}

#[tokio::test]
async fn under_the_default_policy_a_device_writes_on_after_opening_again() {
    under_defaults(Kind::Ordinary, Checkpoint::No).await;
}

#[tokio::test]
async fn under_the_default_policy_a_device_writes_on_beside_a_waiting_checkpoint() {
    under_defaults(Kind::Ordinary, Checkpoint::Waiting).await;
}

#[tokio::test]
async fn under_the_default_policy_a_device_writes_on_under_a_later_checkpoint() {
    under_defaults(Kind::Ordinary, Checkpoint::After).await;
}

#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn under_the_default_policy_a_device_writes_on_in_a_restricted_space() {
    under_defaults(Kind::Restricted, Checkpoint::No).await;
}

#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn under_the_default_policy_a_device_writes_on_in_a_restricted_space_beside_a_waiting_checkpoint()
 {
    under_defaults(Kind::Restricted, Checkpoint::Waiting).await;
}

#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn under_the_default_policy_a_device_writes_on_in_a_restricted_space_under_a_later_checkpoint()
 {
    under_defaults(Kind::Restricted, Checkpoint::After).await;
}

/// Under a policy that forgets, the devices forget under the later
/// checkpoint by themselves, and Bob writes on all the same.
#[tokio::test]
async fn under_a_forgetting_policy_a_device_writes_on_under_a_later_checkpoint() {
    under(
        CheckpointPolicy::AUTOMATIC,
        Kind::Ordinary,
        Checkpoint::After,
    )
    .await;
}

#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn under_a_forgetting_policy_a_device_writes_on_in_a_restricted_space_under_a_later_checkpoint()
 {
    under(
        CheckpointPolicy::AUTOMATIC,
        Kind::Restricted,
        Checkpoint::After,
    )
    .await;
}

/// The units Bob holds in the space once he collected and was opened
/// again, keeping his last unit or, with `collects_own_last`, as a client
/// without that rule: Alice writes `before` units, Bob one, Alice `after`
/// units over it, then she compacts.
async fn held_after_collecting(before: usize, after: usize, collects_own_last: bool) -> usize {
    let clock = clock();
    let (alice, _) = Stored::create(1, &clock).await;
    let (bob, at) = Stored::create(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob).await;
    carry(&alice, &bob, space).await;
    let doc = alice.new_document().unwrap();
    for i in 0..before {
        append(&alice, space, &doc, &format!("a{i} ")).await;
    }
    carry(&alice, &bob, space).await;
    append(&bob, space, &doc, "b ").await;
    sync(&alice, &bob, space).await;
    for i in 0..after {
        append(&alice, space, &doc, &format!("c{i} ")).await;
    }
    alice.compact(space, doc.stream()).await.unwrap();
    append(&alice, space, &doc, "?").await;
    sync(&alice, &bob, space).await;
    durable(&bob, space).await;
    clock.advance(8 * DAY);
    bob.collect_own_last_event(collects_own_last);
    bob.collect(space).await.unwrap();
    durable(&bob, space).await;
    drop(bob);
    units_held(&at.open().await, space).await
}

/// Measures what keeping a device's own last unit costs its store: the
/// units the author holds after collecting, with the rule and without it.
#[tokio::test]
#[ignore = "a measurement"]
async fn units_an_author_keeps_for_its_last_unit() {
    for (before, after) in [(1, 1), (1, 40), (40, 1), (40, 40), (200, 200)] {
        let kept = held_after_collecting(before, after, false).await;
        let without = held_after_collecting(before, after, true).await;
        println!(
            "Alice {before} units, Bob 1, Alice {after} over it: Bob holds {kept} units, {without} without the rule"
        );
    }
    let checkpoints = [Checkpoint::No, Checkpoint::Waiting, Checkpoint::After];
    for checkpoint in checkpoints {
        let held = under_defaults(Kind::Ordinary, checkpoint).await;
        println!("defaults, ordinary, checkpoint {checkpoint:?}: Bob holds {held} units");
    }
    #[cfg(feature = "ext-restricted-spaces")]
    for checkpoint in checkpoints {
        let held = under_defaults(Kind::Restricted, checkpoint).await;
        println!("defaults, restricted, checkpoint {checkpoint:?}: Bob holds {held} units");
    }
}

/// Bob, removed from the space, holds no key of the state after his
/// removal: he is told that he is no member, which no wait ends, and not
/// that he waits to open the space.
#[tokio::test]
async fn a_removed_device_is_told_it_is_no_member() {
    let scene = scene(Kind::Ordinary, true).await;
    scene
        .alice
        .remove(scene.space, MemberRef::device(scene.bob.device_id()))
        .await
        .unwrap();
    carry(&scene.alice, &scene.bob, scene.space).await;
    assert_eq!(
        write_state(&scene.bob, scene.space).await,
        (WriteState::Refused(WriteRefusal::NotMember), true)
    );
    let written = write(&scene, "#").await;
    assert!(matches!(written, Err(Error::NotAllowed(_))), "{written:?}");
}
