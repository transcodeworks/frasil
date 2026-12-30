//! A checkpoint that waits for votes while one of its administrators is
//! away, with nothing missing. With none in effect, the view counts what
//! follows it (roster.md, 3.15.5, "Verdicts"), and a device that follows it
//! seals under the current state of its world (3.15.7, "Following"): a
//! member removed after the checkpoint is out of the roster, the levels and
//! the keys at once, and reads nothing written after the removal, in the
//! space and in a restricted space below it. Also a member lowered to
//! `read`, a guest whose session ends, a partial device, a checkpoint
//! beside a key change or after one in effect, two checkpoints that wait at
//! once, one that takes effect while edits are in flight, and the removal
//! of the administrator the checkpoint waits for.
#![cfg(feature = "adapter-loro")]

use frasil::advanced::platform::ManualClock;
use frasil::advanced::{AdapterRegistry, Engine, Platform, Random};
use frasil::{CheckpointPolicy, Device, Event, Options, SpaceId};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::collections::BTreeSet;
use std::sync::Arc;

#[cfg(any(
    feature = "ext-restricted-spaces",
    feature = "ext-guests",
    feature = "partial-replicas"
))]
async fn device(key: u8) -> Engine {
    device_on(key, Platform::memory()).await
}

async fn device_on(key: u8, platform: Platform) -> Engine {
    let (device, _) = Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .unwrap();
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

/// Randomness drawn from a seed, so that a scene's space IDs, keys and
/// event IDs, and with them every rank order, are the same on every run.
struct Seeded {
    seed: [u8; 32],
    drawn: std::sync::Mutex<u64>,
}

impl Seeded {
    fn new(seed: u64, device: u8) -> Self {
        let mut bytes = [device; 32];
        bytes[..8].copy_from_slice(&seed.to_be_bytes());
        Self {
            seed: bytes,
            drawn: std::sync::Mutex::new(0),
        }
    }
}

impl Random for Seeded {
    fn fill(&self, out: &mut [u8]) -> frasil::Result<()> {
        let mut drawn = self.drawn.lock().unwrap();
        for chunk in out.chunks_mut(32) {
            *drawn += 1;
            let block = frasil_crypto::primitives::sha256(&[&self.seed, &drawn.to_be_bytes()]);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

/// A platform on `clock`, drawing from `seed` when one is given.
fn platform_on(clock: &Arc<ManualClock>, seed: Option<u64>, key: u8) -> Platform {
    let platform = Platform::memory().with_clock(clock.clone());
    match seed {
        Some(seed) => platform.with_random(Arc::new(Seeded::new(seed, key))),
        None => platform,
    }
}

async fn write(device: &Engine, space: EventId, doc: &Opening, line: &str) {
    assert!(try_write(device, space, doc, line).await, "{line}");
}

/// Writes `line`, or returns false when the space refuses the unit.
async fn try_write(device: &Engine, space: EventId, doc: &Opening, line: &str) -> bool {
    device
        .edit_document(space, doc, |doc| {
            // A change carries its writer's wall clock, which the scene's
            // clock does not drive: a fixed one keeps a seeded scene's
            // events the same on every run.
            doc.set_next_commit_timestamp(1_800_000_000);
            doc.get_text("body").insert(0, line).unwrap();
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

async fn grant(by: &Engine, to: &Engine, space: EventId, level: Level) {
    let keys = to.public_keys().clone();
    let history = HistoryMode::WithHistory;
    match level {
        Level::Administer => by
            .grant_administrator(space, keys, 10, history, Via::Code)
            .await
            .unwrap(),
        _ => by
            .grant_device(space, keys, level, history, Via::Code)
            .await
            .unwrap(),
    };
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

async fn level(at: &Engine, space: EventId, who: &Engine) -> Option<Level> {
    let id = who.device_id();
    at.read(&space, |replica| replica.level_of(&id))
        .await
        .unwrap()
}

async fn holds(device: &Engine, space: EventId, rotation: EventId) -> bool {
    device
        .read(&space, |replica| replica.secrets_held(&rotation))
        .await
        .unwrap()
}

async fn valid(device: &Engine, space: EventId, event: EventId) -> bool {
    device
        .read(&space, |replica| {
            replica
                .status(&event)
                .is_some_and(|status| status.is_valid())
        })
        .await
        .unwrap()
}

async fn in_effect(device: &Engine, space: EventId) -> Option<frasil::CheckpointId> {
    device.checkpoint_status(&space).await.unwrap().in_effect
}

async fn current(device: &Engine, space: EventId) -> Vec<EventId> {
    device
        .read(&space, |replica| {
            replica
                .current()
                .map(|state| state.ids().to_vec())
                .unwrap_or_default()
        })
        .await
        .unwrap()
}

/// Whether the wraps of the events `at` holds give `who` the state `at`
/// seals under, read from the wraps alone, whatever `who`'s own device
/// makes of them: a merged state is given once each of its rotations is
/// (keys.md, "Healing", "What a set of devices derives").
async fn wrapped_current(at: &Engine, space: EventId, who: &Engine) -> bool {
    let state = current(at, space).await;
    let given = who.states_wrapped_for_me(&space, &at.events(&space).await);
    let single: BTreeSet<EventId> = given
        .iter()
        .filter(|set| set.ids().len() == 1)
        .map(|set| set.ids()[0])
        .collect();
    !state.is_empty()
        && (given.iter().any(|set| set.ids() == state.as_slice())
            || state.iter().all(|id| single.contains(id)))
}

/// `at`'s roster, levels and the state it seals under agree that `who` is
/// out: no member, no level, no key of that state on `who`'s device, and
/// none wrapped for it.
async fn agree_out(at: &Engine, space: EventId, who: &Engine, name: &str) {
    let id = who.device_id();
    let (member, level, devices) = at
        .read(&space, |replica| {
            let member = replica
                .roster()
                .members_in()
                .any(|(member, _)| *member == MemberRef::device(id));
            let devices = replica.devices().iter().any(|(device, _)| *device == id);
            (member, replica.level_of(&id), devices)
        })
        .await
        .unwrap();
    assert!(!member, "{name}: the roster still holds them");
    assert_eq!(level, None, "{name}: they keep a level");
    assert!(!devices, "{name}: they still reach the space");
    let state = current(at, space).await;
    assert!(!state.is_empty(), "{name}: no current state");
    let mut lacks = false;
    for rotation in state {
        lacks |= !holds(who, space, rotation).await;
    }
    assert!(lacks, "{name} seals under a state they hold");
    assert!(
        !wrapped_current(at, space, who).await,
        "{name} seals under a state wrapped for them"
    );
}

/// Alice, Carol and Erin administer, Bob writes, in a space whose
/// administrators all hold everything. Their clocks move together, by hand.
struct Scene {
    alice: Engine,
    bob: Engine,
    carol: Engine,
    erin: Engine,
    space: EventId,
    doc: Opening,
    clock: Arc<ManualClock>,
    seed: Option<u64>,
}

async fn scene() -> Scene {
    scene_with(None).await
}

/// The scene, its devices drawing their randomness from `seed` when one is
/// given: then the same scene, with the same rank orders, on every run.
async fn scene_with(seed: Option<u64>) -> Scene {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let on = |key| device_on(key, platform_on(&clock, seed, key));
    let alice = on(1).await;
    let bob = on(2).await;
    let carol = on(3).await;
    let erin = on(5).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, &bob, space, Level::Write).await;
    grant(&alice, &carol, space, Level::Administer).await;
    grant(&alice, &erin, space, Level::Administer).await;
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "before ").await;
    for other in [&bob, &carol, &erin] {
        carry(&alice, other, space).await;
    }
    Scene {
        alice,
        bob,
        carol,
        erin,
        space,
        doc,
        clock,
        seed,
    }
}

impl Scene {
    /// Another device on the scene's clock.
    async fn device(&self, key: u8) -> Engine {
        device_on(key, platform_on(&self.clock, self.seed, key)).await
    }

    /// Upkeep at each of `devices` in turn, the clock moving on a second
    /// between passes, until one of them changes keys: that key change.
    async fn upkeep_heals(&self, devices: &[&Engine]) -> EventId {
        for _ in 0..60 {
            for device in devices {
                if let Some(rotation) = device.maintain(self.space).await.unwrap().rotation {
                    return rotation;
                }
            }
            self.clock.advance(1);
        }
        panic!("no device changes keys");
    }

    /// Upkeep at each of `devices`, over many rank delays, changes no keys.
    async fn no_more_key_changes(&self, devices: &[&Engine]) {
        for _ in 0..4 {
            self.clock.advance(60);
            for device in devices {
                let done = device.maintain(self.space).await.unwrap();
                assert_eq!(done.rotation, None, "a key change: {done:?}");
            }
        }
    }

    /// Alice proposes a checkpoint and Carol votes; Erin is away.
    async fn propose(&self) {
        let (alice, carol, space) = (&self.alice, &self.carol, self.space);
        alice.propose_checkpoint(space).await.unwrap();
        carry(alice, carol, space).await;
        carol.acknowledge_checkpoint(space).await.unwrap();
        carry(carol, alice, space).await;
        carry(alice, &self.bob, space).await;
    }

    /// Erin comes back and votes, and the administrators exchange what
    /// they hold, their pseudonyms' acknowledgements included, until the
    /// checkpoint that waited takes effect everywhere.
    async fn erin_votes(&self) {
        let (alice, carol, erin, space) = (&self.alice, &self.carol, &self.erin, self.space);
        let before = in_effect(alice, space).await;
        for _ in 0..4 {
            for at in [alice, carol, erin] {
                for other in [alice, carol, erin] {
                    carry(other, at, space).await;
                }
                at.acknowledge_checkpoint(space).await.unwrap();
            }
            let mut moved = true;
            for at in [alice, carol, erin] {
                moved &= in_effect(at, space)
                    .await
                    .is_some_and(|c| Some(c) != before);
            }
            if moved {
                return;
            }
        }
        let status = alice.checkpoint_status(&space).await.unwrap();
        panic!("the checkpoint stays waiting: {status:?}");
    }

    /// What each administrator holds in common, as each derives it.
    async fn converged(&self) {
        let space = self.space;
        let first = in_effect(&self.alice, space).await;
        assert!(first.is_some(), "the checkpoint is in effect");
        let roster = self
            .alice
            .read(&space, |replica| replica.roster().clone())
            .await
            .unwrap();
        let devices = self
            .alice
            .read(&space, |replica| replica.devices())
            .await
            .unwrap();
        for other in [&self.carol, &self.erin] {
            assert_eq!(in_effect(other, space).await, first);
            let (theirs, levels) = other
                .read(&space, |replica| {
                    (replica.roster().clone(), replica.devices())
                })
                .await
                .unwrap();
            assert_eq!(theirs, roster);
            assert_eq!(levels, devices);
        }
    }
}

/// What stands when the checkpoint that waits is proposed.
#[derive(Clone, Copy, PartialEq)]
enum Before {
    /// No other checkpoint.
    Nothing,
    /// An earlier checkpoint in effect.
    Checkpoint,
    /// A key change by Carol, beside the checkpoint.
    Rotation,
}

/// Alice proposes a checkpoint, Carol votes, Erin is away. Then Alice
/// removes Bob, and Alice and Carol each write and change keys.
async fn removed_after_a_waiting_checkpoint(before: Before) {
    let scene = scene().await;
    let Scene {
        alice,
        bob,
        carol,
        erin,
        space,
        doc,
        ..
    } = &scene;
    let space = *space;
    if before == Before::Checkpoint {
        // Carol and Erin enrol their pseudonyms first, which then vote
        // for the checkpoint's skeleton cut (roster.md, 3.15.7).
        for other in [carol, erin] {
            other.enrol(&space).await.unwrap();
            carry(other, alice, space).await;
        }
        for other in [bob, carol, erin] {
            carry(alice, other, space).await;
        }
        alice.propose_checkpoint(space).await.unwrap();
        for other in [carol, erin] {
            carry(alice, other, space).await;
            other.acknowledge_checkpoint(space).await.unwrap();
            carry(other, alice, space).await;
        }
        for other in [bob, carol, erin] {
            carry(alice, other, space).await;
        }
        assert!(in_effect(alice, space).await.is_some());
        // The administrators' pseudonyms vote for its cut too.
        for _ in 0..2 {
            for other in [alice, carol, erin] {
                other.acknowledge_checkpoint(space).await.unwrap();
                carry(other, alice, space).await;
                carry(alice, other, space).await;
            }
        }
        for other in [bob, carol, erin] {
            carry(alice, other, space).await;
        }
        write(alice, space, doc, "between ").await;
    }
    let standing = in_effect(alice, space).await;
    if before == Before::Rotation {
        carol.heal(space).await.unwrap();
    }
    scene.propose().await;
    let removal = alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(alice, carol, space).await;

    for (name, writer) in [("Alice", alice), ("Carol", carol)] {
        assert_eq!(in_effect(writer, space).await, standing);
        assert!(valid(writer, space, removal).await);
        agree_out(writer, space, bob, name).await;
        let line = format!("SECRET-{name} ");
        write(writer, space, doc, &line).await;
        carry(writer, bob, space).await;
        let read = text(bob, space, doc).await;
        assert!(!read.contains("SECRET"), "{name} wrote for Bob: {read}");
        let rotation = writer.heal(space).await.unwrap();
        carry(writer, bob, space).await;
        assert!(!holds(bob, space, rotation).await, "{name}'s key change");
        carry(alice, carol, space).await;
        carry(carol, alice, space).await;
    }
    // Both that stay read both lines, and so does Erin once she is back and
    // the checkpoint takes effect.
    scene.erin_votes().await;
    scene.converged().await;
    for (name, reader) in [("Alice", alice), ("Carol", carol), ("Erin", erin)] {
        assert_ne!(in_effect(reader, space).await, standing);
        let read = text(reader, space, doc).await;
        assert!(
            read.contains("SECRET-Alice") && read.contains("SECRET-Carol"),
            "{name} reads {read}"
        );
        agree_out(reader, space, bob, name).await;
    }
    write(erin, space, doc, "SECRET-Erin ").await;
    carry(erin, bob, space).await;
    assert!(!text(bob, space, doc).await.contains("SECRET"));
}

#[tokio::test]
async fn a_member_removed_after_a_waiting_checkpoint_reads_nothing_more() {
    removed_after_a_waiting_checkpoint(Before::Nothing).await;
}

#[tokio::test]
async fn a_member_removed_after_a_second_waiting_checkpoint_reads_nothing_more() {
    removed_after_a_waiting_checkpoint(Before::Checkpoint).await;
}

#[tokio::test]
async fn a_member_removed_after_a_checkpoint_beside_a_key_change_reads_nothing_more() {
    removed_after_a_waiting_checkpoint(Before::Rotation).await;
}

/// A member lowered to `read` after a waiting checkpoint has that level
/// at once, and the device seals under the key change the lowering made.
#[tokio::test]
async fn a_member_lowered_after_a_waiting_checkpoint_reads_as_a_reader() {
    let scene = scene().await;
    let (alice, bob, carol, space) = (&scene.alice, &scene.bob, &scene.carol, scene.space);
    scene.propose().await;
    let lowering = alice
        .set_level(space, MemberRef::device(bob.device_id()), Level::Read)
        .await
        .unwrap();
    carry(alice, carol, space).await;
    for (name, at) in [("Alice", alice), ("Carol", carol)] {
        assert!(valid(at, space, lowering).await, "{name}");
        assert_eq!(level(at, space, bob).await, Some(Level::Read), "{name}");
        let state = current(at, space).await;
        assert!(state.contains(&lowering), "{name} seals under {state:?}");
    }
    write(alice, space, &scene.doc, "after ").await;
    carry(alice, bob, space).await;
    assert!(text(bob, space, &scene.doc).await.contains("after"));
    scene.erin_votes().await;
    scene.converged().await;
    for at in [alice, carol, &scene.erin] {
        assert_eq!(level(at, space, bob).await, Some(Level::Read));
    }
}

/// A restricted space reads its parent's levels: a member removed from the
/// parent after a waiting checkpoint gets no key of the restricted space.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn a_restricted_space_gives_no_key_to_a_member_removed_after_a_waiting_checkpoint() {
    let alice = device(1).await;
    let bob = device(2).await;
    let carol = device(3).await;
    let erin = device(5).await;
    let parent = alice.create_space().await.unwrap();
    grant(&alice, &bob, parent, Level::Write).await;
    grant(&alice, &carol, parent, Level::Administer).await;
    grant(&alice, &erin, parent, Level::Administer).await;
    let space = alice.create_restricted(parent).await.unwrap();
    grant(&alice, &bob, space, Level::Write).await;
    grant(&alice, &carol, space, Level::Administer).await;
    for log in [parent, space] {
        for other in [&bob, &carol] {
            carry(&alice, other, log).await;
        }
    }
    alice.propose_checkpoint(parent).await.unwrap();
    carry(&alice, &carol, parent).await;
    carol.acknowledge_checkpoint(parent).await.unwrap();
    carry(&carol, &alice, parent).await;
    alice
        .remove(parent, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, parent).await;
    let doc = alice.new_document().unwrap();
    for (name, at) in [("Alice", &alice), ("Carol", &carol)] {
        assert_eq!(level(at, parent, &bob).await, None, "{name}");
        assert!(in_effect(at, parent).await.is_none());
        let rotation = at.heal(space).await.unwrap();
        write(at, space, &doc, &format!("SECRET-{name} ")).await;
        for log in [parent, space] {
            carry(at, &bob, log).await;
        }
        assert!(!holds(&bob, space, rotation).await, "{name}'s key change");
        assert_eq!(text(&bob, space, &doc).await, "", "{name}");
        carry(at, &alice, space).await;
        carry(at, &carol, space).await;
    }
    assert!(text(&carol, space, &doc).await.contains("SECRET-Alice"));
}

/// A guest whose session ends after a waiting checkpoint is out at once,
/// and reads nothing written after.
#[cfg(feature = "ext-guests")]
#[tokio::test]
async fn a_guest_whose_session_ends_after_a_waiting_checkpoint_reads_nothing_more() {
    let alice = device(1).await;
    let bob = device(2).await;
    let carol = device(3).await;
    let erin = device(5).await;
    let space = alice.create_space().await.unwrap();
    let mut preset = frasil_space::ext_guests::Preset::new(Level::Write, [1; 16]);
    preset.history = HistoryMode::WithHistory;
    preset.via = Via::Code;
    alice
        .grant_guest(space, bob.public_keys().clone(), &preset)
        .await
        .unwrap();
    grant(&alice, &carol, space, Level::Administer).await;
    grant(&alice, &erin, space, Level::Administer).await;
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "before ").await;
    for other in [&bob, &carol, &erin] {
        carry(&alice, other, space).await;
    }
    assert!(text(&bob, space, &doc).await.contains("before"));
    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &carol, space).await;
    carol.acknowledge_checkpoint(space).await.unwrap();
    carry(&carol, &alice, space).await;
    let ended = alice.end_session(space, &[1; 16]).await.unwrap();
    carry(&alice, &carol, space).await;
    for (name, at) in [("Alice", &alice), ("Carol", &carol)] {
        for event in &ended {
            assert!(valid(at, space, *event).await, "{name}");
        }
        agree_out(at, space, &bob, name).await;
        write(at, space, &doc, &format!("SECRET-{name} ")).await;
        carry(at, &bob, space).await;
        assert!(!text(&bob, space, &doc).await.contains("SECRET"), "{name}");
        carry(at, &alice, space).await;
        carry(at, &carol, space).await;
    }
}

/// A partial device that follows a waiting checkpoint reads the removal
/// after it as a full one does, and seals nothing the removed member reads.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn a_partial_device_seals_nothing_for_a_member_removed_after_a_waiting_checkpoint() {
    let scene = scene().await;
    let (alice, bob, space, doc) = (&scene.alice, &scene.bob, scene.space, &scene.doc);
    let dave = device(4).await;
    grant(alice, &dave, space, Level::Write).await;
    dave.hold_streams_only();
    carry(alice, &dave, space).await;
    dave.hold_stream(space, doc.stream()).await.unwrap();
    carry(alice, &dave, space).await;
    carry(alice, bob, space).await;
    assert!(text(&dave, space, doc).await.contains("before"));
    scene.propose().await;
    let removal = alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(alice, &dave, space).await;
    assert!(valid(&dave, space, removal).await);
    assert!(in_effect(&dave, space).await.is_none());
    agree_out(&dave, space, bob, "Dave").await;
    write(&dave, space, doc, "SECRET-Dave ").await;
    carry(&dave, bob, space).await;
    carry(&dave, alice, space).await;
    assert!(!text(bob, space, doc).await.contains("SECRET"));
    assert!(text(alice, space, doc).await.contains("SECRET-Dave"));
}

/// Erin, the administrator the checkpoint waits for, is removed after it.
/// The removal excuses her (roster.md, 3.15.4), so the checkpoint takes
/// effect with it, and she reads nothing written after.
#[tokio::test]
async fn the_administrator_a_checkpoint_waits_for_is_removed_after_it() {
    let scene = scene().await;
    let (alice, carol, erin, space, doc) = (
        &scene.alice,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    scene.propose().await;
    let removal = alice
        .remove(space, MemberRef::device(erin.device_id()))
        .await
        .unwrap();
    carry(alice, carol, space).await;
    let first = in_effect(alice, space).await;
    assert!(first.is_some());
    assert_eq!(in_effect(carol, space).await, first);
    for (name, at) in [("Alice", alice), ("Carol", carol)] {
        assert!(valid(at, space, removal).await, "{name}");
        agree_out(at, space, erin, name).await;
        write(at, space, doc, &format!("SECRET-{name} ")).await;
        carry(at, erin, space).await;
        assert!(!text(erin, space, doc).await.contains("SECRET"), "{name}");
        carry(alice, carol, space).await;
        carry(carol, alice, space).await;
    }
    for (name, at) in [("Alice", alice), ("Carol", carol)] {
        agree_out(at, space, erin, name).await;
        let read = text(at, space, doc).await;
        assert!(read.contains("SECRET-Alice") && read.contains("SECRET-Carol"));
    }
}

/// Alice writes after the removal while Erin, who has not seen it yet,
/// votes: the checkpoint takes effect with the edits in flight, which stay
/// valid and readable to all that stay.
#[tokio::test]
async fn a_checkpoint_takes_effect_while_edits_after_a_removal_are_in_flight() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    scene.propose().await;
    // Erin holds the checkpoint and Carol's vote, and not what follows.
    carry(alice, erin, space).await;
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    write(alice, space, doc, "SECRET-one ").await;
    erin.acknowledge_checkpoint(space).await.unwrap();
    write(alice, space, doc, "SECRET-two ").await;
    carry(alice, bob, space).await;
    assert!(!text(bob, space, doc).await.contains("SECRET"));
    carry(erin, alice, space).await;
    carry(alice, erin, space).await;
    carry(alice, carol, space).await;
    carry(carol, alice, space).await;
    scene.converged().await;
    for (name, at) in [("Alice", alice), ("Carol", carol), ("Erin", erin)] {
        let read = text(at, space, doc).await;
        assert!(
            read.contains("SECRET-one") && read.contains("SECRET-two"),
            "{name} reads {read}"
        );
        agree_out(at, space, bob, name).await;
    }
    carry(alice, bob, space).await;
    assert!(!text(bob, space, doc).await.contains("SECRET"));
}

/// Alice and Carol propose a checkpoint each without seeing the other's,
/// and both wait: each one's author follows its own. Alice removes Bob
/// after hers, and Bob reads nothing Alice writes after that. Carol has
/// Bob out of her roster and her levels, and her own key change leaves him
/// out. Alice then excuses Carol, as an administrator that outranks her
/// may (roster.md, 3.15.4), Erin votes, and Alice's checkpoint takes
/// effect everywhere, with Bob out; Carol's is void.
#[tokio::test]
async fn a_member_removed_after_one_of_two_waiting_checkpoints() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    let won = alice.propose_checkpoint(space).await.unwrap();
    let lost = carol.propose_checkpoint(space).await.unwrap();
    carry(alice, carol, space).await;
    carry(carol, alice, space).await;
    let removal = alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(alice, carol, space).await;
    for (name, at) in [("Alice", alice), ("Carol", carol)] {
        assert!(in_effect(at, space).await.is_none(), "{name}");
        assert!(valid(at, space, removal).await, "{name}");
        assert_eq!(level(at, space, bob).await, None, "{name}");
    }
    agree_out(alice, space, bob, "Alice").await;
    write(alice, space, doc, "SECRET-Alice ").await;
    carry(alice, bob, space).await;
    assert!(!text(bob, space, doc).await.contains("SECRET"));
    // Carol's own key change leaves Bob out.
    let rotation = carol.heal(space).await.unwrap();
    write(carol, space, doc, "SECRET-Carol ").await;
    carry(carol, bob, space).await;
    assert!(!holds(bob, space, rotation).await);
    assert!(!text(bob, space, doc).await.contains("SECRET"));
    // Alice excuses Carol from her checkpoint; Erin votes for it.
    alice
        .set_dormant(space, MemberRef::device(carol.device_id()), true)
        .await
        .unwrap();
    for _ in 0..4 {
        for at in [alice, carol, erin] {
            for other in [alice, carol, erin] {
                carry(other, at, space).await;
            }
            let _ = at.acknowledge_checkpoint(space).await;
        }
    }
    for (name, at) in [("Alice", alice), ("Carol", carol), ("Erin", erin)] {
        assert_eq!(
            in_effect(at, space).await.map(|c| *c.as_bytes()),
            Some(won.0),
            "{name}"
        );
        assert!(valid(at, space, removal).await, "{name}");
        agree_out(at, space, bob, name).await;
    }
    assert!(!valid(alice, space, lost).await);
    for (name, at) in [("Alice", alice), ("Erin", erin)] {
        let read = text(at, space, doc).await;
        assert!(read.contains("SECRET-Alice"), "{name} reads {read}");
    }
    for from in [alice, carol, erin] {
        carry(from, bob, space).await;
    }
    assert!(!text(bob, space, doc).await.contains("SECRET"));
}

/// Alice proposes the first checkpoint and Carol, before she receives it,
/// removes Bob beside it. Both hold Bob out of the member list and the
/// levels, but each seals under the checkpoint's world, where the removal
/// does not count, and Bob was given its key. Upkeep changes keys once,
/// for both, and leaves Bob out; it changes nothing more, before or after
/// Carol votes. Carol's first event after the checkpoint signs her removal
/// again before it, so when the checkpoint takes effect the first removal
/// is late, the second counts, and Bob stays out.
#[tokio::test]
async fn a_removal_beside_a_waiting_checkpoint_changes_keys_once() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    alice.propose_checkpoint(space).await.unwrap();
    let removal = carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(alice, carol, space).await;
    carry(carol, alice, space).await;
    for (name, at) in [("Alice", alice), ("Carol", carol)] {
        assert!(valid(at, space, removal).await, "{name}");
        assert_eq!(level(at, space, bob).await, None, "{name}");
        assert!(wrapped_current(at, space, bob).await, "{name}");
    }
    let heal = scene.upkeep_heals(&[alice, carol]).await;
    carry(alice, carol, space).await;
    carry(carol, alice, space).await;
    for (name, at) in [("Alice", alice), ("Carol", carol)] {
        assert!(valid(at, space, heal).await, "{name}");
        agree_out(at, space, bob, name).await;
        write(at, space, doc, &format!("SECRET-{name} ")).await;
        carry(at, bob, space).await;
    }
    assert!(!text(bob, space, doc).await.contains("SECRET"));
    scene.no_more_key_changes(&[alice, carol]).await;
    // Carol votes, unless what she signed after it already did.
    carry(alice, carol, space).await;
    carol.acknowledge_checkpoint(space).await.unwrap();
    carry(carol, alice, space).await;
    for (name, at) in [("Alice", alice), ("Carol", carol)] {
        agree_out(at, space, bob, name).await;
    }
    scene.no_more_key_changes(&[alice, carol]).await;
    // Erin votes: the checkpoint takes effect, and the removal is late.
    scene.erin_votes().await;
    for (name, at) in [("Alice", alice), ("Carol", carol), ("Erin", erin)] {
        assert!(!valid(at, space, removal).await, "{name}");
        assert_eq!(level(at, space, bob).await, None, "{name}");
    }
    // Carol's upkeep has nothing left to sign again.
    let work = carol.maintain_checkpoints(space).await.unwrap();
    assert!(work.resigned.is_empty(), "{work:?}");
    for (name, at) in [("Alice", alice), ("Carol", carol), ("Erin", erin)] {
        agree_out(at, space, bob, name).await;
        write(at, space, doc, &format!("LATER-{name} ")).await;
        carry(at, bob, space).await;
    }
    assert!(!text(bob, space, doc).await.contains("LATER"));
}

/// Alice and Carol propose a checkpoint each without seeing the other's.
/// Dave, who writes and proposed nothing, follows the one with the smaller
/// ID (roster.md, 3.15.7, "Following"), and the other's author removes Bob
/// after their own: in the world Dave follows the removal does not count,
/// and Bob was given its key. Dave's upkeep changes keys once and leaves
/// Bob out; Fay, who only reads, changes nothing.
#[tokio::test]
async fn a_writer_that_follows_a_rival_changes_keys_once_for_a_removal_after_the_other() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    let dave = scene.device(4).await;
    let fay = scene.device(6).await;
    grant(alice, &dave, space, Level::Write).await;
    grant(alice, &fay, space, Level::Read).await;
    for other in [carol, erin, bob, &dave, &fay] {
        carry(alice, other, space).await;
    }
    let ours = alice.propose_checkpoint(space).await.unwrap();
    let theirs = carol.propose_checkpoint(space).await.unwrap();
    let remover = if ours > theirs { alice } else { carol };
    let removal = remover
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    for at in [&dave, &fay, bob] {
        carry(alice, at, space).await;
        carry(carol, at, space).await;
    }
    for (name, at) in [("Dave", &dave), ("Fay", &fay)] {
        assert!(in_effect(at, space).await.is_none(), "{name}");
        assert!(valid(at, space, removal).await, "{name}");
        assert_eq!(level(at, space, bob).await, None, "{name}");
        assert!(wrapped_current(at, space, bob).await, "{name}");
    }
    for _ in 0..4 {
        scene.clock.advance(60);
        assert_eq!(fay.maintain(space).await.unwrap().rotation, None);
    }
    let heal = scene.upkeep_heals(&[&dave]).await;
    carry(&dave, &fay, space).await;
    for (name, at) in [("Dave", &dave), ("Fay", &fay)] {
        assert!(valid(at, space, heal).await, "{name}");
        agree_out(at, space, bob, name).await;
    }
    write(&dave, space, doc, "SECRET-Dave ").await;
    carry(&dave, bob, space).await;
    assert!(!text(bob, space, doc).await.contains("SECRET"));
    carry(&dave, &fay, space).await;
    assert!(text(&fay, space, doc).await.contains("SECRET-Dave"));
    scene.no_more_key_changes(&[&dave, &fay]).await;
}

/// Carol proposes the first checkpoint; beside it, Alice removes Erin, an
/// administrator Carol's record keeps, so the checkpoint is contested at
/// Alice and she never follows it (roster.md, 3.15.7, "Contested
/// checkpoints"). Carol then removes Bob after it. Alice reads the removal
/// as Carol does: Bob has no level and gets no key of the restricted space
/// below when Alice changes its keys. In the space, Alice cites nothing
/// after the checkpoint and seals under a state from before the removal,
/// which Bob was given, until upkeep changes keys once: then Bob reads
/// nothing she writes and Carol reads it.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn a_device_that_avoids_the_checkpoint_gives_no_key_to_a_member_removed_after_it() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    let below = alice.create_restricted(space).await.unwrap();
    grant(alice, bob, below, Level::Write).await;
    for other in [bob, carol] {
        carry(alice, other, space).await;
        carry(alice, other, below).await;
    }
    let checkpoint = carol.propose_checkpoint(space).await.unwrap();
    alice
        .remove(space, MemberRef::device(erin.device_id()))
        .await
        .unwrap();
    let removal = carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(carol, alice, space).await;
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert_eq!(status.following, None);
    assert!(
        status
            .contested
            .iter()
            .any(|c| *c.id.as_bytes() == checkpoint.0)
    );
    assert!(valid(alice, space, removal).await);
    assert_eq!(level(alice, space, bob).await, None);
    let rotation = alice.heal(below).await.unwrap();
    carry(alice, bob, below).await;
    assert!(!holds(bob, below, rotation).await);
    let given = bob.states_wrapped_for_me(&below, &alice.events(&below).await);
    assert!(given.iter().all(|state| !state.ids().contains(&rotation)));
    assert!(wrapped_current(alice, space, bob).await);
    let heal = scene.upkeep_heals(&[alice]).await;
    agree_out(alice, space, bob, "Alice").await;
    write(alice, space, doc, "SECRET-Alice ").await;
    carry(alice, bob, space).await;
    assert!(!text(bob, space, doc).await.contains("SECRET"));
    carry(alice, carol, space).await;
    assert!(valid(carol, space, heal).await);
    assert!(text(carol, space, doc).await.contains("SECRET-Alice"));
    scene.no_more_key_changes(&[alice]).await;
}

/// Alice proposes the first checkpoint; Carol, before she receives it,
/// removes Bob beside it, and Alice lowers Bob to `read` after it. In the
/// view the lowering is void, since it targets a member removed beside it;
/// in the checkpoint's world, where the removal does not count, it is
/// valid. Every refresh agrees with one from scratch whatever order the
/// events arrived in, and once upkeep changes keys Bob reads nothing.
#[tokio::test]
async fn a_lowering_after_the_checkpoint_of_a_member_removed_beside_it() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    alice.propose_checkpoint(space).await.unwrap();
    let removal = carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let lowering = alice
        .set_level(space, MemberRef::device(bob.device_id()), Level::Read)
        .await
        .unwrap();
    carry(carol, alice, space).await;
    carry(alice, carol, space).await;
    carry(alice, erin, space).await;
    for (name, at) in [("Alice", alice), ("Carol", carol), ("Erin", erin)] {
        assert!(valid(at, space, removal).await, "{name}");
        assert!(!valid(at, space, lowering).await, "{name}");
        assert_eq!(level(at, space, bob).await, None, "{name}");
    }
    scene.upkeep_heals(&[alice, carol]).await;
    carry(alice, carol, space).await;
    carry(carol, alice, space).await;
    for (name, at) in [("Alice", alice), ("Carol", carol)] {
        agree_out(at, space, bob, name).await;
        write(at, space, doc, &format!("SECRET-{name} ")).await;
        carry(at, bob, space).await;
    }
    assert!(!text(bob, space, doc).await.contains("SECRET"));
    scene.no_more_key_changes(&[alice, carol]).await;
}

/// While the first checkpoint waits, the devices that follow it write:
/// Erin, back after Alice's removal of Bob, at once; and Dave, admitted by
/// Carol after the checkpoint and beside the removal, once upkeep delivers
/// him the removal's key, as in a space without a checkpoint. Bob reads
/// neither.
#[tokio::test]
async fn a_newcomer_and_an_away_administrator_write_while_the_checkpoint_waits() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    scene.propose().await;
    let dave = scene.device(4).await;
    grant(carol, &dave, space, Level::Write).await;
    let removal = alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(alice, carol, space).await;
    carry(carol, alice, space).await;
    for from in [alice, carol] {
        carry(from, erin, space).await;
    }
    assert!(valid(erin, space, removal).await);
    agree_out(erin, space, bob, "Erin").await;
    write(erin, space, doc, "SECRET-Erin ").await;
    for from in [carol, alice] {
        carry(from, &dave, space).await;
    }
    for _ in 0..60 {
        if valid(&dave, space, removal).await {
            break;
        }
        for at in [alice, carol] {
            at.maintain(space).await.unwrap();
            carry(at, &dave, space).await;
        }
        scene.clock.advance(1);
    }
    assert!(in_effect(&dave, space).await.is_none());
    assert!(valid(&dave, space, removal).await);
    agree_out(&dave, space, bob, "Dave").await;
    write(&dave, space, doc, "SECRET-Dave ").await;
    for from in [&dave, erin] {
        carry(from, alice, space).await;
        carry(from, carol, space).await;
        carry(from, bob, space).await;
    }
    for (name, at) in [("Alice", alice), ("Carol", carol)] {
        let read = text(at, space, doc).await;
        assert!(
            read.contains("SECRET-Dave") && read.contains("SECRET-Erin"),
            "{name} reads {read}"
        );
    }
    assert!(!text(bob, space, doc).await.contains("SECRET"));
}

/// Alice proposes the first checkpoint and Carol, before she receives it,
/// admits Dave, who is then no member of the checkpoint's world. He does
/// not follow it, and writes at once; Alice and Carol read it.
#[tokio::test]
async fn a_newcomer_admitted_beside_the_proposal_writes_at_once() {
    let scene = scene().await;
    let (alice, carol, space, doc) = (&scene.alice, &scene.carol, scene.space, &scene.doc);
    alice.propose_checkpoint(space).await.unwrap();
    let dave = scene.device(4).await;
    grant(carol, &dave, space, Level::Write).await;
    carry(alice, carol, space).await;
    carry(carol, alice, space).await;
    carry(alice, &dave, space).await;
    assert!(in_effect(&dave, space).await.is_none());
    write(&dave, space, doc, "Dave ").await;
    for at in [alice, carol] {
        carry(&dave, at, space).await;
        assert!(text(at, space, doc).await.contains("Dave"));
    }
}

/// Carol removes Bob beside the first checkpoint. Before she votes, her
/// upkeep signs the removal again after it, so that it is not late when the
/// checkpoint takes effect: with Carol away from then on, Bob stays out at
/// the others, upkeep gives him no key, and he reads nothing written
/// meanwhile or after.
#[tokio::test]
async fn a_removal_beside_the_checkpoint_is_signed_again_before_the_vote() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    alice.propose_checkpoint(space).await.unwrap();
    carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(alice, carol, space).await;
    let work = carol.maintain_checkpoints(space).await.unwrap();
    assert_eq!(work.resigned.len(), 1, "{work:?}");
    let more = carol.maintain_checkpoints(space).await.unwrap();
    assert!(more.resigned.is_empty(), "{more:?}");
    carry(carol, alice, space).await;
    write(alice, space, doc, "SECRET-meanwhile ").await;
    for _ in 0..4 {
        for at in [alice, erin] {
            carry(alice, at, space).await;
            carry(erin, at, space).await;
            at.acknowledge_checkpoint(space).await.unwrap();
        }
    }
    for (name, at) in [("Alice", alice), ("Erin", erin)] {
        assert!(in_effect(at, space).await.is_some(), "{name}");
        assert!(valid(at, space, work.resigned[0]).await, "{name}");
        for _ in 0..4 {
            scene.clock.advance(60);
            at.maintain(space).await.unwrap();
        }
        agree_out(at, space, bob, name).await;
        write(at, space, doc, &format!("SECRET-{name} ")).await;
        carry(at, bob, space).await;
    }
    assert!(!text(bob, space, doc).await.contains("SECRET"));
}

/// Carol removes Bob beside the first checkpoint and is the last it waits
/// for. The first event her device signs after it is her vote, whatever it
/// is: an edit, a key change of her upkeep's once her rank delay has
/// passed, an admission, or her upkeep's acknowledgement. Each signs her
/// removal again first, so the checkpoint takes effect with Bob out, and he
/// reads nothing Carol writes from then on.
#[tokio::test]
async fn the_first_event_after_the_checkpoint_signs_the_removal_beside_it_first() {
    for first in ["edit", "key change", "admission", "upkeep"] {
        let scene = scene().await;
        let (alice, bob, carol, erin, space, doc) = (
            &scene.alice,
            &scene.bob,
            &scene.carol,
            &scene.erin,
            scene.space,
            &scene.doc,
        );
        alice.propose_checkpoint(space).await.unwrap();
        carry(alice, erin, space).await;
        erin.acknowledge_checkpoint(space).await.unwrap();
        carry(erin, alice, space).await;
        let removal = carol
            .remove(space, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        carry(alice, carol, space).await;
        assert!(in_effect(carol, space).await.is_none(), "{first}");
        match first {
            "edit" => write(carol, space, doc, "SECRET-first ").await,
            "key change" => {
                for _ in 0..4 {
                    scene.clock.advance(60);
                    carol.maintain(space).await.unwrap();
                }
            }
            "admission" => {
                let dave = scene.device(4).await;
                grant(carol, &dave, space, Level::Write).await;
            }
            _ => {
                carol.maintain_checkpoints(space).await.unwrap();
            }
        }
        assert!(in_effect(carol, space).await.is_some(), "{first}");
        assert!(!valid(carol, space, removal).await, "{first}");
        agree_out(carol, space, bob, first).await;
        write(carol, space, doc, "SECRET-after ").await;
        carry(carol, alice, space).await;
        assert!(in_effect(alice, space).await.is_some(), "{first}");
        agree_out(alice, space, bob, first).await;
        carry(carol, bob, space).await;
        assert!(!text(bob, space, doc).await.contains("SECRET"), "{first}");
    }
}

/// Carol removes Bob beside the first checkpoint and is the last it waits
/// for. Her first act after it seals an object: a blob, or a compaction of
/// the document. Her removal goes first, so the object is sealed under a
/// state Bob does not hold, and he cannot open it.
#[cfg(feature = "adapter-blobs")]
#[tokio::test]
async fn an_object_sealed_first_after_the_checkpoint_is_closed_to_a_member_removed_beside_it() {
    for first in ["blob", "compaction"] {
        let scene = scene().await;
        let (alice, bob, carol, erin, space, doc) = (
            &scene.alice,
            &scene.bob,
            &scene.carol,
            &scene.erin,
            scene.space,
            &scene.doc,
        );
        alice.propose_checkpoint(space).await.unwrap();
        carry(alice, erin, space).await;
        erin.acknowledge_checkpoint(space).await.unwrap();
        carry(erin, alice, space).await;
        carol
            .remove(space, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        carry(alice, carol, space).await;
        assert!(in_effect(carol, space).await.is_none(), "{first}");
        let before: BTreeSet<_> = carol.events(&space).await.into_iter().collect();
        if first == "blob" {
            let files = carol
                .new_stream(<frasil_adapter_blobs::Blobs as frasil_adapter::Adapter>::TYPE)
                .unwrap();
            carol
                .put_blob(space, &files, Some("photo"), b"SECRET-blob")
                .await
                .unwrap();
        } else {
            carol.compact(space, doc.stream()).await.unwrap();
        }
        let mut objects = Vec::new();
        for event in carol.events(&space).await {
            if before.contains(&event) {
                continue;
            }
            let event = frasil_events::decode(&event).unwrap();
            if let Ok(unit) = frasil_units::Unit::from_event(event) {
                objects.extend(unit.body.objects);
            }
        }
        assert!(!objects.is_empty(), "{first}: no object");
        carry(carol, bob, space).await;
        for locator in objects {
            let bytes = carol.stored_object(&space, &locator).await.unwrap();
            let _ = bob.receive_object(space, &locator, &bytes).await;
            assert!(
                bob.object(&space, &locator).await.is_err(),
                "{first}: Bob opens it"
            );
        }
    }
}

/// Dora's removal of Bob is late, and her upkeep signs it again after the
/// checkpoint. Alice then lets Bob in again on purpose: no upkeep removes
/// him once more.
#[tokio::test]
async fn a_member_let_in_again_after_a_late_removal_stays() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
    );
    let dora = removed_late_by_dora(&scene, bob, &[alice, carol, erin]).await;
    carry(alice, &dora, space).await;
    let work = dora.maintain_checkpoints(space).await.unwrap();
    assert_eq!(work.resigned.len(), 1, "{work:?}");
    carry(&dora, alice, space).await;
    assert_eq!(level(alice, space, bob).await, None);
    grant(alice, bob, space, Level::Write).await;
    carry(alice, &dora, space).await;
    let work = dora.maintain_checkpoints(space).await.unwrap();
    assert!(work.resigned.is_empty(), "{work:?}");
    assert_eq!(level(&dora, space, bob).await, Some(Level::Write));
}

/// Carol removes Bob and Erin removes Dave, both beside the checkpoint, and
/// Alice learns of the second removal once she changed keys for the first:
/// she changes them once more, and then no more. Neither reads on.
#[tokio::test]
async fn two_removals_beside_the_checkpoint_change_keys_once_each() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    let dave = scene.device(4).await;
    grant(alice, &dave, space, Level::Write).await;
    for other in [bob, carol, erin, &dave] {
        carry(alice, other, space).await;
    }
    alice.propose_checkpoint(space).await.unwrap();
    for (by, out) in [(carol, bob), (erin, &dave)] {
        by.remove(space, MemberRef::device(out.device_id()))
            .await
            .unwrap();
        carry(by, alice, space).await;
        scene.upkeep_heals(&[alice]).await;
        agree_out(alice, space, out, "Alice").await;
    }
    scene.no_more_key_changes(&[alice]).await;
    write(alice, space, doc, "SECRET ").await;
    for out in [bob, &dave] {
        agree_out(alice, space, out, "Alice").await;
        carry(alice, out, space).await;
        assert!(!text(out, space, doc).await.contains("SECRET"));
    }
}

/// Carol removes Bob from a team beside the team's first checkpoint. A
/// space that grants the team answers with one key change, and Bob, who
/// reached it through the team alone, reads nothing more there.
#[tokio::test]
async fn a_space_that_grants_a_team_answers_a_removal_beside_the_teams_checkpoint() {
    for team_first in [true, false] {
        let scene = scene().await;
        let (alice, bob, carol, team) = (&scene.alice, &scene.bob, &scene.carol, scene.space);
        let above = alice.create_space().await.unwrap();
        alice.grant_space(above, team, Level::Write).await.unwrap();
        let doc = alice.new_document().unwrap();
        write(alice, above, &doc, "shared ").await;
        for other in [bob, carol] {
            carry(alice, other, above).await;
            carry(alice, other, team).await;
            carry(alice, other, above).await;
        }
        assert!(text(bob, above, &doc).await.contains("shared"));
        alice.propose_checkpoint(team).await.unwrap();
        carol
            .remove(team, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        carry(carol, alice, team).await;
        let order = match team_first {
            true => [team, above],
            false => [above, team],
        };
        let mut changes = 0;
        for _ in 0..12 {
            for space in order {
                let done = alice.maintain(space).await.unwrap();
                changes += usize::from(space == above && done.rotation.is_some());
            }
            scene.clock.advance(10);
        }
        assert_eq!(changes, 1);
        write(alice, above, &doc, "SECRET ").await;
        carry(alice, bob, above).await;
        assert!(!text(bob, above, &doc).await.contains("SECRET"));
    }
}

/// Two removals from a team around the team's first checkpoint: Carol
/// removes Bob beside it, and Dave is removed by Erin beside it too, or by
/// Alice after it. Over twenty upkeep passes Alice changes keys once in a
/// space that grants the team, which counts only the devices the team's key
/// changes reached, and neither Bob nor Dave reads what she writes there.
#[tokio::test]
async fn a_space_that_grants_a_team_changes_keys_once_for_two_removals_around_its_checkpoint() {
    for second_after in [false, true] {
        let scene = scene().await;
        let (alice, bob, carol, erin, team) = (
            &scene.alice,
            &scene.bob,
            &scene.carol,
            &scene.erin,
            scene.space,
        );
        let dave = scene.device(4).await;
        grant(alice, &dave, team, Level::Write).await;
        let above = alice.create_space().await.unwrap();
        alice.grant_space(above, team, Level::Write).await.unwrap();
        let doc = alice.new_document().unwrap();
        write(alice, above, &doc, "shared ").await;
        for _ in 0..2 {
            for space in [team, above] {
                for other in [bob, carol, erin, &dave] {
                    carry(alice, other, space).await;
                }
            }
        }
        assert!(text(&dave, above, &doc).await.contains("shared"));
        alice.propose_checkpoint(team).await.unwrap();
        carol
            .remove(team, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        let dave_out = MemberRef::device(dave.device_id());
        if second_after {
            alice.remove(team, dave_out).await.unwrap();
        } else {
            erin.remove(team, dave_out).await.unwrap();
            carry(erin, alice, team).await;
        }
        carry(carol, alice, team).await;
        let mut changes = 0;
        for _ in 0..20 {
            for space in [team, above] {
                let done = alice.maintain(space).await.unwrap();
                changes += usize::from(space == above && done.rotation.is_some());
            }
            scene.clock.advance(10);
        }
        assert!(in_effect(alice, team).await.is_none());
        assert_eq!(changes, 1, "second removal after: {second_after}");
        write(alice, above, &doc, "SECRET ").await;
        for out in [bob, &dave] {
            assert_eq!(level(alice, above, out).await, None);
            for space in [above, team, above] {
                carry(alice, out, space).await;
            }
            assert!(!text(out, above, &doc).await.contains("SECRET"));
        }
    }
}

/// While the team's first checkpoint waits for Hal, Alice removes Fay after
/// it, and Carol, beside it, removes Fay and grants her again. Carol's grant
/// is void, but its key change was wrapped for Fay: the heal test counts
/// that wrap, so upkeep changes keys again, and Fay, out of the team, reads
/// nothing new in a space that grants it.
#[tokio::test]
async fn a_member_granted_again_beside_the_checkpoint_and_removed_after_it_reads_nothing_more() {
    let scene = scene().await;
    let (alice, bob, carol, erin, team) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
    );
    let fay = scene.device(7).await;
    let hal = scene.device(8).await;
    grant(alice, &fay, team, Level::Write).await;
    grant(alice, &hal, team, Level::Administer).await;
    let above = alice.create_space().await.unwrap();
    alice.grant_space(above, team, Level::Write).await.unwrap();
    let doc = alice.new_document().unwrap();
    write(alice, above, &doc, "shared ").await;
    for _ in 0..2 {
        for space in [team, above] {
            for other in [bob, carol, erin, &fay] {
                carry(alice, other, space).await;
            }
        }
    }
    assert!(text(&fay, above, &doc).await.contains("shared"));
    let out = MemberRef::device(fay.device_id());
    alice.propose_checkpoint(team).await.unwrap();
    alice.remove(team, out).await.unwrap();
    carol.remove(team, out).await.unwrap();
    carol
        .grant_device(
            team,
            fay.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let here = [alice, carol, erin];
    for _ in 0..12 {
        for at in here {
            for space in [team, above] {
                for other in here {
                    if !std::ptr::eq(other, at) {
                        carry(other, at, space).await;
                    }
                }
                at.maintain(space).await.unwrap();
            }
        }
        scene.clock.advance(10);
    }
    assert!(in_effect(alice, team).await.is_none());
    for at in here {
        assert!(!at.read(&team, |r| r.roster().is_in(&out)).await.unwrap());
        assert_eq!(level(at, above, &fay).await, None);
    }
    for (name, at) in [("alice", alice), ("carol", carol), ("erin", erin)] {
        let line = format!("SECRET-{name} ");
        write(at, above, &doc, &line).await;
        for space in [team, above, team, above] {
            carry(at, &fay, space).await;
        }
        assert!(
            !text(&fay, above, &doc).await.contains(line.trim()),
            "{name}"
        );
    }
}

/// Carol removes Gil, an administrator, beside the checkpoint: her upkeep
/// signs nothing in its place while the checkpoint waits.
#[tokio::test]
async fn the_removal_of_an_administrator_beside_the_checkpoint_waits_for_its_effect() {
    let scene = scene().await;
    let (alice, carol, space) = (&scene.alice, &scene.carol, scene.space);
    let gil = scene.device(7).await;
    grant(carol, &gil, space, Level::Administer).await;
    carry(carol, alice, space).await;
    carry(carol, &gil, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    carol
        .remove(space, MemberRef::device(gil.device_id()))
        .await
        .unwrap();
    carry(alice, carol, space).await;
    let work = carol.maintain_checkpoints(space).await.unwrap();
    assert!(work.resigned.is_empty(), "{work:?}");
}

/// Dora's removal of Bob is late, and Bob a member again. Alice removes him
/// and lets him in again on purpose before Dora is back. Dora's upkeep then
/// removes nothing, and lists her late removal for her to decide.
#[tokio::test]
async fn a_member_another_administrator_let_in_again_stays() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
    );
    let dora = removed_late_by_dora(&scene, bob, &[alice, carol, erin]).await;
    assert_eq!(level(alice, space, bob).await, Some(Level::Write));
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    grant(alice, bob, space, Level::Write).await;
    carry(alice, &dora, space).await;
    let work = dora.maintain_checkpoints(space).await.unwrap();
    assert!(work.resigned.is_empty(), "{work:?}");
    assert_eq!(level(&dora, space, bob).await, Some(Level::Write));
    let listed = dora.late_changes(&space).await.unwrap();
    assert_eq!(listed.len(), 1, "{listed:?}");
}

/// Alice grants Dora as the space's recovery member, `administer` and
/// marked `frasil.dormant`, so that a checkpoint does not wait for her, and
/// proposes the first checkpoint. Dora, before she receives it, removes
/// `out` beside it. The administrators in `voters` vote and it takes effect
/// without her, so her removal is late and `out` a member again at Alice.
async fn removed_late_by_dora(scene: &Scene, out: &Engine, voters: &[&Engine]) -> Engine {
    let (alice, space) = (&scene.alice, scene.space);
    let dora = scene.device(6).await;
    alice
        .grant_recovery_member(
            space,
            dora.public_keys().clone(),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    for other in voters.iter().copied().chain([out, &dora]) {
        carry(alice, other, space).await;
    }
    alice.propose_checkpoint(space).await.unwrap();
    let removal = dora
        .remove(space, MemberRef::device(out.device_id()))
        .await
        .unwrap();
    for _ in 0..4 {
        for &at in voters {
            for &other in voters {
                carry(other, at, space).await;
            }
            at.acknowledge_checkpoint(space).await.unwrap();
        }
    }
    for &at in voters {
        assert!(in_effect(at, space).await.is_some());
        carry(&dora, at, space).await;
        assert!(!valid(at, space, removal).await);
        assert!(level(at, space, out).await.is_some());
    }
    dora
}

/// Dora's removal of Bob is late. Alice then changes Bob after the
/// checkpoint, by `steps` in turn: a level he is set to, or a removal
/// (`None`), a level after which grants him again. Dora signs her removal
/// again unless one of those granted Bob again or raised him above the
/// level he held at its place (roster.md, 3.15.7, "Work concurrent with a
/// checkpoint"); otherwise she lists it for her administrator.
#[tokio::test]
async fn a_late_removal_is_signed_again_unless_the_member_was_let_in_or_raised_since() {
    use Level::{Read, Write};
    let cases: [(&str, &[Option<Level>], bool); 5] = [
        ("lowered", &[Some(Read)], true),
        ("lowered, then raised", &[Some(Read), Some(Write)], false),
        (
            "raised, then lowered",
            &[Some(Read), Some(Write), Some(Read)],
            false,
        ),
        ("removed, then granted", &[None, Some(Read)], false),
        ("nothing", &[], true),
    ];
    for (case, steps, again) in cases {
        let scene = scene().await;
        let (alice, bob, carol, erin, space, doc) = (
            &scene.alice,
            &scene.bob,
            &scene.carol,
            &scene.erin,
            scene.space,
            &scene.doc,
        );
        let dora = removed_late_by_dora(&scene, bob, &[alice, carol, erin]).await;
        let mut out = false;
        for step in steps {
            let bob_id = MemberRef::device(bob.device_id());
            match step {
                None => alice.remove(space, bob_id).await.map(|_| ()).unwrap(),
                Some(to) if out => grant(alice, bob, space, *to).await,
                Some(to) => alice
                    .set_level(space, bob_id, *to)
                    .await
                    .map(|_| ())
                    .unwrap(),
            }
            out = step.is_none();
        }
        carry(alice, &dora, space).await;
        let work = dora.maintain_checkpoints(space).await.unwrap();
        let listed = dora.late_changes(&space).await.unwrap();
        if again {
            assert_eq!(work.resigned.len(), 1, "{case}: {work:?}");
            assert!(listed.is_empty(), "{case}: {listed:?}");
            carry(&dora, alice, space).await;
            assert_eq!(level(alice, space, bob).await, None, "{case}");
            write(alice, space, doc, "SECRET ").await;
            carry(alice, bob, space).await;
            assert!(!text(bob, space, doc).await.contains("SECRET"), "{case}");
        } else {
            assert!(work.resigned.is_empty(), "{case}: {work:?}");
            assert_eq!(listed.len(), 1, "{case}: {listed:?}");
            assert!(level(&dora, space, bob).await.is_some(), "{case}");
        }
        let more = dora.maintain_checkpoints(space).await.unwrap();
        assert!(more.resigned.is_empty(), "{case}: {more:?}");
    }
}

/// Dora removes Gil, an administrator, beside the first checkpoint, which
/// takes effect without her: her removal is late and Gil an administrator
/// again. Gil then lowers himself to `write`, or Alice lowers him. Neither
/// lets him in again or raises him, so Dora removes him once more.
#[tokio::test]
async fn an_administrator_lowered_after_a_late_removal_is_removed_again() {
    for by_himself in [true, false] {
        let scene = scene().await;
        let (alice, carol, erin, space) = (&scene.alice, &scene.carol, &scene.erin, scene.space);
        let gil = scene.device(7).await;
        grant(alice, &gil, space, Level::Administer).await;
        for other in [carol, erin] {
            carry(alice, other, space).await;
        }
        let dora = removed_late_by_dora(&scene, &gil, &[alice, carol, erin, &gil]).await;
        let lowering = if by_himself { &gil } else { alice };
        carry(alice, &gil, space).await;
        lowering
            .set_level(space, MemberRef::device(gil.device_id()), Level::Write)
            .await
            .unwrap();
        carry(lowering, &dora, space).await;
        assert_eq!(level(&dora, space, &gil).await, Some(Level::Write));
        let work = dora.maintain_checkpoints(space).await.unwrap();
        assert_eq!(work.resigned.len(), 1, "{by_himself}: {work:?}");
        assert_eq!(level(&dora, space, &gil).await, None, "{by_himself}");
        carry(&dora, alice, space).await;
        assert_eq!(level(alice, space, &gil).await, None, "{by_himself}");
    }
}

/// The key changes `at` signs over `passes` upkeep passes a minute apart.
async fn key_changes(scene: &Scene, at: &Engine, passes: usize) -> usize {
    let mut changes = 0;
    for _ in 0..passes {
        changes += usize::from(at.maintain(scene.space).await.unwrap().rotation.is_some());
        scene.clock.advance(60);
    }
    changes
}

/// Alice proposes the first checkpoint and removes Dave after it; beside
/// it, Carol admits Fay and removes Bob. Over twenty upkeep passes Alice
/// changes keys once, and neither Bob nor Dave reads what she writes.
#[tokio::test]
async fn an_admission_and_a_removal_beside_the_checkpoint_change_keys_once() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    let dave = scene.device(4).await;
    let fay = scene.device(6).await;
    grant(alice, &dave, space, Level::Write).await;
    for other in [bob, carol, erin, &dave] {
        carry(alice, other, space).await;
    }
    alice.propose_checkpoint(space).await.unwrap();
    alice
        .remove(space, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    grant(carol, &fay, space, Level::Write).await;
    carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(carol, alice, space).await;
    assert_eq!(key_changes(&scene, alice, 20).await, 1);
    write(alice, space, doc, "SECRET ").await;
    for out in [bob, &dave] {
        agree_out(alice, space, out, "Alice").await;
        carry(alice, out, space).await;
        assert!(!text(out, space, doc).await.contains("SECRET"));
    }
}

/// Carol removes Bob and Erin removes Dave, both beside the first
/// checkpoint, and Alice learns of both at once: over twenty upkeep passes
/// she changes keys once, and neither reads what she writes.
#[tokio::test]
async fn two_removals_beside_the_checkpoint_learned_together_change_keys_once() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    let dave = scene.device(4).await;
    grant(alice, &dave, space, Level::Write).await;
    for other in [bob, carol, erin, &dave] {
        carry(alice, other, space).await;
    }
    alice.propose_checkpoint(space).await.unwrap();
    carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    erin.remove(space, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    carry(carol, alice, space).await;
    carry(erin, alice, space).await;
    assert_eq!(key_changes(&scene, alice, 20).await, 1);
    write(alice, space, doc, "SECRET ").await;
    for out in [bob, &dave] {
        agree_out(alice, space, out, "Alice").await;
        carry(alice, out, space).await;
        assert!(!text(out, space, doc).await.contains("SECRET"));
    }
}

/// With a first checkpoint in effect, Carol proposes a second; beside it,
/// Alice removes Erin, an administrator its record keeps, so it is
/// contested at Alice, and Carol removes Bob after it. Over twenty upkeep
/// passes Alice changes no keys, and Bob reads nothing she writes, which
/// Carol reads.
#[tokio::test]
async fn a_contested_second_checkpoint_changes_no_keys_without_end() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    for other in [carol, erin] {
        other.enrol(&space).await.unwrap();
        carry(other, alice, space).await;
    }
    for other in [bob, carol, erin] {
        carry(alice, other, space).await;
    }
    alice.propose_checkpoint(space).await.unwrap();
    for _ in 0..4 {
        for at in [alice, carol, erin] {
            for other in [alice, carol, erin] {
                if !std::ptr::eq(at, other) {
                    carry(other, at, space).await;
                }
            }
            at.acknowledge_checkpoint(space).await.unwrap();
        }
    }
    assert!(in_effect(alice, space).await.is_some());
    carry(alice, bob, space).await;
    carol.propose_checkpoint(space).await.unwrap();
    alice
        .remove(space, MemberRef::device(erin.device_id()))
        .await
        .unwrap();
    carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(carol, alice, space).await;
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert_eq!(status.contested.len(), 1, "{status:?}");
    assert!(key_changes(&scene, alice, 20).await <= 1);
    write(alice, space, doc, "SECRET ").await;
    carry(alice, bob, space).await;
    assert!(!text(bob, space, doc).await.contains("SECRET"));
    carry(alice, carol, space).await;
    assert!(text(carol, space, doc).await.contains("SECRET"));
}

/// Carol proposes a checkpoint and Bob, a writer, writes after it. Alice,
/// who holds neither, removes Erin, an administrator its record keeps
/// (roster.md, 3.15.7, "Contested checkpoints"). When the removal reaches
/// Carol and Bob, their own events follow the checkpoint already: they keep
/// following it and writing, are told of the contest, and read each other.
/// Alice, whose events do not follow it, builds on no event of it, and
/// reads what they write.
async fn contested_after_it_was_followed(second: bool) {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    if second {
        for other in [carol, erin] {
            other.enrol(&space).await.unwrap();
            carry(other, alice, space).await;
        }
        for other in [bob, carol, erin] {
            carry(alice, other, space).await;
        }
        alice.propose_checkpoint(space).await.unwrap();
        for _ in 0..4 {
            for at in [alice, carol, erin] {
                for other in [alice, carol, erin] {
                    if !std::ptr::eq(at, other) {
                        carry(other, at, space).await;
                    }
                }
                at.acknowledge_checkpoint(space).await.unwrap();
            }
        }
        assert!(in_effect(alice, space).await.is_some());
        for other in [bob, carol, erin] {
            carry(alice, other, space).await;
        }
    }
    let checkpoint = carol.propose_checkpoint(space).await.unwrap();
    carry(carol, bob, space).await;
    write(bob, space, doc, "bob-after ").await;
    let removal = alice
        .remove(space, MemberRef::device(erin.device_id()))
        .await
        .unwrap();
    for (name, at) in [("Carol", carol), ("Bob", bob)] {
        carry(alice, at, space).await;
        assert!(valid(at, space, removal).await, "{name}");
        let status = at.checkpoint_status(&space).await.unwrap();
        assert_eq!(
            status.following.map(|id| *id.as_bytes()),
            Some(checkpoint.0),
            "{name}: {status:?}"
        );
        assert!(status.withheld.is_empty(), "{name}: {status:?}");
        assert_eq!(status.contested.len(), 1, "{name}: {status:?}");
        assert_eq!(*status.contested[0].id.as_bytes(), checkpoint.0, "{name}");
        assert!(
            status.contested[0]
                .ours
                .iter()
                .any(|id| *id.as_bytes() == removal.0),
            "{name}: {status:?}"
        );
    }
    assert!(try_write(carol, space, doc, "carol-later ").await);
    assert!(try_write(bob, space, doc, "bob-later ").await);
    carry(carol, bob, space).await;
    carry(bob, carol, space).await;
    assert!(try_write(carol, space, doc, "carol-last ").await);
    carry(carol, bob, space).await;
    for (name, at) in [("Carol", carol), ("Bob", bob)] {
        let read = text(at, space, doc).await;
        for line in ["bob-after", "carol-later", "bob-later", "carol-last"] {
            assert!(read.contains(line), "{name} reads {read:?}");
        }
    }
    carry(carol, alice, space).await;
    carry(bob, alice, space).await;
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert!(
        status
            .withheld
            .iter()
            .any(|id| *id.as_bytes() == checkpoint.0),
        "{status:?}"
    );
    assert_ne!(
        status.following.map(|id| *id.as_bytes()),
        Some(checkpoint.0)
    );
    let read = text(alice, space, doc).await;
    for line in ["bob-after", "carol-later", "bob-later", "carol-last"] {
        assert!(read.contains(line), "Alice reads {read:?}");
    }
    assert!(try_write(alice, space, doc, "alice-later ").await);
    carry(alice, carol, space).await;
    assert!(text(carol, space, doc).await.contains("alice-later"));
    // Key upkeep at the devices that follow the checkpoint leaves Erin
    // out: she reads nothing they write after it (keys.md, 3.9 Healing).
    carry(carol, bob, space).await;
    scene.upkeep_heals(&[carol, bob]).await;
    carry(carol, bob, space).await;
    carry(bob, carol, space).await;
    assert!(try_write(carol, space, doc, "carol-sealed ").await);
    assert!(try_write(bob, space, doc, "bob-sealed ").await);
    carry(carol, bob, space).await;
    carry(bob, carol, space).await;
    for from in [carol, bob] {
        carry(from, erin, space).await;
        carry(from, alice, space).await;
    }
    let read = text(erin, space, doc).await;
    assert!(!read.contains("sealed"), "Erin reads {read:?}");
    for (name, at) in [("Alice", alice), ("Carol", carol), ("Bob", bob)] {
        let read = text(at, space, doc).await;
        for line in ["carol-sealed", "bob-sealed"] {
            assert!(read.contains(line), "{name} reads {read:?}");
        }
    }
    // The application at a device that keeps following the checkpoint is
    // told of the contest as at one that keeps out of it.
    for (name, at, from) in [("Carol", carol, bob), ("Bob", bob, carol)] {
        let device = Device::from_engine(at.clone(), Options::new()).unwrap();
        let mut events = device.events();
        assert!(try_write(from, space, doc, &format!("{name}-told ")).await);
        carry(from, at, space).await;
        let (proposed_by, ours) = told_of_contest(&mut events, space, checkpoint).await;
        assert_eq!(*proposed_by.as_bytes(), carol.device_id().0, "{name}");
        assert!(
            ours.iter().any(|id| *id.as_bytes() == removal.0),
            "{name}: {ours:?}"
        );
    }
}

/// The first `Event::CheckpointWithheld` of `space` for `checkpoint`: who
/// proposed it, and the lowering events of the device's view beside it.
async fn told_of_contest(
    events: &mut frasil::Events,
    space: EventId,
    checkpoint: EventId,
) -> (frasil::MemberId, Vec<frasil::ChangeId>) {
    let wait = std::time::Duration::from_secs(10);
    loop {
        let event = tokio::time::timeout(wait, events.next())
            .await
            .expect("told of the contest")
            .expect("the device is open");
        if let Event::CheckpointWithheld {
            space: of,
            checkpoint: id,
            proposed_by,
            ours,
            ..
        } = event
            && of == SpaceId::from_bytes(space.0)
            && *id.as_bytes() == checkpoint.0
        {
            return (proposed_by, ours);
        }
    }
}

#[tokio::test]
async fn a_device_whose_events_follow_a_checkpoint_contested_later_keeps_writing() {
    contested_after_it_was_followed(false).await;
}

#[tokio::test]
async fn a_device_whose_events_follow_a_second_checkpoint_contested_later_keeps_writing() {
    contested_after_it_was_followed(true).await;
}

/// Whether `at` follows `checkpoint` in `space` and lists it as contested
/// and not withheld, with `removal` among the lowering events beside it.
async fn follows_contested(at: &Engine, space: EventId, checkpoint: EventId, removal: EventId) {
    let status = at.checkpoint_status(&space).await.unwrap();
    assert_eq!(
        status.following.map(|id| *id.as_bytes()),
        Some(checkpoint.0),
        "{status:?}"
    );
    assert!(status.withheld.is_empty(), "{status:?}");
    assert_eq!(status.contested.len(), 1, "{status:?}");
    assert_eq!(*status.contested[0].id.as_bytes(), checkpoint.0);
    assert!(
        status.contested[0]
            .ours
            .iter()
            .any(|id| *id.as_bytes() == removal.0),
        "{status:?}"
    );
}

/// Wes, who writes and keeps his store on disk, writes after Carol's
/// checkpoint and opens again. Alice, who does not hold the checkpoint,
/// removes Erin, an administrator its record keeps, and the removal
/// reaches Wes, who opens again after it. His events follow the checkpoint
/// already: at each opening he keeps following it and writing, and Carol
/// reads what he writes.
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn a_device_whose_events_follow_a_contested_checkpoint_keeps_writing_once_opened_again() {
    use frasil::advanced::{DeviceBoundSlot, MemorySlot};
    let scene = scene().await;
    let (alice, carol, erin, space, doc) = (
        &scene.alice,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("contested-followed-reopen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.sqlite");
    let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
    let on_disk = || {
        Platform::sqlite(&path, slot.clone())
            .unwrap()
            .with_clock(scene.clock.clone())
    };
    let (wes, sealed) = Engine::create(on_disk(), &[9; 32], AdapterRegistry::with_builtins())
        .await
        .unwrap();
    wes.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    grant(alice, &wes, space, Level::Write).await;
    carry(alice, carol, space).await;
    carry(alice, &wes, space).await;
    let checkpoint = carol.propose_checkpoint(space).await.unwrap();
    carry(carol, &wes, space).await;
    write(&wes, space, doc, "wes-after ").await;
    drop(wes);
    let wes = Engine::open(
        on_disk(),
        &sealed,
        &[9; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    let status = wes.checkpoint_status(&space).await.unwrap();
    assert_eq!(
        status.following.map(|id| *id.as_bytes()),
        Some(checkpoint.0),
        "{status:?}"
    );
    let removal = alice
        .remove(space, MemberRef::device(erin.device_id()))
        .await
        .unwrap();
    carry(alice, &wes, space).await;
    assert!(valid(&wes, space, removal).await);
    follows_contested(&wes, space, checkpoint, removal).await;
    assert!(try_write(&wes, space, doc, "wes-later ").await);
    drop(wes);
    let wes = Engine::open(
        on_disk(),
        &sealed,
        &[9; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    follows_contested(&wes, space, checkpoint, removal).await;
    assert!(try_write(&wes, space, doc, "wes-last ").await);
    carry(&wes, carol, space).await;
    let read = text(carol, space, doc).await;
    for line in ["wes-after", "wes-later", "wes-last"] {
        assert!(read.contains(line), "Carol reads {read:?}");
    }
}

/// A restricted space reads its parent's levels. Carol proposes a
/// checkpoint of the parent and Bob writes after it; Alice, who holds
/// neither, removes Erin, an administrator its record keeps. Carol and
/// Bob, whose events follow the checkpoint, keep following it and keep
/// writing, in the parent and in a restricted space below it, and read
/// each other in both.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn devices_that_follow_a_contested_checkpoint_keep_writing_in_a_restricted_space_below_it() {
    let alice = device(1).await;
    let bob = device(2).await;
    let carol = device(3).await;
    let erin = device(5).await;
    let parent = alice.create_space().await.unwrap();
    grant(&alice, &bob, parent, Level::Write).await;
    grant(&alice, &carol, parent, Level::Administer).await;
    grant(&alice, &erin, parent, Level::Administer).await;
    let space = alice.create_restricted(parent).await.unwrap();
    grant(&alice, &bob, space, Level::Write).await;
    grant(&alice, &carol, space, Level::Administer).await;
    let doc = alice.new_document().unwrap();
    for log in [parent, space] {
        write(&alice, log, &doc, "before ").await;
        for other in [&bob, &carol, &erin] {
            carry(&alice, other, log).await;
        }
    }
    let checkpoint = carol.propose_checkpoint(parent).await.unwrap();
    carry(&carol, &bob, parent).await;
    write(&bob, parent, &doc, "bob-after ").await;
    let removal = alice
        .remove(parent, MemberRef::device(erin.device_id()))
        .await
        .unwrap();
    for at in [&carol, &bob] {
        for log in [parent, space] {
            carry(&alice, at, log).await;
        }
        assert!(valid(at, parent, removal).await);
        follows_contested(at, parent, checkpoint, removal).await;
    }
    for (name, at) in [("carol", &carol), ("bob", &bob)] {
        for log in [parent, space] {
            assert!(
                try_write(at, log, &doc, &format!("{name}-later ")).await,
                "{name}"
            );
        }
    }
    for log in [parent, space] {
        carry(&carol, &bob, log).await;
        carry(&bob, &carol, log).await;
    }
    for (name, at) in [("Carol", &carol), ("Bob", &bob)] {
        for log in [parent, space] {
            let read = text(at, log, &doc).await;
            for line in ["carol-later", "bob-later"] {
                assert!(read.contains(line), "{name} reads {read:?}");
            }
        }
    }
}

/// While a team's first checkpoint waits, Bob is removed from the team:
/// by Alice after it, or by Carol beside it. Wes, who writes in the team
/// and keeps his store on disk, holds Bob out of a space that grants the
/// team, before and after he restarts: Bob keeps no level there, and his
/// units in it after the space answered the removal stay refused.
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn a_space_that_grants_the_team_holds_the_removed_member_out_after_a_restart() {
    for beside in [false, true] {
        removed_from_the_team_and_restarted(beside).await;
    }
}

#[cfg(feature = "sqlite")]
async fn removed_from_the_team_and_restarted(beside: bool) {
    use frasil::advanced::{DeviceBoundSlot, MemorySlot};
    let scene = scene().await;
    let (alice, bob, carol, team) = (&scene.alice, &scene.bob, &scene.carol, scene.space);
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "waiting-checkpoint-restart-{beside}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.sqlite");
    let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
    let on_disk = || {
        Platform::sqlite(&path, slot.clone())
            .unwrap()
            .with_clock(scene.clock.clone())
    };
    let (wes, sealed) = Engine::create(on_disk(), &[9; 32], AdapterRegistry::with_builtins())
        .await
        .unwrap();
    wes.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    grant(alice, &wes, team, Level::Write).await;
    let above = alice.create_space().await.unwrap();
    alice.grant_space(above, team, Level::Write).await.unwrap();
    let doc = alice.new_document().unwrap();
    write(alice, above, &doc, "shared ").await;
    for other in [bob, carol, &wes] {
        carry(alice, other, team).await;
        carry(alice, other, above).await;
        carry(alice, other, team).await;
    }
    alice.propose_checkpoint(team).await.unwrap();
    let remover = if beside { carol } else { alice };
    remover
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(carol, alice, team).await;
    for _ in 0..4 {
        alice.maintain(team).await.unwrap();
        alice.maintain(above).await.unwrap();
        scene.clock.advance(10);
    }
    carry(alice, bob, above).await;
    let late = bob
        .edit_document(above, &doc, |doc| {
            doc.get_text("body").insert(0, "late ").unwrap();
        })
        .await;
    for _ in 0..2 {
        carry(alice, &wes, team).await;
        carry(alice, &wes, above).await;
    }
    if late.is_ok() {
        carry(bob, &wes, above).await;
    }
    let before = writer_in(&wes, above, bob).await;
    assert_eq!(before.0, None, "Bob keeps a level before the restart");
    assert!(before.1.iter().any(|valid| !valid), "{before:?}");
    drop(wes);
    let wes = Engine::open(
        on_disk(),
        &sealed,
        &[9; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    let after = writer_in(&wes, above, bob).await;
    assert_eq!(after, before, "the restart changed what Wes reads of Bob");
}

/// `who`'s level at `at` in `space`, and the verdict on each unit of theirs
/// `at` holds there, valid or not.
#[cfg(feature = "sqlite")]
async fn writer_in(at: &Engine, space: EventId, who: &Engine) -> (Option<Level>, Vec<bool>) {
    let id = who.device_id();
    at.read(&space, |replica| {
        let units = replica
            .log()
            .map(|log| {
                log.events()
                    .filter(|event| *event.author() == id)
                    .filter(|event| event.kind() == frasil_events::kind::UNIT)
                    .map(|event| {
                        replica
                            .status(&event.id())
                            .is_some_and(|status| status.is_valid())
                    })
                    .collect()
            })
            .unwrap_or_default();
        (replica.level_of(&id), units)
    })
    .await
    .unwrap()
}

/// A partial device that follows the first checkpoint learns of two
/// removals beside it, Bob's by Carol and Gil's by Erin: over twenty upkeep
/// passes it changes keys once, then seals nothing either reads, and Alice
/// reads what it writes.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn a_partial_device_changes_keys_once_for_removals_beside_the_checkpoint() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    let dave = scene.device(4).await;
    let gil = scene.device(7).await;
    grant(alice, &dave, space, Level::Write).await;
    grant(alice, &gil, space, Level::Write).await;
    dave.hold_streams_only();
    carry(alice, &dave, space).await;
    dave.hold_stream(space, doc.stream()).await.unwrap();
    for other in [&dave, bob, carol, erin, &gil] {
        carry(alice, other, space).await;
    }
    alice.propose_checkpoint(space).await.unwrap();
    carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    erin.remove(space, MemberRef::device(gil.device_id()))
        .await
        .unwrap();
    for from in [alice, carol, erin] {
        carry(from, &dave, space).await;
    }
    assert!(in_effect(&dave, space).await.is_none());
    assert_eq!(key_changes(&scene, &dave, 20).await, 1);
    write(&dave, space, doc, "SECRET-Dave ").await;
    for out in [bob, &gil] {
        agree_out(&dave, space, out, "Dave").await;
        carry(&dave, out, space).await;
        assert!(!text(out, space, doc).await.contains("SECRET"));
    }
    carry(&dave, alice, space).await;
    assert!(text(alice, space, doc).await.contains("SECRET-Dave"));
}

/// Every device of `devices` takes the space's events of every other.
#[cfg(feature = "ext-guests")]
async fn exchange(devices: &[&Engine], space: EventId) {
    for at in devices {
        for other in devices {
            if !std::ptr::eq(*at, *other) {
                carry(other, at, space).await;
            }
        }
    }
}

/// A space with a bounded window of an hour, where Alice, Carol and Erin
/// administer and Bob writes, on one clock. Alice proposes the first
/// checkpoint and Erin votes. Carol, before she receives it, removes Bob
/// beside it, and is then away for two hours while Alice and Erin keep
/// each other's windows open: Carol's window is elapsed when she is back.
#[cfg(feature = "ext-guests")]
async fn away_past_the_window() -> Scene {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let on = |key| device_on(key, Platform::memory().with_clock(clock.clone()));
    let (alice, bob, carol, erin) = (on(1).await, on(2).await, on(3).await, on(5).await);
    let policy = frasil_space::Policy {
        bounded_window: Some(3_600),
        ..frasil_space::Policy::default()
    };
    let space = alice.create_space_with(policy).await.unwrap();
    grant(&alice, &bob, space, Level::Write).await;
    grant(&alice, &carol, space, Level::Administer).await;
    grant(&alice, &erin, space, Level::Administer).await;
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "before ").await;
    exchange(&[&alice, &bob, &carol, &erin], space).await;
    write(&carol, space, &doc, "carol ").await;
    exchange(&[&alice, &carol, &erin], space).await;
    write(&alice, space, &doc, "answer ").await;
    exchange(&[&alice, &carol, &erin], space).await;
    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &erin, space).await;
    erin.acknowledge_checkpoint(space).await.unwrap();
    carry(&erin, &alice, space).await;
    carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    for _ in 0..8 {
        clock.advance(900);
        for at in [&alice, &erin] {
            at.heartbeat(space).await.unwrap();
        }
        exchange(&[&alice, &erin], space).await;
    }
    exchange(&[&alice, &carol, &erin], space).await;
    Scene {
        alice,
        bob,
        carol,
        erin,
        space,
        doc,
        clock,
        seed: None,
    }
}

/// Carol is back after her window elapsed, with her removal of Bob beside
/// the waiting checkpoint not yet signed again. Only another member's
/// answer to an anchor of hers opens the window, so her upkeep still signs
/// its heartbeat, which is her vote: once Alice answers it, Carol writes
/// again, and her removal of Bob is signed after the checkpoint, which takes
/// effect with Bob out.
#[cfg(feature = "ext-guests")]
#[tokio::test]
async fn an_administrator_back_after_its_window_elapsed_writes_again() {
    let scene = away_past_the_window().await;
    let clock = &scene.clock;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    let refused = carol
        .edit_document(space, doc, |doc| {
            doc.get_text("body").insert(0, "back ").unwrap();
        })
        .await;
    assert_eq!(refused.unwrap_err(), frasil::Error::Class("WindowElapsed"));
    let mut wrote = false;
    for _ in 0..4 {
        clock.advance(1_000);
        let _ = carol.maintain_all().await;
        exchange(&[alice, carol, erin], space).await;
        for at in [alice, erin] {
            let _ = at.maintain_all().await;
        }
        exchange(&[alice, carol, erin], space).await;
        wrote = carol
            .edit_document(space, doc, |doc| {
                doc.get_text("body").insert(0, "back ").unwrap();
            })
            .await
            .is_ok();
        if wrote {
            break;
        }
    }
    assert!(wrote, "Carol never writes again");
    for _ in 0..4 {
        let _ = carol.maintain_all().await;
        exchange(&[alice, carol, erin], space).await;
    }
    assert!(in_effect(alice, space).await.is_some());
    assert_eq!(level(alice, space, bob).await, None);
    assert_eq!(level(carol, space, bob).await, None);
}

/// Carol is back after her window elapsed in the space of
/// [`away_past_the_window`], where her upkeep cannot sign her removal of
/// Bob yet. Her upkeep still keeps her other spaces, those after that one
/// included: it signs her heartbeat in each space of hers with a bounded
/// window of its own.
#[cfg(feature = "ext-guests")]
#[tokio::test]
async fn one_space_that_fails_its_upkeep_holds_back_none_after_it() {
    let scene = away_past_the_window().await;
    let (carol, space) = (&scene.carol, scene.space);
    let policy = frasil_space::Policy {
        bounded_window: Some(3_600),
        ..frasil_space::Policy::default()
    };
    // Spaces of Carol's own until one comes after the shared one in the
    // order upkeep takes them, which their IDs decide.
    let mut own = Vec::new();
    while own.len() < 64 && !own.iter().any(|other| *other > space) {
        own.push(carol.create_space_with(policy).await.unwrap());
    }
    scene.clock.advance(2_000);
    let mut before = Vec::new();
    for other in &own {
        before.push(carol.events(other).await.len());
    }
    let _ = carol.maintain_all().await;
    for (other, before) in own.iter().zip(before) {
        assert!(carol.events(other).await.len() > before, "no heartbeat");
    }
}

/// Carol removes Bob and Dave beside the waiting checkpoint. After it,
/// Alice removes Bob too; or Carol had lowered Bob rather than removed him,
/// and Alice makes him an administrator of a rank above Carol's. Carol's
/// first edit after the checkpoint signs again only what the checkpoint's
/// world accepts, so that event counts there, and Dave is out once the
/// checkpoint takes effect.
#[tokio::test]
async fn a_change_the_checkpoints_world_refuses_leaves_the_rest_beside_it_to_count() {
    for case in ["removed by Alice too", "raised by Alice"] {
        let scene = scene().await;
        let (alice, bob, carol, erin, space, doc) = (
            &scene.alice,
            &scene.bob,
            &scene.carol,
            &scene.erin,
            scene.space,
            &scene.doc,
        );
        let dave = scene.device(4).await;
        grant(alice, &dave, space, Level::Write).await;
        for other in [carol, erin, &dave, bob] {
            carry(alice, other, space).await;
        }
        alice.propose_checkpoint(space).await.unwrap();
        carry(alice, erin, space).await;
        erin.acknowledge_checkpoint(space).await.unwrap();
        carry(erin, alice, space).await;
        let bob_member = MemberRef::device(bob.device_id());
        if case == "raised by Alice" {
            carol
                .set_level(space, bob_member, Level::Read)
                .await
                .unwrap();
        } else {
            carol.remove(space, bob_member).await.unwrap();
        }
        carol
            .remove(space, MemberRef::device(dave.device_id()))
            .await
            .unwrap();
        if case == "raised by Alice" {
            alice.raise(space, bob_member, 20).await.unwrap();
        } else {
            alice.remove(space, bob_member).await.unwrap();
        }
        carry(alice, carol, space).await;
        write(carol, space, doc, "SECRET ").await;
        assert!(in_effect(carol, space).await.is_some(), "{case}");
        agree_out(carol, space, &dave, case).await;
        carry(carol, alice, space).await;
        assert!(in_effect(alice, space).await.is_some(), "{case}");
        agree_out(alice, space, &dave, case).await;
        carry(carol, &dave, space).await;
        assert!(!text(&dave, space, doc).await.contains("SECRET"), "{case}");
    }
}

/// Carol removes 260 readers beside the waiting checkpoint, in two roster
/// events, and votes last. A roster event holds at most 256 changes, so her
/// first edit after the checkpoint signs the removals again in two events,
/// each valid: once the checkpoint takes effect, none of them is a member.
#[tokio::test]
async fn more_removals_beside_the_checkpoint_than_one_event_holds() {
    let scene = scene().await;
    let (alice, carol, erin, space, doc) = (
        &scene.alice,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    let mut readers = Vec::new();
    let mut grants = Vec::new();
    for n in 0..260u32 {
        let mut seed = [9u8; 32];
        seed[..4].copy_from_slice(&n.to_le_bytes());
        let (reader, _) =
            Engine::create(Platform::memory(), &seed, AdapterRegistry::with_builtins())
                .await
                .unwrap();
        readers.push(MemberRef::device(reader.device_id()));
        grants.push(frasil_space::Change::grant_device(
            reader.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        ));
    }
    for part in grants.chunks(60) {
        alice.sign_roster(space, part.to_vec()).await.unwrap();
    }
    for other in [carol, erin] {
        carry(alice, other, space).await;
    }
    alice.propose_checkpoint(space).await.unwrap();
    carry(alice, erin, space).await;
    erin.acknowledge_checkpoint(space).await.unwrap();
    carry(erin, alice, space).await;
    for part in readers.chunks(200) {
        let removals = part
            .iter()
            .map(|m| frasil_space::Change::remove(*m))
            .collect();
        carol.sign_roster(space, removals).await.unwrap();
    }
    carry(alice, carol, space).await;
    write(carol, space, doc, "edit ").await;
    assert!(in_effect(carol, space).await.is_some());
    carry(carol, alice, space).await;
    assert!(in_effect(alice, space).await.is_some());
    for at in [carol, alice] {
        let back = at
            .read(&space, |replica| {
                readers.iter().filter(|m| replica.roster().is_in(m)).count()
            })
            .await
            .unwrap();
        assert_eq!(back, 0, "readers still members");
    }
}

/// The space grants Dan's person. Carol removes Bob beside the waiting
/// checkpoint, then her device joins Dan's person, so it owes the space a
/// copy of the person's list, which is a unit and votes as much as any. Her
/// first edit after the checkpoint signs the removal again first, before
/// that copy and the edit.
#[tokio::test]
async fn the_removal_beside_the_checkpoint_goes_before_a_list_copy() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    let dan = scene.device(8).await;
    let person = dan.make_person(&[7; 32]).await.unwrap().person;
    alice
        .receive_list(dan.list_events(&person).await)
        .await
        .unwrap();
    alice
        .grant_person(
            space,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    for other in [carol, erin] {
        carry(alice, other, space).await;
    }
    alice.propose_checkpoint(space).await.unwrap();
    carry(alice, erin, space).await;
    erin.acknowledge_checkpoint(space).await.unwrap();
    carry(erin, alice, space).await;
    carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let (keys, proof) = carol.list_keys(&person, &dan.device_id());
    dan.add_device(keys, proof).await.unwrap();
    carol
        .adopt_person(person, dan.list_events(&person).await, &[7; 32])
        .await
        .unwrap();
    carry(alice, carol, space).await;
    let before: BTreeSet<Vec<u8>> = carol.events(&space).await.into_iter().collect();
    write(carol, space, doc, "SECRET ").await;
    let mut new: Vec<frasil_events::Event> = carol
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| !before.contains(signed))
        .map(|signed| frasil_events::decode(&signed).unwrap())
        .filter(|event| *event.author() == carol.device_id())
        .collect();
    new.sort_by_key(frasil_events::Event::seq);
    let kinds: Vec<u8> = new.iter().map(frasil_events::Event::kind).collect();
    assert!(kinds.len() >= 3, "{kinds:?}");
    assert_eq!(kinds[0], frasil_events::kind::SPACE, "{kinds:?}");
    assert!(valid(carol, space, new[0].id()).await);
    assert!(in_effect(carol, space).await.is_some());
    agree_out(carol, space, bob, "Carol").await;
}

/// The events a device holds of a space: their count.
async fn held(device: &Engine, space: EventId) -> usize {
    device.events(&space).await.len()
}

/// Upkeep of the team and of the space that grants it at each of `here`
/// in turn, over `passes` passes a minute apart. In turn, each device
/// takes the others' events before its own upkeep; otherwise all of them
/// run upkeep on what they held when the pass began. Returns the key
/// changes in the team and above, and those of the last four passes, with
/// the events the first device gained in both spaces over those four.
async fn upkeep_passes(
    scene: &Scene,
    here: &[&Engine],
    above: EventId,
    passes: usize,
    in_turn: bool,
) -> (usize, usize, usize, usize) {
    let team = scene.space;
    let (mut in_team, mut in_above, mut late) = (0, 0, 0);
    let mut before = 0;
    for pass in 0..passes {
        if pass + 4 == passes {
            before = held(here[0], team).await + held(here[0], above).await;
        }
        if !in_turn {
            for at in here {
                for other in here {
                    if !std::ptr::eq(*other, *at) {
                        carry(other, at, team).await;
                        carry(other, at, above).await;
                    }
                }
            }
        }
        for at in here {
            for space in [team, above] {
                if in_turn {
                    for other in here {
                        if !std::ptr::eq(*other, *at) {
                            carry(other, at, space).await;
                        }
                    }
                }
                let done = at.maintain(space).await.unwrap();
                if done.rotation.is_some() {
                    if space == team {
                        in_team += 1;
                    } else {
                        in_above += 1;
                    }
                    late += usize::from(pass + 4 >= passes);
                }
            }
        }
        scene.clock.advance(60);
    }
    for other in here {
        carry(other, here[0], team).await;
        carry(other, here[0], above).await;
    }
    let gained = held(here[0], team).await + held(here[0], above).await - before;
    (in_team, in_above, late, gained)
}

/// A space grants the team; one member is removed beside the team's first
/// checkpoint and one after it, and two administrators run upkeep in both
/// spaces while the checkpoint waits. The administrator whose removal is
/// beside signs it again after the checkpoint: that event is the grant
/// state of the checkpoint's world and void in the view other spaces read,
/// so no notice can name it. The team changes keys once more, the space
/// above answers that, and upkeep rests: a few key changes, none in the
/// last passes, both administrators write above, and neither removed
/// member reads it.
///
/// The scenes are seeded, so each has one rank order, but that order
/// rests on event IDs, which the bytes of each device's feature statement
/// change with the features its build implements (units.md, 3.11 "Feature
/// statements"): a seed's course differs from build to build, and what
/// each course counts does not. Devices that take each other's events
/// before their upkeep heal the team once, or twice when the second
/// administrator cannot count the first one's heal, which only happens
/// where Alice proposes, and answer above at most once per heal. Devices
/// that act before they exchange each sign. Where no changes cross, the
/// team changes keys once, and the space above once or twice; where they
/// cross, the devices change keys again (keys.md, 3.12 Collapsing,
/// "Collapses that cross"): five key changes in the team and one to four
/// above. The test takes seeds in turn until it has seen each course.
#[tokio::test]
async fn two_administrators_upkeep_rests_in_a_space_that_grants_the_team() {
    // The courses the seeds took: whether the devices exchanged first,
    // and the key changes in the team.
    let mut courses = std::collections::BTreeSet::new();
    // Seeds in turn, until each course was seen.
    const COURSES: [(bool, usize); 4] = [(true, 1), (true, 2), (false, 1), (false, 5)];
    let cases = (1..=24).flat_map(|seed| {
        [(true, true), (false, true), (true, false), (false, false)]
            .map(|(removes_after, in_turn)| (seed, removes_after, in_turn))
    });
    for (seed, proposer_removes_after, in_turn) in cases {
        if COURSES.iter().all(|course| courses.contains(course)) {
            break;
        }
        let case = format!(
            "seed {seed}, proposer removes after: {proposer_removes_after}, in turn: {in_turn}"
        );
        let scene = scene_with(Some(seed)).await;
        let (alice, bob, carol, erin, team) = (
            &scene.alice,
            &scene.bob,
            &scene.carol,
            &scene.erin,
            scene.space,
        );
        let dave = scene.device(4).await;
        grant(alice, &dave, team, Level::Write).await;
        let above = alice.create_space().await.unwrap();
        alice.grant_space(above, team, Level::Write).await.unwrap();
        let doc = alice.new_document().unwrap();
        write(alice, above, &doc, "shared ").await;
        for _ in 0..2 {
            for space in [team, above] {
                for other in [bob, carol, erin, &dave] {
                    carry(alice, other, space).await;
                }
            }
        }
        let (bob_out, dave_out) = (
            MemberRef::device(bob.device_id()),
            MemberRef::device(dave.device_id()),
        );
        if proposer_removes_after {
            alice.propose_checkpoint(team).await.unwrap();
            carol.remove(team, bob_out).await.unwrap();
            alice.remove(team, dave_out).await.unwrap();
        } else {
            alice.remove(team, bob_out).await.unwrap();
            carol.propose_checkpoint(team).await.unwrap();
            carol.remove(team, dave_out).await.unwrap();
        }
        let (in_team, in_above, late, gained) =
            upkeep_passes(&scene, &[alice, carol], above, 16, in_turn).await;
        assert!(in_effect(alice, team).await.is_none(), "{case}");
        let (in_team_may_be, most_above): (&[usize], usize) = match (in_turn, in_team) {
            (true, _) if proposer_removes_after => (&[1, 2], in_team),
            (true, _) => (&[1], 1),
            (false, 1) => (&[1], 2),
            (false, _) => (&[5], 4),
        };
        assert!(
            in_team_may_be.contains(&in_team),
            "{case}: {in_team} key changes in the team"
        );
        assert!(
            (1..=most_above).contains(&in_above),
            "{case}: {in_above} key changes above, {in_team} in the team"
        );
        courses.insert((in_turn, in_team));
        assert_eq!(late, 0, "{case}: key changes in the last passes");
        assert_eq!(gained, 0, "{case}: events in the last passes");
        for _ in 0..2 {
            carry(alice, carol, team).await;
            carry(alice, carol, above).await;
            carry(carol, alice, team).await;
            carry(carol, alice, above).await;
        }
        write(alice, above, &doc, "SECRET-alice ").await;
        write(carol, above, &doc, "SECRET-carol ").await;
        carry(carol, alice, above).await;
        assert!(
            text(alice, above, &doc).await.contains("SECRET-carol"),
            "{case}"
        );
        for (name, out) in [("Bob", bob), ("Dave", &dave)] {
            for from in [alice, carol] {
                for space in [above, team, above] {
                    carry(from, out, space).await;
                }
            }
            assert_eq!(level(alice, above, out).await, None, "{case}: {name}");
            assert!(
                !text(out, above, &doc).await.contains("SECRET"),
                "{case}: {name} reads"
            );
        }
    }
    for course in COURSES {
        assert!(
            courses.contains(&course),
            "no seed exchanged first ({}) with {} key changes in the team",
            course.0,
            course.1
        );
    }
}

/// The partial scene: a space above grants the team; Dave and Pam write
/// in the team, Pam on a partial device that holds only the document's
/// stream above. Alice proposes the team's first checkpoint, Carol removes
/// Bob beside it and Alice removes Dave after it; Erin is away, so it
/// waits. Returns Dave, Pam, the space above and its document.
#[cfg(feature = "partial-replicas")]
async fn partial_around_checkpoint(scene: &Scene) -> (Engine, Engine, EventId, Opening) {
    partial_around_checkpoint_with(scene, &[], None).await
}

/// The partial scene, with `members` writing in the team too, and `gone`,
/// when given, a member Alice removes before she proposes the checkpoint.
#[cfg(feature = "partial-replicas")]
async fn partial_around_checkpoint_with(
    scene: &Scene,
    members: &[&Engine],
    gone: Option<&Engine>,
) -> (Engine, Engine, EventId, Opening) {
    let (alice, bob, carol, erin, team) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
    );
    let dave = scene.device(4).await;
    let pam = scene.device(6).await;
    grant(alice, &dave, team, Level::Write).await;
    grant(alice, &pam, team, Level::Write).await;
    for member in members.iter().chain(gone.as_slice()) {
        grant(alice, member, team, Level::Write).await;
    }
    let above = alice.create_space().await.unwrap();
    alice.grant_space(above, team, Level::Write).await.unwrap();
    let doc = alice.new_document().unwrap();
    write(alice, above, &doc, "shared ").await;
    pam.hold_streams_only();
    let others = [bob, carol, erin, &dave, &pam];
    for _ in 0..2 {
        for space in [team, above] {
            for other in others.iter().chain(members).chain(gone.as_slice()) {
                carry(alice, other, space).await;
            }
        }
    }
    pam.hold_stream(above, doc.stream()).await.unwrap();
    carry(alice, &pam, above).await;
    if let Some(gone) = gone {
        alice
            .remove(team, MemberRef::device(gone.device_id()))
            .await
            .unwrap();
        for space in [team, above] {
            for other in others.iter().chain(members) {
                carry(alice, other, space).await;
            }
        }
    }
    alice.propose_checkpoint(team).await.unwrap();
    carol
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    alice
        .remove(team, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    carry(carol, alice, team).await;
    (dave, pam, above, doc)
}

/// The partial scene, with Alice and Pam running upkeep. The checkpoint's
/// order waits at Pam for events she does not hold, so she accepts neither
/// the checkpoint nor what follows, and signs beside it for as long as it
/// waits; Alice, who follows the checkpoint, signs after it. Neither can
/// cite the other's key change. Each heals the team once. Above, Pam
/// answers her own heal, and Alice answers hers and Pam's, which in the
/// view Alice follows still reaches Dave: with one key change when her
/// rank delay above ends after she holds Pam's heal (keys.md, 3.11 The
/// rank and the delay), and with two when she answers her own heal first.
/// So two or three key changes above. Then upkeep rests: no key change and
/// no event in the last passes, and neither removed member reads what is
/// written above from then on. The scenes are seeded, so each has one rank
/// order, but that order rests on event IDs, which differ from build to
/// build (units.md, 3.11 "Feature statements"): the seeds show both
/// courses in a build with every extension.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn a_partial_device_and_a_follower_rest_around_a_waiting_checkpoint() {
    // The key changes above that the seeds' courses took.
    let mut courses = BTreeSet::new();
    for (seed, in_turn) in [(1, true), (1, false), (2, true), (2, false)] {
        let case = format!("seed {seed}, in turn {in_turn}");
        let scene = scene_with(Some(seed)).await;
        let (alice, bob, team) = (&scene.alice, &scene.bob, scene.space);
        let (dave, pam, above, doc) = partial_around_checkpoint(&scene).await;
        let (in_team, in_above, late, gained) =
            upkeep_passes(&scene, &[alice, &pam], above, 16, in_turn).await;
        assert_eq!(in_team, 2, "{case}: key changes in the team");
        assert!(
            [2, 3].contains(&in_above),
            "{case}: {in_above} key changes above"
        );
        courses.insert(in_above);
        assert!(in_effect(alice, team).await.is_none());

        assert_eq!(late, 0, "{case}: key changes in the last passes");
        assert_eq!(gained, 0, "{case}: events in the last passes");
        write(alice, above, &doc, "SECRET-alice ").await;
        for (name, out) in [("Bob", bob), ("Dave", &dave)] {
            for from in [alice, &pam] {
                for space in [above, team, above] {
                    carry(from, out, space).await;
                }
            }
            assert_eq!(level(alice, above, out).await, None, "{name}");
            assert!(
                !text(out, above, &doc).await.contains("SECRET"),
                "{name} reads"
            );
        }
    }
    for above in [2, 3] {
        assert!(
            courses.contains(&above),
            "no seed changed keys {above} times above"
        );
    }
}

/// The partial scene once upkeep rests. Whether Carol and Pam, who reach
/// the space above only through the team, read what Alice writes there
/// while the checkpoint waits depends on who answered the team's key
/// changes first: when Pam's answer and Alice's cross, no principal of the
/// team is in force above, and they read none of it; otherwise they read
/// all of it. Either way they keep `write` there and Alice reads what they
/// write, and neither removed member reads anything. Once the checkpoint
/// takes effect and Alice, Carol and Pam run upkeep, Carol and Pam read
/// everything Alice wrote: at the first pass when Alice's or Carol's rank
/// delay for the key change above is nought, and at the second otherwise,
/// a rank delay later (keys.md, 3.11 The rank and the delay). The scenes
/// are seeded, so each has one rank order, but that order rests on event
/// IDs, which differ from build to build (units.md, 3.11 "Feature
/// statements"): the seeds show answers that cross and answers that do
/// not, each with either pass, in a build with every extension.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn team_members_read_the_space_above_again_once_the_partial_scenes_checkpoint_takes_effect() {
    // The courses the seeds took: whether the answers crossed, and the
    // pass at which Carol and Pam read again.
    let mut courses = BTreeSet::new();
    for (seed, in_turn) in [(1, true), (2, false), (2, true), (3, false)] {
        let case = format!("seed {seed}, in turn {in_turn}");
        let scene = scene_with(Some(seed)).await;
        let (alice, bob, carol, erin, team) = (
            &scene.alice,
            &scene.bob,
            &scene.carol,
            &scene.erin,
            scene.space,
        );
        let (dave, pam, above, doc) = partial_around_checkpoint(&scene).await;
        upkeep_passes(&scene, &[alice, &pam], above, 16, in_turn).await;
        let exchange = async || {
            for space in [team, above, team, above] {
                for (from, to) in [
                    (alice, carol),
                    (carol, alice),
                    (alice, &pam),
                    (&pam, alice),
                    (carol, &pam),
                    (&pam, carol),
                ] {
                    carry(from, to, space).await;
                }
            }
        };
        exchange().await;
        write(alice, above, &doc, "WAIT-alice ").await;
        write(carol, above, &doc, "WAIT-carol ").await;
        write(&pam, above, &doc, "WAIT-pam ").await;
        exchange().await;
        let alices = text(alice, above, &doc).await;
        assert!(alices.contains("WAIT-carol") && alices.contains("WAIT-pam"));
        let crossed = !text(carol, above, &doc).await.contains("WAIT-alice");
        assert_eq!(
            text(&pam, above, &doc).await.contains("WAIT-alice"),
            !crossed,
            "{case}: Pam reads while waiting as Carol does"
        );
        for who in [carol, &pam] {
            assert_eq!(level(alice, above, who).await, Some(Level::Write));
        }
        for out in [bob, &dave] {
            for space in [above, team, above] {
                carry(alice, out, space).await;
            }
            assert!(!text(out, above, &doc).await.contains("WAIT"));
        }
        for _ in 0..4 {
            for at in [alice, carol, erin] {
                for other in [alice, carol, erin] {
                    carry(other, at, team).await;
                }
                at.acknowledge_checkpoint(team).await.unwrap();
            }
        }
        assert!(in_effect(alice, team).await.is_some());
        let mut back = None;
        for pass in 0..4 {
            for at in [alice, carol, &pam] {
                for space in [team, above] {
                    at.maintain(space).await.unwrap();
                }
            }
            exchange().await;
            scene.clock.advance(60);
            // Alice writes once her cascade is signed: until then the
            // space refuses her units (keys.md, 3.10, "Before the
            // cascade").
            let line = format!("AFTER{pass}-alice ");
            let written = try_write(alice, above, &doc, &line).await;
            exchange().await;
            let mut all = written;
            for who in [carol, &pam] {
                let seen = text(who, above, &doc).await;
                all &= seen.contains("WAIT-alice") && seen.contains(line.trim());
            }
            if all {
                back = Some(pass);
                break;
            }
        }
        let Some(pass @ (0 | 1)) = back else {
            panic!("{case}: Carol and Pam read again at {back:?}");
        };
        courses.insert((crossed, pass));
    }
    for course in [(true, 0), (true, 1), (false, 0), (false, 1)] {
        assert!(
            courses.contains(&course),
            "no seed's answers crossed ({}) with Carol and Pam reading again at pass {}",
            course.0,
            course.1
        );
    }
}

/// Upkeep at Alice and Carol, the partial scene's full devices, then a
/// line from Alice above, for up to eight passes, until Carol and Pam read
/// that line and every one of `lines`: the pass at which they do.
#[cfg(feature = "partial-replicas")]
async fn full_devices_until_read(
    scene: &Scene,
    pam: &Engine,
    above: EventId,
    doc: &Opening,
    lines: &[String],
    tag: &str,
    exchange: impl AsyncFn(),
) -> (Option<usize>, Vec<String>) {
    let (alice, carol, team) = (&scene.alice, &scene.carol, scene.space);
    let mut written = Vec::new();
    for pass in 0..8 {
        for at in [alice, carol] {
            for space in [team, above] {
                at.maintain(space).await.unwrap();
            }
        }
        exchange().await;
        scene.clock.advance(60);
        let line = format!("{tag}{pass}-alice ");
        let wrote = try_write(alice, above, doc, &line).await;
        if wrote {
            written.push(line.clone());
        }
        exchange().await;
        let mut all = wrote;
        for who in [carol, pam] {
            let seen = text(who, above, doc).await;
            all &=
                seen.contains(line.trim()) && lines.iter().all(|line| seen.contains(line.trim()));
        }
        if all {
            return (Some(pass), written);
        }
    }
    (None, written)
}

/// The partial scene, seeded so that Pam's answers above and Alice's cross
/// while the checkpoint waits, in the three rank orders where, once it
/// takes effect, Alice seals above under a merged state that holds her own
/// answer, given to no device of the team's. Gus is removed before the
/// checkpoint, and Fay is a member through the wait. Once it takes effect,
/// only the full devices, Alice's and Carol's, run upkeep. Carol's answers
/// the team's last key change above; Alice's then delivers the state she
/// seals under to the team's principal in force there, and the earlier
/// states the team is entitled to after it, one delivery per pass (keys.md,
/// 3.13 Deliveries, items 1 and 2): by the third pass Carol and Pam read
/// every line Alice wrote while it waited and one she writes then. Alice
/// then removes Fay, and they read again what she writes after that. No
/// removed member holds a level above or reads anything written there
/// after its removal.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn members_reached_through_the_team_read_again_with_only_full_devices_upkeep() {
    for (seed, in_turn) in [(1, true), (6, false), (8, false)] {
        let case = format!("seed {seed}, in turn {in_turn}");
        let scene = scene_with(Some(seed)).await;
        let (alice, bob, carol, erin, team) = (
            &scene.alice,
            &scene.bob,
            &scene.carol,
            &scene.erin,
            scene.space,
        );
        let gus = scene.device(7).await;
        let fay = scene.device(8).await;
        let (dave, pam, above, doc) =
            partial_around_checkpoint_with(&scene, &[&fay], Some(&gus)).await;
        upkeep_passes(&scene, &[alice, &pam], above, 16, in_turn).await;
        let exchange = async || {
            for space in [team, above, team, above] {
                for (from, to) in [
                    (alice, carol),
                    (carol, alice),
                    (alice, &pam),
                    (&pam, alice),
                    (alice, &fay),
                ] {
                    carry(from, to, space).await;
                }
            }
        };
        exchange().await;
        let mut waited = Vec::new();
        for k in 0..6 {
            let line = format!("WAIT{k}-alice ");
            write(alice, above, &doc, &line).await;
            waited.push(line);
            exchange().await;
            scene.clock.advance(60);
            for at in [alice, &pam] {
                for space in [team, above] {
                    at.maintain(space).await.unwrap();
                }
            }
            exchange().await;
        }
        for who in [carol, &pam] {
            let seen = text(who, above, &doc).await;
            assert!(
                waited.iter().all(|line| !seen.contains(line.trim())),
                "{case}: the answers did not cross"
            );
        }
        for _ in 0..4 {
            for at in [alice, carol, erin] {
                for other in [alice, carol, erin] {
                    carry(other, at, team).await;
                }
                at.acknowledge_checkpoint(team).await.unwrap();
            }
        }
        assert!(in_effect(alice, team).await.is_some(), "{case}");
        let (back, after) =
            full_devices_until_read(&scene, &pam, above, &doc, &waited, "AFTER", exchange).await;
        assert!(
            back.is_some_and(|pass| pass <= 2),
            "{case}: Carol and Pam read again at {back:?}"
        );
        alice
            .remove(team, MemberRef::device(fay.device_id()))
            .await
            .unwrap();
        let (again, gone) =
            full_devices_until_read(&scene, &pam, above, &doc, &after, "GONE", exchange).await;
        assert!(
            again.is_some_and(|pass| pass <= 1),
            "{case}: Carol and Pam read again after Fay's removal at {again:?}"
        );
        for (name, out, unread) in [
            ("Gus", &gus, [&waited[..], &after[..], &gone[..]].concat()),
            ("Bob", bob, [&waited[..], &after[..], &gone[..]].concat()),
            ("Dave", &dave, [&waited[..], &after[..], &gone[..]].concat()),
            ("Fay", &fay, gone.clone()),
        ] {
            for from in [alice, carol, &pam] {
                for space in [above, team, above] {
                    carry(from, out, space).await;
                }
            }
            agree_out(alice, team, out, name).await;
            assert_eq!(level(alice, above, out).await, None, "{case}: {name}");
            let seen = text(out, above, &doc).await;
            for line in unread {
                assert!(!seen.contains(line.trim()), "{case}: {name} reads {line}");
            }
        }
    }
}

/// Carol removes Bob beside the first checkpoint and is the last it waits
/// for. The first event her device signs after it is a key change she asks
/// for herself, outside upkeep: her removal is signed again before it, so
/// the checkpoint takes effect with Bob out, and he reads nothing she
/// writes from then on.
#[tokio::test]
async fn a_key_change_asked_for_first_signs_the_removal_beside_the_checkpoint_first() {
    let scene = scene().await;
    let (alice, bob, carol, erin, space, doc) = (
        &scene.alice,
        &scene.bob,
        &scene.carol,
        &scene.erin,
        scene.space,
        &scene.doc,
    );
    alice.propose_checkpoint(space).await.unwrap();
    carry(alice, erin, space).await;
    erin.acknowledge_checkpoint(space).await.unwrap();
    carry(erin, alice, space).await;
    let removal = carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(alice, carol, space).await;
    assert!(in_effect(carol, space).await.is_none());
    carol.heal(space).await.unwrap();
    assert!(in_effect(carol, space).await.is_some());
    assert!(!valid(carol, space, removal).await);
    agree_out(carol, space, bob, "Carol").await;
    write(carol, space, doc, "SECRET ").await;
    carry(carol, alice, space).await;
    assert!(in_effect(alice, space).await.is_some());
    agree_out(alice, space, bob, "Alice").await;
    carry(carol, bob, space).await;
    assert!(!text(bob, space, doc).await.contains("SECRET"));
}

/// Carol removes Bob beside the first checkpoint. Once her rank delay has
/// passed, her upkeep signs the removal again before it weighs the heals,
/// and nothing else: the removal's own key change leaves Bob out, so no
/// heal follows it, whether or not that event is the last vote.
#[tokio::test]
async fn the_removers_upkeep_signs_the_removal_again_and_no_key_change_after_it() {
    for last_vote in [true, false] {
        let scene = scene().await;
        let (alice, bob, carol, erin, space) = (
            &scene.alice,
            &scene.bob,
            &scene.carol,
            &scene.erin,
            scene.space,
        );
        alice.propose_checkpoint(space).await.unwrap();
        if last_vote {
            carry(alice, erin, space).await;
            erin.acknowledge_checkpoint(space).await.unwrap();
            carry(erin, alice, space).await;
        }
        carol
            .remove(space, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        carry(alice, carol, space).await;
        scene.clock.advance(600);
        let before = carol.events(&space).await.len();
        let done = carol.maintain(space).await.unwrap();
        assert_eq!(done.rotation, None, "last vote: {last_vote}");
        assert_eq!(
            carol.events(&space).await.len(),
            before + 1,
            "last vote: {last_vote}"
        );
        assert_eq!(in_effect(carol, space).await.is_some(), last_vote);
        assert_eq!(level(carol, space, bob).await, None);
        scene.no_more_key_changes(&[carol]).await;
    }
}

/// A vote hands out no keys, so a space event the device cannot judge yet
/// does not hold it back; a removal does wait for that event. An
/// administrator whose removal beside the checkpoint cannot be signed again
/// yet, as while a sync is under way, therefore signs nothing else in the
/// space: neither its vote nor an edit, which would be its vote. Once the
/// event is judged it signs the removal again and votes, and the member
/// stays out when the checkpoint takes effect.
#[tokio::test]
async fn a_vote_waits_while_a_removal_beside_it_cannot_be_signed_again() {
    for first in ["vote", "edit"] {
        let scene = scene().await;
        let (alice, bob, carol, erin, space, doc) = (
            &scene.alice,
            &scene.bob,
            &scene.carol,
            &scene.erin,
            scene.space,
            &scene.doc,
        );
        let dave = scene.device(4).await;
        let gil = scene.device(15).await;
        grant(alice, &dave, space, Level::Write).await;
        for other in [bob, carol, erin, &dave] {
            carry(alice, other, space).await;
        }
        alice.propose_checkpoint(space).await.unwrap();
        carol
            .remove(space, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        // Erin votes: the checkpoint waits for Carol alone.
        carry(alice, erin, space).await;
        erin.acknowledge_checkpoint(space).await.unwrap();
        carry(erin, alice, space).await;
        // Carol receives the checkpoint and a later event of Alice's whose
        // parent has not reached her yet.
        let parent = alice
            .remove(space, MemberRef::device(dave.device_id()))
            .await
            .unwrap();
        grant(alice, &gil, space, Level::Write).await;
        let events: Vec<Vec<u8>> = alice
            .events(&space)
            .await
            .into_iter()
            .filter(|signed| frasil_events::decode(signed).unwrap().id() != parent)
            .collect();
        carol.ingest(space, events).await.unwrap();
        for locator in carol.missing_objects(&space).await {
            if let Some(object) = alice.stored_object(&space, &locator).await {
                carol
                    .receive_object(space, &locator, &object)
                    .await
                    .unwrap();
            }
        }
        let before = carol.events(&space).await.len();
        if first == "vote" {
            assert_eq!(
                carol.acknowledge_checkpoint(space).await.unwrap(),
                None,
                "{first}"
            );
        } else {
            assert!(!try_write(carol, space, doc, "held ").await, "{first}");
        }
        assert_eq!(
            carol.events(&space).await.len(),
            before,
            "{first}: nothing is signed"
        );
        // The parent arrives: the removal signed again is her vote.
        carry(alice, carol, space).await;
        if first == "vote" {
            carol.acknowledge_checkpoint(space).await.unwrap();
        } else {
            assert!(try_write(carol, space, doc, "voted ").await, "{first}");
        }
        assert!(
            carol.events(&space).await.len() > before,
            "{first}: the removal is signed again"
        );
        for _ in 0..2 {
            for at in [alice, carol, erin] {
                for other in [alice, carol, erin] {
                    carry(other, at, space).await;
                }
            }
        }
        assert!(in_effect(alice, space).await.is_some(), "{first}");
        for at in [alice, carol, erin] {
            assert_eq!(level(at, space, bob).await, None, "{first}");
        }
        write(alice, space, doc, "AFTER ").await;
        for from in [alice, carol, erin] {
            carry(from, bob, space).await;
        }
        assert!(!text(bob, space, doc).await.contains("AFTER"), "{first}");
    }
}

/// Alice administers alone and a checkpoint of hers is in effect. Dave
/// administers before it and votes for it. Alice proposes the next
/// checkpoint, which waits for Dave, and removes him. The removal excuses
/// him (roster.md, 3.15.4), so the checkpoint takes effect, and the removal
/// is valid in its world. He is out, and Alice admits him again.
#[tokio::test]
async fn an_administrator_of_a_checkpoint_is_removed_while_the_next_waits_for_them() {
    let alice = device_on(1, Platform::memory()).await;
    let dave = device_on(4, Platform::memory()).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "0 ").await;
    let settle = || async {
        for _ in 0..3 {
            carry(&alice, &dave, space).await;
            let _ = dave.enrol(&space).await;
            let _ = dave.acknowledge_checkpoint(space).await;
            carry(&dave, &alice, space).await;
            let _ = alice.acknowledge_checkpoint(space).await;
        }
    };
    grant(&alice, &dave, space, Level::Administer).await;
    settle().await;
    alice.propose_checkpoint(space).await.unwrap();
    settle().await;
    let first = in_effect(&alice, space).await;
    assert!(first.is_some(), "the first is in effect");
    write(&alice, space, &doc, "1 ").await;
    alice.propose_checkpoint(space).await.unwrap();
    let _ = alice.acknowledge_checkpoint(space).await;
    assert_eq!(in_effect(&alice, space).await, first, "the second waits");
    let removal = alice
        .remove(space, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    assert_ne!(
        in_effect(&alice, space).await,
        first,
        "the second is in effect"
    );
    assert!(valid(&alice, space, removal).await, "the removal stands");
    assert_eq!(level(&alice, space, &dave).await, None);
    grant(&alice, &dave, space, Level::Administer).await;
    // Dave's own device agrees once it has everything.
    settle().await;
    assert_eq!(
        in_effect(&dave, space).await,
        in_effect(&alice, space).await
    );
    assert_eq!(level(&dave, space, &dave).await, Some(Level::Administer));
}

/// Alice administers alone and a checkpoint of hers is in effect. She
/// admits Dave as an administrator after it, and he enrols in the slot its
/// twin made. The next record would give him no slot entry while the
/// skeleton after the first checkpoint's cut holds that slot (roster.md,
/// 3.15.7, "A record that leaves out an administrator's slot"): neither
/// Alice nor Dave proposes it, and nothing is signed. Alice can still
/// remove Dave, the removal stands, and her next checkpoint takes effect.
#[tokio::test]
async fn no_checkpoint_is_proposed_whose_record_gives_an_administrator_admitted_after_the_last_no_slot()
 {
    let alice = device_on(1, Platform::memory()).await;
    let dave = device_on(4, Platform::memory()).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "0 ").await;
    let settle = || async {
        for _ in 0..3 {
            carry(&alice, &dave, space).await;
            let _ = dave.enrol(&space).await;
            let _ = dave.acknowledge_checkpoint(space).await;
            carry(&dave, &alice, space).await;
            let _ = alice.acknowledge_checkpoint(space).await;
        }
    };
    alice.propose_checkpoint(space).await.unwrap();
    settle().await;
    let first = in_effect(&alice, space).await;
    assert!(first.is_some(), "the first is in effect");
    grant(&alice, &dave, space, Level::Administer).await;
    settle().await;
    write(&alice, space, &doc, "1 ").await;
    for by in [&alice, &dave] {
        let before = by.events(&space).await.len();
        let refused = by.propose_checkpoint(space).await;
        assert!(
            matches!(refused, Err(frasil::Error::NotAllowed(why)) if why.contains("cannot name it")),
            "{refused:?}"
        );
        assert_eq!(by.events(&space).await.len(), before, "nothing is signed");
    }
    assert_eq!(in_effect(&alice, space).await, first);
    assert!(
        alice
            .checkpoint_status(&space)
            .await
            .unwrap()
            .pending
            .is_empty()
    );
    let removal = alice
        .remove(space, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    assert!(valid(&alice, space, removal).await, "the removal stands");
    assert_eq!(level(&alice, space, &dave).await, None);
    let second = alice.propose_checkpoint(space).await.unwrap();
    let _ = alice.acknowledge_checkpoint(space).await;
    assert_eq!(
        in_effect(&alice, space).await,
        Some(frasil::CheckpointId::from_bytes(second.0))
    );
    assert!(
        valid(&alice, space, removal).await,
        "the removal still stands"
    );
    assert_eq!(level(&alice, space, &dave).await, None);
}
