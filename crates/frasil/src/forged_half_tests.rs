//! An event handed over with its ML-DSA-65 half altered, then the event its
//! author signed (events.md, 2.5 What is signed, and the event ID; 3.3 The
//! ML-DSA-65 half).
//!
//! Alice founds T and grants Carol `administer`; Carol admits Zed, who
//! writes in a document. Bob, a member, is handed T's events with Carol's
//! admission of Zed altered in its ML-DSA-65 half. The signed admission
//! reaches him afterwards.

use crate::advanced::sync::SyncSession;
use crate::advanced::{Acknowledger, AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use frasil_events::{EventId, SignatureState};
use frasil_space::{HistoryMode, Level, Status, Via};
use frasil_transport::roster::Serving;
use frasil_units::messages::Message;
use frasil_units::stream::Opening;
use std::sync::Arc;

/// A scheme-2 signature: the Ed25519 half, then the ML-DSA-65 half.
const SIGNATURE: usize = 3_373;
const ED25519_HALF: usize = 64;

struct Kept {
    engine: Engine,
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

impl Kept {
    async fn new(clock: &Arc<ManualClock>, key: u8) -> Self {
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

    /// The device opened again on its store.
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

/// `from` hands `to` every event it holds of `space`.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    hand(to, space, from.events(&space).await).await;
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &object).await;
        }
    }
}

async fn hand(to: &Engine, space: EventId, events: Vec<Vec<u8>>) {
    to.follow(space).await;
    let _ = to.ingest(space, events).await;
}

/// `events` with the ML-DSA-65 half of `id` altered at byte `at` of it.
fn forged(events: &[Vec<u8>], id: EventId, at: usize) -> Vec<Vec<u8>> {
    events
        .iter()
        .map(|signed| {
            let mut signed = signed.clone();
            if frasil_events::decode(&signed).unwrap().id() == id {
                let len = signed.len();
                signed[len - SIGNATURE + ED25519_HALF + at] ^= 1;
            }
            signed
        })
        .collect()
}

/// The copy of `id` that `device` holds.
async fn held(device: &Engine, space: EventId, id: EventId) -> Option<Vec<u8>> {
    device
        .events(&space)
        .await
        .into_iter()
        .find(|signed| frasil_events::decode(signed).unwrap().id() == id)
}

async fn status(device: &Engine, space: EventId, id: EventId) -> Option<Status> {
    device
        .read(&space, |r| r.status(&id).cloned())
        .await
        .ok()
        .flatten()
}

/// The state of the ML-DSA-65 half of the copy of `id` that `device`
/// holds.
async fn signature(device: &Engine, space: EventId, id: EventId) -> Option<SignatureState> {
    device
        .read(&space, |r| r.log().and_then(|log| log.signature_state(id)))
        .await
        .ok()
        .flatten()
}

async fn class(device: &Engine, space: EventId, id: EventId) -> Option<&'static str> {
    status(device, space, id)
        .await
        .and_then(|status| status.class().map(frasil_base::errors::Class::name))
}

async fn is_valid(device: &Engine, space: EventId, id: EventId) -> bool {
    status(device, space, id)
        .await
        .as_ref()
        .is_some_and(Status::is_valid)
}

async fn reads(device: &Engine, space: EventId, doc: &Opening) -> String {
    device
        .document(&space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_default()
}

/// What a replica of T decides: each event it holds with its verdict, in
/// canonical order, the level of each device, and the document.
async fn derived(device: &Engine, scene: &Scene) -> (Vec<String>, Vec<Option<Level>>, String) {
    let t = scene.t;
    let verdicts = device
        .read(&t, |r| {
            let log = r.log().expect("a log");
            log.canonical()
                .into_iter()
                .map(|id| {
                    let status = r.status(&id);
                    format!(
                        "{id:?} valid {} class {:?}",
                        status.is_some_and(Status::is_valid),
                        status
                            .and_then(Status::class)
                            .map(frasil_base::errors::Class::name)
                    )
                })
                .collect::<Vec<_>>()
        })
        .await
        .unwrap();
    let mut levels = Vec::new();
    for who in [&scene.alice, &scene.carol, &scene.zed] {
        let id = who.device_id();
        levels.push(device.read(&t, |r| r.level_of(&id)).await.unwrap());
    }
    (verdicts, levels, reads(device, t, &scene.doc).await)
}

struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    carol: Engine,
    zed: Engine,
    t: EventId,
    doc: Opening,
    /// Carol's admission of Zed.
    admission: EventId,
    /// T's events as Alice holds them, each as its author signed it.
    signed: Vec<Vec<u8>>,
    /// Bob, a member of T admitted before the admission, who holds nothing
    /// of T yet.
    bob: Option<Kept>,
}

impl Scene {
    async fn new() -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let alice = Kept::new(&clock, 81).await.engine;
        let carol = Kept::new(&clock, 82).await.engine;
        let zed = Kept::new(&clock, 84).await.engine;
        let t = alice.create_space().await.unwrap();
        alice
            .grant_administrator(
                t,
                carol.public_keys().clone(),
                10,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        let bob = Kept::new(&clock, 85).await;
        alice
            .grant_device(
                t,
                bob.engine.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        bob.engine.follow(t).await;
        carry(&alice, &carol, t).await;
        let admission = carol
            .grant_device(
                t,
                zed.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        carry(&carol, &alice, t).await;
        carry(&alice, &zed, t).await;
        let doc = zed.new_document().unwrap();
        zed.edit_document(t, &doc, |d| {
            d.get_text("body").insert(0, "from Zed").unwrap();
        })
        .await
        .expect("Zed writes");
        carry(&zed, &alice, t).await;
        assert_eq!(reads(&alice, t, &doc).await, "from Zed");
        let signed = alice.events(&t).await;
        Self {
            clock,
            alice,
            carol,
            zed,
            t,
            doc,
            admission,
            signed,
            bob: Some(bob),
        }
    }

    fn bob(&mut self) -> Kept {
        self.bob.take().expect("Bob")
    }

    /// A member of T that holds nothing of it yet.
    async fn member(&self, key: u8) -> Kept {
        let device = Kept::new(&self.clock, key).await;
        self.alice
            .grant_device(
                self.t,
                device.engine.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        device.engine.follow(self.t).await;
        device
    }

    /// T's events with the admission's ML-DSA-65 half altered at `at`, and
    /// the grant of every member admitted since.
    async fn forged(&self, at: usize) -> Vec<Vec<u8>> {
        forged(&self.alice.events(&self.t).await, self.admission, at)
    }

    /// Hands `to` T's events with the admission forged; with `keys_first`,
    /// `to` holds every other event, and so Carol's keys, before.
    async fn hand_forged(&self, to: &Engine, keys_first: bool) {
        let forged = self.forged(1).await;
        if keys_first {
            // What T held before the admission.
            let before: Vec<Vec<u8>> = forged
                .iter()
                .take_while(|signed| frasil_events::decode(signed).unwrap().id() != self.admission)
                .cloned()
                .collect();
            hand(to, self.t, before).await;
            assert!(
                to.read(&self.t, |r| r.level_of(&self.carol.device_id()))
                    .await
                    .unwrap()
                    .is_some(),
                "Carol's grant, which names her keys, is held first"
            );
        }
        hand(to, self.t, forged).await;
    }
}

/// Runs one sync session between `a` and `b` until neither has more to
/// say, and returns every event `a` sent `b`.
async fn sync(a: &Engine, b: &Engine, space: EventId) -> Vec<EventId> {
    sync_serving(a, b, space, Serving::Everything).await
}

/// [`sync`], with `a` serving as `serving` says.
async fn sync_serving(a: &Engine, b: &Engine, space: EventId, serving: Serving) -> Vec<EventId> {
    let (mut sa, mut sb) = (SyncSession::new(space), SyncSession::new(space));
    sa.set_serving(serving);
    let mut to_b = a.sync_start(&mut sa).await.unwrap();
    let mut to_a = b.sync_start(&mut sb).await.unwrap();
    let mut sent = Vec::new();
    for _ in 0..256 {
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
        for message in std::mem::take(&mut to_b) {
            if let Message::Events { events } = &message.message {
                sent.extend(
                    events
                        .iter()
                        .map(|signed| frasil_events::decode(signed).unwrap().id()),
                );
            }
            let by = Acknowledger::Member(a.device_id().0);
            to_a.extend(b.sync_receive(&mut sb, by, message).await.unwrap());
        }
        for message in std::mem::take(&mut to_a) {
            let by = Acknowledger::Member(b.device_id().0);
            to_b.extend(a.sync_receive(&mut sa, by, message).await.unwrap());
        }
    }
    sent
}

async fn forged_half_gives_way(keys_first: bool) {
    let mut scene = Scene::new().await;
    let t = scene.t;
    let mut bob = scene.bob();
    scene.hand_forged(&bob.engine, keys_first).await;
    assert_eq!(
        class(&bob.engine, t, scene.admission).await,
        Some("BadSignature"),
        "the forged copy is held and refused"
    );
    assert_eq!(reads(&bob.engine, t, &scene.doc).await, "");
    // The signed admission, handed by every honest holder.
    carry(&scene.alice, &bob.engine, t).await;
    carry(&scene.carol, &bob.engine, t).await;
    assert!(
        is_valid(&bob.engine, t, scene.admission).await,
        "the held copy whose half fails gives way to the signed one"
    );
    assert_eq!(
        held(&bob.engine, t, scene.admission).await,
        held(&scene.alice, t, scene.admission).await
    );
    assert_eq!(reads(&bob.engine, t, &scene.doc).await, "from Zed");
    // A device handed the signed events first decides the same.
    let fay = scene.member(86).await;
    carry(&scene.alice, &fay.engine, t).await;
    carry(&scene.alice, &bob.engine, t).await;
    assert_eq!(
        derived(&bob.engine, &scene).await,
        derived(&fay.engine, &scene).await
    );
    // The signed copy is what is kept at rest.
    let before = derived(&bob.engine, &scene).await;
    bob.reopen().await;
    assert_eq!(derived(&bob.engine, &scene).await, before);
    assert_eq!(
        held(&bob.engine, t, scene.admission).await,
        held(&scene.alice, t, scene.admission).await
    );
}

/// A member handed an event with its ML-DSA-65 half forged holds it
/// refused; the event its author signed, handed afterwards, takes its
/// place, and the member then decides what a member handed the signed
/// event first decides, after a restart too.
#[tokio::test]
async fn a_forged_half_gives_way_to_the_event_its_author_signed() {
    forged_half_gives_way(false).await;
}

/// The same when the member held the author's keys before the forged copy
/// arrived.
#[tokio::test]
async fn a_forged_half_gives_way_when_the_authors_keys_were_held_first() {
    forged_half_gives_way(true).await;
}

/// A forged copy kept at rest gives way to the signed event handed after a
/// restart.
#[tokio::test]
async fn a_forged_half_kept_at_rest_gives_way_after_a_restart() {
    let mut scene = Scene::new().await;
    let t = scene.t;
    let mut bob = scene.bob();
    scene.hand_forged(&bob.engine, false).await;
    bob.reopen().await;
    assert_eq!(
        class(&bob.engine, t, scene.admission).await,
        Some("BadSignature")
    );
    carry(&scene.alice, &bob.engine, t).await;
    assert!(is_valid(&bob.engine, t, scene.admission).await);
    assert_eq!(reads(&bob.engine, t, &scene.doc).await, "from Zed");
    bob.reopen().await;
    assert!(is_valid(&bob.engine, t, scene.admission).await);
    assert_eq!(reads(&bob.engine, t, &scene.doc).await, "from Zed");
}

/// A member that holds a copy whose half fails does not hand it on in a
/// sync session: the member it syncs with takes the event from a device
/// that holds the signed one.
#[tokio::test]
async fn a_copy_whose_half_fails_is_not_handed_on() {
    let mut scene = Scene::new().await;
    let t = scene.t;
    let bob = scene.bob();
    let dana = scene.member(87).await;
    scene.hand_forged(&bob.engine, false).await;
    assert_eq!(
        class(&bob.engine, t, scene.admission).await,
        Some("BadSignature")
    );
    let sent = sync(&bob.engine, &dana.engine, t).await;
    assert!(!sent.is_empty(), "Bob hands Dana what he holds");
    assert!(
        !sent.contains(&scene.admission),
        "but not the copy whose half fails"
    );
    assert_ne!(
        class(&dana.engine, t, scene.admission).await,
        Some("BadSignature")
    );
    sync(&scene.alice, &dana.engine, t).await;
    assert!(is_valid(&dana.engine, t, scene.admission).await);
    assert_eq!(reads(&dana.engine, t, &scene.doc).await, "from Zed");
}

/// An event held as its author signed it is not replaced by a copy with
/// a forged half, before or after a restart.
#[tokio::test]
async fn a_verified_event_is_not_replaced() {
    let mut scene = Scene::new().await;
    let t = scene.t;
    let mut bob = scene.bob();
    carry(&scene.alice, &bob.engine, t).await;
    let signed = held(&scene.alice, t, scene.admission).await;
    assert!(is_valid(&bob.engine, t, scene.admission).await);
    hand(&bob.engine, t, scene.forged(1).await).await;
    hand(&bob.engine, t, scene.forged(2).await).await;
    assert!(is_valid(&bob.engine, t, scene.admission).await);
    assert_eq!(held(&bob.engine, t, scene.admission).await, signed);
    bob.reopen().await;
    hand(&bob.engine, t, scene.forged(3).await).await;
    assert!(is_valid(&bob.engine, t, scene.admission).await);
    assert_eq!(held(&bob.engine, t, scene.admission).await, signed);
    assert_eq!(reads(&bob.engine, t, &scene.doc).await, "from Zed");
}

/// Two copies whose halves both fail: the one held stays, and the other
/// does not take its place.
#[tokio::test]
async fn two_forged_copies_do_not_take_turns() {
    let mut scene = Scene::new().await;
    let t = scene.t;
    let mut bob = scene.bob();
    let first = scene.forged(1).await;
    let second = scene.forged(2).await;
    hand(&bob.engine, t, first.clone()).await;
    let kept = held(&bob.engine, t, scene.admission).await;
    assert!(kept.is_some());
    for events in [&second, &first, &second] {
        hand(&bob.engine, t, events.clone()).await;
        assert_eq!(held(&bob.engine, t, scene.admission).await, kept);
        assert_eq!(
            class(&bob.engine, t, scene.admission).await,
            Some("BadSignature")
        );
    }
    bob.reopen().await;
    hand(&bob.engine, t, second).await;
    assert_eq!(held(&bob.engine, t, scene.admission).await, kept);
    // The signed event still takes its place.
    hand(&bob.engine, t, scene.signed.clone()).await;
    assert!(is_valid(&bob.engine, t, scene.admission).await);
}

/// Erin follows T before she is admitted, so she cannot open the grant that
/// names Carol's keys. Handed the forged admission, she holds it
/// unchecked.
async fn outside_with_forged(scene: &Scene) -> Kept {
    let erin = Kept::new(&scene.clock, 89).await;
    hand(&erin.engine, scene.t, scene.forged(1).await).await;
    assert_eq!(
        signature(&erin.engine, scene.t, scene.admission).await,
        Some(SignatureState::NoHybridKey),
        "without Carol's keys the forged copy is held unchecked"
    );
    erin
}

/// A forged copy by an author whose keys the device does not hold stays as
/// it is: the signed copy, handed afterwards, does not take its place, for
/// the device cannot tell which of the two its author signed.
#[tokio::test]
async fn a_forged_copy_stays_while_its_authors_keys_are_not_held() {
    let scene = Scene::new().await;
    let t = scene.t;
    let mut erin = outside_with_forged(&scene).await;
    let kept = held(&erin.engine, t, scene.admission).await;
    hand(&erin.engine, t, scene.signed.clone()).await;
    assert_eq!(held(&erin.engine, t, scene.admission).await, kept);
    assert_eq!(
        signature(&erin.engine, t, scene.admission).await,
        Some(SignatureState::NoHybridKey)
    );
    erin.reopen().await;
    hand(&erin.engine, t, scene.signed.clone()).await;
    assert_eq!(held(&erin.engine, t, scene.admission).await, kept);
}

/// The author's keys reach the device in the same hand as the signed
/// event: once they are held, the forged copy fails and gives way to the
/// signed one, and the device decides what a member handed the signed
/// event first decides.
#[tokio::test]
async fn keys_handed_with_the_signed_event_let_it_take_a_forged_copys_place() {
    let scene = Scene::new().await;
    let t = scene.t;
    let erin = outside_with_forged(&scene).await;
    scene
        .alice
        .grant_device(
            t,
            erin.engine.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carry(&scene.alice, &erin.engine, t).await;
    assert!(is_valid(&erin.engine, t, scene.admission).await);
    assert_eq!(
        held(&erin.engine, t, scene.admission).await,
        held(&scene.alice, t, scene.admission).await
    );
    let fay = scene.member(86).await;
    carry(&scene.alice, &fay.engine, t).await;
    carry(&scene.alice, &erin.engine, t).await;
    assert_eq!(
        derived(&erin.engine, &scene).await,
        derived(&fay.engine, &scene).await
    );
}

/// A member whose newest event of the space is a copy whose half fails
/// does not state it as a head: asked for it, it would answer `Missing`,
/// and a statement whose author does not serve its heads is junk. It
/// states the parents it holds in its place.
#[tokio::test]
async fn a_copy_whose_half_fails_is_not_stated_as_a_head() {
    let mut scene = Scene::new().await;
    let t = scene.t;
    let bob = scene.bob();
    // T's events up to the admission, which is then Bob's only head.
    let mut upto = Vec::new();
    for signed in scene.forged(1).await {
        let id = frasil_events::decode(&signed).unwrap().id();
        upto.push(signed);
        if id == scene.admission {
            break;
        }
    }
    hand(&bob.engine, t, upto).await;
    assert_eq!(
        class(&bob.engine, t, scene.admission).await,
        Some("BadSignature")
    );
    let held_heads = bob.engine.read(&t, |r| r.heads()).await.unwrap();
    assert_eq!(held_heads, vec![scene.admission]);
    let (_, stated) = bob.engine.head_statement(&t).await.unwrap();
    let parents = frasil_events::decode(&held(&bob.engine, t, scene.admission).await.unwrap())
        .unwrap()
        .parents()
        .to_vec();
    assert!(!stated.is_empty());
    assert!(
        !stated.contains(&scene.admission),
        "the copy whose half fails is not stated"
    );
    assert!(stated.iter().all(|head| parents.contains(head)));
    // Once the signed event takes its place, it is stated.
    hand(&bob.engine, t, scene.signed.clone()).await;
    let (_, stated) = bob.engine.head_statement(&t).await.unwrap();
    assert!(!stated.iter().any(|head| parents.contains(head)));
}

/// A member that serves only catch-up serves, asked by ID, the parents of
/// what it served, but not a copy whose half fails.
#[tokio::test]
async fn a_copy_whose_half_fails_is_not_served_as_a_parent_under_catch_up() {
    let mut scene = Scene::new().await;
    let t = scene.t;
    let bob = scene.bob();
    // Dana's grant rests on Zed's unit, which rests on the admission.
    let dana = scene.member(87).await;
    scene.hand_forged(&bob.engine, false).await;
    let sent = sync_serving(&bob.engine, &dana.engine, t, Serving::CatchUp).await;
    assert!(!sent.is_empty(), "Bob serves the catch-up");
    assert!(
        !sent.contains(&scene.admission),
        "but not the copy whose half fails"
    );
    assert_ne!(
        class(&dana.engine, t, scene.admission).await,
        Some("BadSignature")
    );
}
