//! An ID no parent gives where a replica no longer holds the past it came
//! through (events.md, 3.11 Cuts): an event that declares one is void and
//! hands down nothing, a snapshot unit stubs only a unit that hands down
//! every cut it declares and a space snapshot's stub carries the cuts its
//! unit hands down (units.md, 2.10 Stubs), and a unit is of a forgotten
//! past when the kept checkpoint reaches every cut it declares (roster.md,
//! 3.15.6).
//!
//! Most scenes run twice, once where a unit declares such an ID beside its
//! cuts and once where it declares its cuts alone, and the two runs must
//! agree, at a full replica and at one that forgot once and twice. A unit
//! that declares such an ID is signed here by hand. The last scene reads
//! what a parent the replica dropped gives (events.md, 3.11 Cuts).

use super::*;
use crate::advanced::{Acknowledger, Clock, ManualClock, MemorySlot, MemoryStore};
use frasil_store::{DeviceBoundSlot, Store};
use std::sync::Arc;

const DAY: u64 = 86_400;

/// A device whose store outlives it, so that it opens again.
pub(super) struct Stored {
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

impl Stored {
    pub(super) async fn create(key: u8, clock: &Arc<ManualClock>) -> (Engine, Self) {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
        let platform = Platform::new(store, slot).with_clock(clock.clone() as Arc<dyn Clock>);
        let (engine, sealed) = Engine::create(
            platform.clone(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        (
            engine,
            Self {
                platform,
                sealed: sealed.to_vec(),
                key,
            },
        )
    }

    pub(super) async fn open(&self) -> Engine {
        let engine = Engine::open(
            self.platform.clone(),
            &self.sealed,
            &[self.key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        engine
    }
}

pub(super) async fn append(device: &Engine, space: EventId, doc: &Opening, word: &str) -> EventId {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), word).unwrap();
        })
        .await
        .unwrap()
}

async fn try_append(device: &Engine, space: EventId, doc: &Opening, word: &str) -> bool {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), word).unwrap();
        })
        .await
        .is_ok()
}

/// A unit of `doc` by `device` that appends `word` and declares, beside
/// the cuts its parents give it, each of `beside`.
async fn edit_beside(
    device: &Engine,
    space: EventId,
    doc: &Opening,
    word: &str,
    beside: &[EventId],
) -> EventId {
    if beside.is_empty() {
        return append(device, space, doc, word).await;
    }
    edit_on(device, space, doc, word, None, beside).await
}

/// A unit of `doc` by `device` that appends `word`, on `parents`, or on
/// the device's heads when `None`, and that declares, beside the cuts
/// those parents give it, each of `beside`.
pub(super) async fn edit_on(
    device: &Engine,
    space: EventId,
    doc: &Opening,
    word: &str,
    parents: Option<Vec<EventId>>,
    beside: &[EventId],
) -> EventId {
    let me = device.device_id();
    let stream = doc.stream();
    let mut state = device.lock().await;
    let (key_reference, key) = device.sealing(&state, &space).unwrap();
    let refs = Engine::unit_refs(&state, &space, &me);
    let (seq, prev) = Engine::next(&state, &space, &me);
    let replica = state.replicas.get(&space).unwrap();
    let parents = parents.unwrap_or_else(|| replica.parents(prev));
    let mut cuts = replica.cuts_for(&parents).unwrap();
    cuts.extend_from_slice(beside);
    cuts.sort_unstable();
    cuts.dedup();
    let edited = crate::documents::loro_state(replica, &stream)
        .map_or_else(loro::LoroDoc::new, |loro| loro.doc().fork());
    edited.set_record_timestamp(true);
    let incarnation = frasil_adapter_loro::Incarnation {
        space: space.0,
        stream,
        author: me.0,
        incarnation: seq,
    };
    let mut writer = frasil_adapter_loro::write::Writer::new(&edited, incarnation).unwrap();
    let body = edited.get_text("body");
    body.insert(body.len_unicode(), word).unwrap();
    let content = crate::documents::edit_contents(&edited, &mut writer, &|c: &[u8]| Ok(c.len()))
        .unwrap()
        .remove(0);
    let mut inner = frasil_units::Inner::new(doc.type_.clone(), content);
    inner.refs = refs;
    let inner = inner.with_opening(doc.clone());
    let draft = frasil_units::unit::Draft {
        log: space,
        seq,
        prev,
        parents,
        scheme: Scheme::Ed25519,
        stream,
        key_reference,
        stream_prev: replica.last_unit_in(&stream, &me),
        objects: Vec::new(),
        compacts: None,
        supersedes: Vec::new(),
    };
    let signed = draft
        .write_with_cuts(
            device.signer(),
            &key,
            &inner.encode(),
            &device.platform().nonce::<24>().unwrap(),
            &cuts,
        )
        .signed;
    device
        .commit_own(&mut state, space, &signed, None)
        .await
        .unwrap()
}

/// What `device` sent is durable: a peer acknowledged it.
pub(super) async fn durable(device: &Engine, space: EventId) {
    let sent = device.outbox(&space).await;
    device
        .acknowledge(space, Acknowledger::Peer([1; 32]), &sent)
        .await
        .unwrap();
}

/// `a` and `b` exchange what they hold and acknowledge the checkpoint
/// waiting, until each holds what the other does.
pub(super) async fn agree(a: &Engine, b: &Engine, space: EventId) {
    for _ in 0..3 {
        carry(a, b, space).await;
        carry(b, a, space).await;
        let _ = a.acknowledge_checkpoint(space).await;
        let _ = b.acknowledge_checkpoint(space).await;
    }
    carry(a, b, space).await;
    carry(b, a, space).await;
}

/// Carries what `from` holds except `except`.
async fn carry_except(from: &Engine, to: &Engine, space: EventId, except: EventId) {
    to.follow(space).await;
    let events: Vec<Vec<u8>> = from
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).unwrap().id() != except)
        .collect();
    to.ingest(space, events).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &object).await.unwrap();
        }
    }
}

/// `from` serves `to` the events `to` asks for; whether `id` was among
/// them.
async fn serve_wanted(from: &Engine, to: &Engine, space: EventId, id: EventId) -> bool {
    let wanted = to.read(&space, |r| r.wanted()).await.unwrap();
    let served: Vec<Vec<u8>> = from
        .read(&space, |r| {
            let log = r.log().unwrap();
            wanted
                .iter()
                .filter_map(|id| log.event(*id).map(|e| e.signed()))
                .collect()
        })
        .await
        .unwrap();
    to.ingest(space, served).await.unwrap();
    wanted.contains(&id)
}

/// How `device` holds `id`: placed, pending, dropped, as a stub, and its
/// verdict's class.
async fn look(device: &Engine, space: EventId, id: EventId) -> String {
    device
        .read(&space, |r| {
            let log = r.log().unwrap();
            let verdict = match r.status(&id) {
                None => "none".to_string(),
                Some(s) if s.is_valid() => "valid".to_string(),
                Some(s) => format!("{:?}", s.class()),
            };
            format!(
                "placed {}, pending {}, dropped {}, stub {}, verdict {verdict}",
                log.contains(id),
                log.is_pending(id),
                log.is_dropped(id),
                log.stub(id).is_some(),
            )
        })
        .await
        .unwrap()
}

/// How many events `device` holds pending, or judges `Pending`.
async fn waiting(device: &Engine, space: EventId) -> usize {
    device
        .read(&space, |r| {
            let log = r.log().unwrap();
            log.events()
                .chain(log.pending())
                .filter(|e| {
                    log.is_pending(e.id()) || format!("{:?}", r.status(&e.id())).contains("Pending")
                })
                .count()
        })
        .await
        .unwrap()
}

async fn stub_cuts(device: &Engine, space: EventId, id: EventId) -> Option<usize> {
    device
        .read(&space, |r| r.log().unwrap().stub(id).map(|s| s.cuts.len()))
        .await
        .unwrap()
}

/// The ID that `with_id` adds beside the cuts.
fn beside(with_id: bool) -> Vec<EventId> {
    if with_id { vec![NOWHERE] } else { Vec::new() }
}

/// Alice and Bob administer a space whose document holds "0"; both
/// devices open again.
struct Pair {
    clock: Arc<ManualClock>,
    alice: Engine,
    at: Stored,
    bob: Engine,
    space: EventId,
    doc: Opening,
}

async fn pair() -> Pair {
    pair_at(Level::Administer).await
}

/// Alice administers and Bob holds `level`.
async fn pair_at(level: Level) -> Pair {
    let clock = Arc::new(ManualClock::new(100, Some(1_800_000_000)));
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    let rank = (level == Level::Administer).then_some(200);
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            level,
            rank,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    carry(&alice, &bob, space).await;
    if level == Level::Administer {
        bob.enrol(&space).await.unwrap();
    }
    carry(&bob, &alice, space).await;
    carry(&alice, &bob, space).await;
    Pair {
        clock,
        alice,
        at,
        bob,
        space,
        doc,
    }
}

/// Alice writes, a checkpoint by Bob takes effect at both, and Alice
/// forgets its past, `times` times. Then a new document holds "0": a
/// snapshot of it covers no unit Alice forgot, so she can check it.
async fn forget(p: &mut Pair, times: u8) {
    for _ in 0..times {
        append(&p.alice, p.space, &p.doc, " f").await;
        carry(&p.alice, &p.bob, p.space).await;
        let was = in_effect(&p.alice, p.space).await;
        p.bob.propose_checkpoint(p.space).await.unwrap();
        agree(&p.bob, &p.alice, p.space).await;
        let now = in_effect(&p.alice, p.space).await;
        assert!(now.is_some() && now != was, "the next checkpoint");
        durable(&p.alice, p.space).await;
        assert!(p.alice.forget_before_checkpoint(p.space).await.unwrap() > 0);
    }
    if times > 0 {
        p.doc = p.alice.new_document().unwrap();
        append(&p.alice, p.space, &p.doc, "0").await;
        carry(&p.alice, &p.bob, p.space).await;
    }
}

/// A checkpoint by Alice in effect at both, when `checkpoint`; then a
/// void unit on Bob's heads, placed at both, that declares the checkpoint
/// and, with `with_id`, an ID no parent gives. Returns the checkpoint.
async fn checkpoint_and_void_unit(p: &Pair, checkpoint: bool, with_id: bool) -> Option<EventId> {
    let mut cuts = Vec::new();
    if checkpoint {
        p.alice.propose_checkpoint(p.space).await.unwrap();
        agree(&p.alice, &p.bob, p.space).await;
        cuts.push(in_effect(&p.alice, p.space).await.unwrap());
        assert_eq!(in_effect(&p.bob, p.space).await, cuts.first().copied());
    }
    let c = cuts.first().copied();
    cuts.extend(beside(with_id));
    let on = heads(&p.bob, p.space).await;
    void_unit(&[&p.bob, &p.alice], p.space, on, 9, &cuts).await;
    c
}

/// Runs a scene with and without the ID and checks that they agree on
/// each line but those `differs` names.
async fn alike<F, Fut>(name: &str, scene: F, differs: &[&str])
where
    F: Fn(bool) -> Fut,
    Fut: core::future::Future<Output = Vec<String>>,
{
    eprintln!("{name}, without the ID");
    let without = scene(false).await;
    eprintln!("{name}, with the ID");
    let with = scene(true).await;
    assert_eq!(without.len(), with.len(), "{name}");
    for (a, b) in without.iter().zip(&with) {
        if differs.iter().any(|d| a.starts_with(d)) {
            continue;
        }
        assert_eq!(a, b, "{name}: with the ID as without it");
    }
}

/// A newcomer admitted "from now on" on a unit that declares the
/// checkpoint in effect and an ID no parent gives, which is void and hands
/// down nothing, holds that unit as a stub of the cuts it hands down. Its
/// admission is valid, its units are valid at the members, theirs at it,
/// and the texts agree, as where the unit declares its cuts alone, with a
/// checkpoint or without one, and where the member that made its snapshot
/// forgot once or twice.
#[tokio::test]
async fn a_newcomer_admitted_on_a_unit_that_declares_such_an_id() {
    for (checkpoint, forgets) in [(false, 0), (true, 0), (true, 1), (true, 2)] {
        let scene = |with_id: bool| async move {
            let mut out = Vec::new();
            let mut p = pair().await;
            forget(&mut p, forgets).await;
            let c = checkpoint_and_void_unit(&p, checkpoint, with_id).await;
            let mut cuts: Vec<EventId> = c.into_iter().collect();
            cuts.extend(beside(with_id));
            let carrier = unit_declaring(&p.alice, p.space, &cuts).await;
            let dave = device(4).await;
            let admitting = p
                .alice
                .grant_device(
                    p.space,
                    dave.public_keys().clone(),
                    Level::Write,
                    HistoryMode::FromNowOn,
                    Via::Code,
                )
                .await
                .unwrap();
            assert!(
                parents_of(&p.alice, p.space, admitting)
                    .await
                    .contains(&carrier)
            );
            let snapshot = p
                .alice
                .newcomer_snapshot(&p.space, admitting)
                .await
                .unwrap();
            dave.follow(p.space).await;
            dave.adopt_snapshot(p.space, &snapshot.signed, snapshot.parts())
                .await
                .unwrap();
            carry(&p.alice, &dave, p.space).await;
            out.push(format!(
                "the stub carries {:?} cuts",
                stub_cuts(&dave, p.space, carrier).await
            ));
            let admission = look(&dave, p.space, admitting).await;
            out.push(format!("admission at dave: {admission}"));
            if forgets > 0 && !admission.ends_with("valid") {
                // A newcomer admitted by a member that forgot waits here
                // with the ID as without it.
                return out;
            }
            assert!(admission.ends_with("valid"), "{admission}");
            let his = write(&dave, p.space, &p.doc).await.expect("dave writes");
            out.push(format!(
                "his unit at dave: {}",
                look(&dave, p.space, his).await
            ));
            carry(&dave, &p.alice, p.space).await;
            let at_alice = look(&p.alice, p.space, his).await;
            assert!(at_alice.ends_with("valid"), "{at_alice}");
            out.push(format!("his unit at alice: {at_alice}"));
            let hers = write(&p.alice, p.space, &p.doc).await.unwrap();
            carry(&p.alice, &dave, p.space).await;
            let at_dave = look(&dave, p.space, hers).await;
            assert!(at_dave.ends_with("valid"), "{at_dave}");
            out.push(format!("her unit at dave: {at_dave}"));
            let texts = (
                text(&p.alice, p.space, &p.doc).await,
                text(&dave, p.space, &p.doc).await,
            );
            assert_eq!(texts.0, texts.1);
            out.push(format!("texts {texts:?}"));
            out.push(format!(
                "waiting at dave: {}",
                waiting(&dave, p.space).await
            ));
            p.alice.propose_checkpoint(p.space).await.unwrap();
            agree(&p.alice, &p.bob, p.space).await;
            carry(&p.alice, &dave, p.space).await;
            let next = in_effect(&p.alice, p.space).await;
            assert!(next.is_some() && next != c);
            let at_dave = in_effect(&dave, p.space).await == next;
            out.push(format!("the next checkpoint in effect at dave: {at_dave}"));
            out
        };
        alike(
            &format!("checkpoint {checkpoint}, forgets {forgets}"),
            scene,
            &["the stub carries"],
        )
        .await;
    }
}

/// A unit declares such an ID, one no event before it declares, and is
/// void; declaring its cuts alone, it is valid and a member collects it
/// under a snapshot unit that stands for it. The member opens again, and
/// the unit's writer writes on it and checkpoints: at the member, the
/// unit is void where it declares the ID, the next unit is valid, the
/// next checkpoint takes effect, nothing waits and the texts agree, with
/// a checkpoint or without one, and where that member forgot once or
/// twice before.
#[tokio::test]
async fn a_member_that_collected_a_unit_that_declares_such_an_id_opens_again() {
    for (checkpoint, forgets) in [(false, 0), (true, 0), (true, 1), (true, 2)] {
        let scene = |with_id: bool| async move {
            let mut out = Vec::new();
            let mut p = pair().await;
            forget(&mut p, forgets).await;
            let c = checkpoint_and_void_unit(&p, checkpoint, false).await;
            let unit = edit_beside(&p.bob, p.space, &p.doc, " b", &beside(with_id)).await;
            p.bob.compact(p.space, p.doc.stream()).await.unwrap();
            carry(&p.bob, &p.alice, p.space).await;
            durable(&p.alice, p.space).await;
            p.clock.advance(8 * DAY);
            let gone = p.alice.collect(p.space).await.unwrap();
            assert!(with_id || gone.contains(&unit), "alice collects the unit");
            out.push(format!("varies: collected {}", gone.contains(&unit)));
            let at_bob = look(&p.bob, p.space, unit).await;
            assert_eq!(at_bob.ends_with("valid"), !with_id, "{at_bob}");
            let next = append(&p.bob, p.space, &p.doc, " c").await;
            p.bob.propose_checkpoint(p.space).await.unwrap();
            agree(&p.bob, &p.alice, p.space).await;
            let c2 = in_effect(&p.bob, p.space).await;
            assert!(c2.is_some() && c2 != c);
            out.push(format!(
                "before opening again: in effect at alice as at bob {}",
                in_effect(&p.alice, p.space).await == c2
            ));
            let Pair {
                alice,
                at,
                bob,
                space,
                doc,
                ..
            } = p;
            drop(alice);
            let alice = at.open().await;
            carry(&bob, &alice, space).await;
            agree(&bob, &alice, space).await;
            let held = look(&alice, space, unit).await;
            assert!(!with_id || !held.ends_with("valid"), "{held}");
            out.push(format!("varies: opened again: unit {held}"));
            let n = look(&alice, space, next).await;
            assert!(n.ends_with("valid"), "{n}");
            out.push(format!("opened again: bob's next unit {n}"));
            assert_eq!(in_effect(&alice, space).await, c2, "in effect at alice");
            assert_eq!(waiting(&alice, space).await, 0);
            assert!(try_append(&alice, space, &doc, " a").await);
            carry(&alice, &bob, space).await;
            carry(&bob, &alice, space).await;
            let texts = (
                text(&alice, space, &doc).await,
                text(&bob, space, &doc).await,
            );
            assert_eq!(texts.0, texts.1);
            assert_eq!(texts.0.contains(" b"), !with_id);
            out.push(format!("varies: texts {texts:?}"));
            bob.propose_checkpoint(space).await.unwrap();
            agree(&bob, &alice, space).await;
            let c3 = in_effect(&bob, space).await;
            assert!(c3.is_some() && c3 != c2);
            assert_eq!(in_effect(&alice, space).await, c3, "the next at alice");
            out
        };
        alike(
            &format!("checkpoint {checkpoint}, forgets {forgets}"),
            scene,
            &["varies:"],
        )
        .await;
    }
}

/// A unit after a checkpoint declares such an ID, and is void; a later
/// checkpoint places it in its past. A member that forgot that past, once
/// or twice, does not take it when it reaches the member again, alone or
/// with everything else, as one that forgot nothing does not. Declaring
/// its cuts alone, the unit is valid, and a member that forgot and no
/// longer holds it drops it as of that past and keeps its text. The texts
/// agree.
#[tokio::test]
async fn a_unit_of_a_forgotten_past_that_declares_such_an_id() {
    for (forgets, alone) in [(0, false), (1, false), (1, true), (2, false), (2, true)] {
        let scene = |with_id: bool| async move {
            let mut out = Vec::new();
            let p = pair().await;
            let c1 = checkpoint_and_void_unit(&p, true, with_id).await;
            let unit = edit_beside(&p.bob, p.space, &p.doc, " b", &beside(with_id)).await;
            p.bob.compact(p.space, p.doc.stream()).await.unwrap();
            carry(&p.bob, &p.alice, p.space).await;
            p.bob.propose_checkpoint(p.space).await.unwrap();
            agree(&p.bob, &p.alice, p.space).await;
            let c2 = in_effect(&p.alice, p.space).await;
            assert!(c2.is_some() && c2 != c1);
            durable(&p.alice, p.space).await;
            if forgets >= 1 {
                assert!(p.alice.forget_before_checkpoint(p.space).await.unwrap() > 0);
            }
            append(&p.bob, p.space, &p.doc, " c").await;
            carry(&p.bob, &p.alice, p.space).await;
            durable(&p.alice, p.space).await;
            p.clock.advance(8 * DAY);
            let gone = p.alice.collect(p.space).await.unwrap();
            out.push(format!(
                "varies: collected the unit: {}",
                gone.contains(&unit)
            ));
            if forgets >= 2 {
                p.bob.propose_checkpoint(p.space).await.unwrap();
                agree(&p.bob, &p.alice, p.space).await;
                let c3 = in_effect(&p.alice, p.space).await;
                assert!(c3.is_some() && c3 != c2);
                durable(&p.alice, p.space).await;
                assert!(p.alice.forget_before_checkpoint(p.space).await.unwrap() > 0);
            }
            let Pair {
                alice,
                at,
                bob,
                space,
                doc,
                ..
            } = p;
            drop(alice);
            let alice = at.open().await;
            let at_bob = look(&bob, space, unit).await;
            assert_eq!(at_bob.ends_with("valid"), !with_id, "{at_bob}");
            out.push(format!(
                "varies: opened again: unit {}",
                look(&alice, space, unit).await
            ));
            let read = text(&alice, space, &doc).await;
            assert_eq!(read.contains(" b"), !with_id);
            out.push(format!("varies: opened again: text {read:?}"));
            if alone {
                let signed = bob
                    .read(&space, |r| r.log().unwrap().event(unit).unwrap().signed())
                    .await
                    .unwrap();
                alice.ingest(space, vec![signed]).await.unwrap();
                let held = look(&alice, space, unit).await;
                assert!(with_id || held.contains("dropped true"), "{held}");
                assert!(!with_id || !held.ends_with("valid"), "{held}");
                out.push(format!("varies: the unit alone: {held}"));
                assert_eq!(text(&alice, space, &doc).await, read);
            }
            carry(&bob, &alice, space).await;
            let held = look(&alice, space, unit).await;
            if forgets >= 1 && !with_id {
                assert!(held.contains("dropped true"), "{held}");
            }
            assert!(!with_id || !held.ends_with("valid"), "{held}");
            out.push(format!("varies: bob sent all: unit {held}"));
            let texts = (
                text(&alice, space, &doc).await,
                text(&bob, space, &doc).await,
            );
            assert_eq!(texts.0, texts.1);
            out.push(format!("varies: bob sent all: texts {texts:?}"));
            drop(alice);
            let alice = at.open().await;
            carry(&bob, &alice, space).await;
            out.push(format!(
                "varies: opened again: unit {}",
                look(&alice, space, unit).await
            ));
            assert_eq!(waiting(&alice, space).await, 0);
            assert!(try_append(&alice, space, &doc, " a").await);
            carry(&alice, &bob, space).await;
            let texts = (
                text(&alice, space, &doc).await,
                text(&bob, space, &doc).await,
            );
            assert_eq!(texts.0, texts.1);
            assert_eq!(texts.0.contains(" b"), !with_id);
            out.push(format!("varies: after her unit: texts {texts:?}"));
            out
        };
        alike(
            &format!("forgets {forgets}, alone {alone}"),
            scene,
            &["varies:"],
        )
        .await;
    }
}

/// Carol forks: a twin of a unit that every checkpoint after it places,
/// at the unit's place in her chain, on a later checkpoint that Alice has
/// not received, and declaring that checkpoint, with or without such an ID
/// beside it. At Alice, who forgot nothing, once or twice, the twin waits
/// for the later checkpoint, which she asks for, also after she opens
/// again; the original that reaches her again is of the past she forgot.
/// Once the later checkpoint arrives, the twin is `Forked`, as at Bob, who
/// holds everything.
#[tokio::test]
async fn a_forked_twin_after_a_checkpoint_not_received_waits_for_it() {
    for forgets in [0u8, 1, 2] {
        let scene = |with_id: bool| async move {
            let mut out = Vec::new();
            let p = pair().await;
            let (carol, _) = Stored::create(3, &p.clock).await;
            let space = p.space;
            p.alice
                .grant_device(
                    space,
                    carol.public_keys().clone(),
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
            carry(&p.alice, &p.bob, space).await;
            carry(&p.alice, &carol, space).await;
            p.alice.propose_checkpoint(space).await.unwrap();
            agree(&p.alice, &p.bob, space).await;
            carry(&p.bob, &carol, space).await;
            let unit = append(&carol, space, &p.doc, " w").await;
            carry(&carol, &p.bob, space).await;
            carry(&carol, &p.alice, space).await;
            p.bob.compact(space, p.doc.stream()).await.unwrap();
            carry(&p.bob, &p.alice, space).await;
            if forgets >= 1 {
                p.bob.propose_checkpoint(space).await.unwrap();
                agree(&p.bob, &p.alice, space).await;
                durable(&p.alice, space).await;
                assert!(p.alice.forget_before_checkpoint(space).await.unwrap() > 0);
                append(&p.bob, space, &p.doc, " c").await;
                carry(&p.bob, &p.alice, space).await;
                durable(&p.alice, space).await;
                p.clock.advance(8 * DAY);
                let gone = p.alice.collect(space).await.unwrap();
                out.push(format!("collected carol's unit: {}", gone.contains(&unit)));
            }
            if forgets >= 2 {
                p.bob.propose_checkpoint(space).await.unwrap();
                agree(&p.bob, &p.alice, space).await;
                durable(&p.alice, space).await;
                assert!(p.alice.forget_before_checkpoint(space).await.unwrap() > 0);
            }
            let Pair {
                alice,
                at,
                bob,
                doc,
                ..
            } = p;
            drop(alice);
            let alice = at.open().await;
            out.push(format!(
                "carol's unit at alice: {}",
                look(&alice, space, unit).await
            ));
            let later = bob.propose_checkpoint(space).await.unwrap();
            let (seq, prev) = carol
                .read(&space, |r| {
                    let e = r.log().unwrap().event(unit).unwrap();
                    (e.seq(), e.prev())
                })
                .await
                .unwrap();
            let mut cuts = vec![later];
            cuts.extend(beside(with_id));
            cuts.sort_unstable();
            let (twin, signed) = {
                let state = carol.lock().await;
                let (key_reference, key) = carol.sealing(&state, &space).unwrap();
                let replica = state.replicas.get(&space).unwrap();
                let stream = replica.system_stream().unwrap();
                let mut parents: Vec<EventId> = prev.into_iter().chain([later]).collect();
                parents.sort_unstable();
                let draft = frasil_units::unit::Draft {
                    log: space,
                    seq,
                    prev,
                    parents,
                    scheme: Scheme::Ed25519,
                    stream,
                    key_reference,
                    stream_prev: None,
                    objects: Vec::new(),
                    compacts: None,
                    supersedes: Vec::new(),
                };
                let inner = frasil_units::Inner::new(types::KEY_SET, vec![0xff; 10]);
                let signed = draft
                    .write_with_cuts(
                        carol.signer(),
                        &key,
                        &inner.encode(),
                        &carol.platform().nonce::<24>().unwrap(),
                        &cuts,
                    )
                    .signed;
                (frasil_events::decode(&signed).unwrap().id(), signed)
            };
            assert_ne!(twin, unit);
            alice.ingest(space, vec![signed.clone()]).await.unwrap();
            let waits = look(&alice, space, twin).await;
            assert!(waits.contains("pending true"), "{waits}");
            out.push(format!("the twin at alice: {waits}"));
            let asks = alice
                .read(&space, |r| r.log().unwrap().wanted().contains(&later))
                .await
                .unwrap();
            assert!(asks, "alice asks for the later checkpoint");
            drop(alice);
            let alice = at.open().await;
            let waits = look(&alice, space, twin).await;
            assert!(waits.contains("pending true"), "{waits}");
            out.push(format!("the twin at alice, opened again: {waits}"));
            let original = bob
                .read(&space, |r| r.log().unwrap().event(unit).unwrap().signed())
                .await
                .unwrap();
            alice.ingest(space, vec![original]).await.unwrap();
            out.push(format!(
                "carol's unit again: {}",
                look(&alice, space, unit).await
            ));
            bob.ingest(space, vec![signed]).await.unwrap();
            // With the ID the twin is void for its cuts, at both.
            let verdict = if with_id { "BadCuts" } else { "Forked" };
            let at_bob = look(&bob, space, twin).await;
            assert!(at_bob.contains(verdict), "{at_bob}");
            out.push(format!("varies: the twin at bob: {at_bob}"));
            carry(&bob, &alice, space).await;
            let at_alice = look(&alice, space, twin).await;
            assert!(at_alice.contains(verdict), "{at_alice}");
            out.push(format!("varies: the twin at alice: {at_alice}"));
            let texts = (
                text(&alice, space, &doc).await,
                text(&bob, space, &doc).await,
            );
            assert_eq!(texts.0, texts.1);
            out.push(format!("texts {texts:?}"));
            out
        };
        alike(&format!("forgets {forgets}"), scene, &["varies:"]).await;
    }
}

/// Bob's unit declares such an ID, and is void; Alice forgets its past
/// once or twice or not at all. Bob's next unit, on it, declares the ID
/// again: it is void at Bob, and at Alice, who does not hold the unit it
/// repeats the ID from. Declaring their cuts alone, both units are valid,
/// and Alice collects the first. Bob's unit after those, which declares
/// what it is given, is valid at both, and the texts agree.
#[tokio::test]
async fn a_unit_that_repeats_such_an_id_from_a_parent_no_longer_held() {
    for forgets in [0u8, 1, 2] {
        let scene = |with_id: bool| async move {
            let mut out = Vec::new();
            let p = pair_at(Level::Write).await;
            let c1 = checkpoint_and_void_unit(&p, true, with_id).await;
            let first = edit_beside(&p.bob, p.space, &p.doc, " b", &beside(with_id)).await;
            carry(&p.bob, &p.alice, p.space).await;
            p.alice.compact(p.space, p.doc.stream()).await.unwrap();
            durable(&p.alice, p.space).await;
            p.clock.advance(8 * DAY);
            let gone = p.alice.collect(p.space).await.unwrap();
            assert!(
                with_id || gone.contains(&first),
                "alice collects bob's first unit"
            );
            out.push(format!("varies: collected {}", gone.contains(&first)));
            carry(&p.alice, &p.bob, p.space).await;
            let mut was = c1;
            for _ in 0..forgets {
                p.alice.propose_checkpoint(p.space).await.unwrap();
                agree(&p.alice, &p.bob, p.space).await;
                let now = in_effect(&p.alice, p.space).await;
                assert!(now.is_some() && now != was);
                was = now;
                durable(&p.alice, p.space).await;
                assert!(p.alice.forget_before_checkpoint(p.space).await.unwrap() > 0);
            }
            let Pair {
                alice,
                at,
                bob,
                space,
                doc,
                ..
            } = p;
            drop(alice);
            let alice = at.open().await;
            out.push(format!(
                "varies: bob's first unit at alice: {}",
                look(&alice, space, first).await
            ));
            let second = edit_beside(&bob, space, &doc, " e", &beside(with_id)).await;
            let prev = bob
                .read(&space, |r| r.log().unwrap().event(second).unwrap().prev())
                .await
                .unwrap();
            assert_eq!(prev, Some(first));
            let at_bob = look(&bob, space, second).await;
            assert_eq!(at_bob.ends_with("valid"), !with_id, "{at_bob}");
            carry_except(&bob, &alice, space, first).await;
            let at_alice = look(&alice, space, second).await;
            assert_eq!(at_alice.ends_with("valid"), !with_id, "{at_alice}");
            out.push(format!("varies: bob's second unit at alice: {at_alice}"));
            let texts = (
                text(&alice, space, &doc).await,
                text(&bob, space, &doc).await,
            );
            assert_eq!(texts.0, texts.1);
            out.push(format!("varies: texts {texts:?}"));
            serve_wanted(&bob, &alice, space, first).await;
            let at_alice = look(&alice, space, second).await;
            assert_eq!(at_alice.ends_with("valid"), !with_id, "{at_alice}");
            let texts = (
                text(&alice, space, &doc).await,
                text(&bob, space, &doc).await,
            );
            assert_eq!(texts.0, texts.1);
            out.push(format!("varies: then: texts {texts:?}"));
            // Bob's unit after those, which declares what it is given, is
            // valid at both.
            let third = append(&bob, space, &doc, " g").await;
            carry_except(&bob, &alice, space, first).await;
            serve_wanted(&bob, &alice, space, first).await;
            for at in [&alice, &bob] {
                let held = look(at, space, third).await;
                assert!(held.ends_with("valid"), "{held}");
            }
            let texts = (
                text(&alice, space, &doc).await,
                text(&bob, space, &doc).await,
            );
            assert_eq!(texts.0, texts.1);
            out
        };
        alike(&format!("forgets {forgets}"), scene, &["varies:"]).await;
    }
}

/// A unit on the checkpoint in effect declares, beside it, the checkpoint
/// before it, which the one in effect reaches. It is void at the member
/// that holds everything and at the one that forgot the earlier
/// checkpoint's past once or twice or not at all; its writer's next unit
/// is valid at both, and the texts agree.
#[tokio::test]
async fn a_unit_that_declares_a_checkpoint_the_one_in_effect_reaches() {
    for forgets in [0u8, 1, 2] {
        let mut p = pair().await;
        p.alice.propose_checkpoint(p.space).await.unwrap();
        agree(&p.alice, &p.bob, p.space).await;
        let c1 = in_effect(&p.alice, p.space).await.expect("the first");
        if forgets == 0 {
            append(&p.alice, p.space, &p.doc, " f").await;
            carry(&p.alice, &p.bob, p.space).await;
            p.bob.propose_checkpoint(p.space).await.unwrap();
            agree(&p.bob, &p.alice, p.space).await;
        } else {
            forget(&mut p, forgets).await;
        }
        let c2 = in_effect(&p.alice, p.space).await.expect("the next");
        assert_ne!(c1, c2);
        assert_eq!(in_effect(&p.bob, p.space).await, Some(c2));
        let unit = edit_beside(&p.bob, p.space, &p.doc, " x", &[c1]).await;
        let (cuts, _) = cuts_of(&p.bob, p.space, unit).await;
        assert!(
            cuts.contains(&c1) && cuts.contains(&c2),
            "forgets {forgets}"
        );
        carry(&p.bob, &p.alice, p.space).await;
        for at in [&p.bob, &p.alice] {
            let held = look(at, p.space, unit).await;
            assert!(held.contains("BadCuts"), "forgets {forgets}: {held}");
        }
        let next = append(&p.bob, p.space, &p.doc, " n").await;
        carry(&p.bob, &p.alice, p.space).await;
        for at in [&p.bob, &p.alice] {
            let (cuts, valid) = cuts_of(at, p.space, next).await;
            assert_eq!(cuts, vec![c2], "forgets {forgets}");
            assert!(valid, "forgets {forgets}: the next unit");
        }
        let texts = (
            text(&p.alice, p.space, &p.doc).await,
            text(&p.bob, p.space, &p.doc).await,
        );
        assert_eq!(texts.0, texts.1, "forgets {forgets}");
        assert!(
            texts.0.ends_with(" n") && !texts.0.contains('x'),
            "{texts:?}"
        );
        assert_eq!(waiting(&p.alice, p.space).await, 0, "forgets {forgets}");
    }
}

/// A replica that forgot counts, for a parent it dropped, each cut the
/// event declares whose envelope it keeps alone, and nothing else
/// (events.md, 3.11 Cuts, "A parent the party dropped"). Carol, a writer,
/// holds the first checkpoint and not the second, under which Alice
/// forgets. Carol's first unit, on a grant after the first checkpoint
/// alone, which Alice dropped, declares the first checkpoint, which the
/// second reaches. Handed that unit alone, Alice reads its cuts correct,
/// the dropped grant giving the first checkpoint, whose envelope she
/// keeps; the unit is late at her as at Bob, who kept everything, and both
/// stay so when Alice opens again.
#[tokio::test]
async fn a_parent_the_replica_dropped_gives_the_cuts_whose_envelopes_it_keeps() {
    let mut p = pair().await;
    let carol = device(3).await;
    p.alice
        .grant_device(
            p.space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carry(&p.alice, &p.bob, p.space).await;
    carry(&p.alice, &carol, p.space).await;
    p.alice.propose_checkpoint(p.space).await.unwrap();
    agree(&p.alice, &p.bob, p.space).await;
    let c1 = in_effect(&p.alice, p.space).await.expect("the first");
    // A grant after the first checkpoint, which declares it.
    let dave = device(4).await;
    let grant = p
        .alice
        .grant_device(
            p.space,
            dave.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    assert_eq!(cuts_of(&p.alice, p.space, grant).await, (vec![c1], true));
    carry(&p.alice, &p.bob, p.space).await;
    carry(&p.alice, &carol, p.space).await;
    assert_eq!(in_effect(&carol, p.space).await, Some(c1));
    append(&p.alice, p.space, &p.doc, " a").await;
    carry(&p.alice, &p.bob, p.space).await;
    p.bob.propose_checkpoint(p.space).await.unwrap();
    agree(&p.bob, &p.alice, p.space).await;
    let c2 = in_effect(&p.alice, p.space).await.expect("the second");
    assert_ne!(c1, c2);
    durable(&p.alice, p.space).await;
    assert!(p.alice.forget_before_checkpoint(p.space).await.unwrap() > 0);
    let space = p.space;
    let late = edit_on(&carol, p.space, &p.doc, " c", Some(vec![grant]), &[]).await;
    // Whether Alice dropped the grant and keeps the first checkpoint's
    // envelope, and how she checks the cuts of Carol's unit.
    let dropped = |at: &Engine| {
        let at = at.clone();
        async move {
            at.read(&space, |r| {
                let log = r.log().unwrap();
                let checked = log
                    .event(late)
                    .map(|event| frasil_events::cuts::check(log, &r.known_checkpoints(), event));
                (
                    log.is_dropped(grant),
                    log.kept_envelope_of(c1).is_some(),
                    checked,
                )
            })
            .await
            .unwrap()
        }
    };
    assert_eq!(cuts_of(&carol, p.space, late).await.0, vec![c1]);
    carry(&carol, &p.bob, p.space).await;
    let at_bob = status(&p.bob, p.space, late).await;
    assert!(at_bob.contains("Late"), "{at_bob}");
    // Alice is handed Carol's unit alone, so that the grant stays dropped.
    let signed = carol
        .read(&space, |r| r.log().unwrap().event(late).unwrap().signed())
        .await
        .unwrap();
    assert_eq!(dropped(&p.alice).await, (true, true, None));
    p.alice.ingest(space, vec![signed]).await.unwrap();
    let correct = Some(frasil_events::cuts::CutsCheck::Correct);
    assert_eq!(dropped(&p.alice).await, (true, true, correct.clone()));
    assert_eq!(status(&p.alice, p.space, late).await, at_bob);
    p.alice = p.at.open().await;
    assert_eq!(dropped(&p.alice).await, (true, true, correct));
    assert_eq!(status(&p.alice, p.space, late).await, at_bob);
}
