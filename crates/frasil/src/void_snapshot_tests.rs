//! A void snapshot unit stands for something at a replica only where the
//! replica judged it valid before (units.md, 3.7 Collecting, "A snapshot
//! that turns void"). One signed by a key no record names, or by a member
//! removed before it, was never valid here: the replica asks for nothing it
//! names and compacts the stream as before, also once it opens again. One
//! it judged valid and a removal then made void stands for the units of
//! its cover only: a stub it lists that is no unit of the cover is not
//! asked for and holds no compaction.

use crate::advanced::{
    Acknowledger, AdapterRegistry, Clock, Engine, ManualClock, MemorySlot, MemoryStore, Platform,
};
use crate::checkpoints::CheckpointPolicy;
use frasil_crypto::schemes::{Scheme, Signer};
use frasil_events::{Envelope, EventId, kind};
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_store::{DeviceBoundSlot, Store};
use frasil_units::stream::Opening;
use std::collections::BTreeSet;
use std::sync::Arc;

const DAY: u64 = 86_400;

struct Device {
    engine: Engine,
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

impl Device {
    async fn create(key: u8, clock: &Arc<ManualClock>) -> Self {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
        let platform = Platform::new(store, slot).with_clock(clock.clone() as Arc<dyn Clock>);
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

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    device
        .document(&space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_default()
}

async fn objects(from: &Engine, to: &Engine, space: EventId) {
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &stored).await;
        }
    }
}

/// Everything `from` holds, then what `to` asks for that `from` holds.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let signed = from.events(&space).await;
    to.ingest(space, signed).await.unwrap();
    objects(from, to, space).await;
}

async fn durable(device: &Engine, space: EventId) {
    let sent = device.outbox(&space).await;
    device
        .acknowledge(space, Acknowledger::Peer([1; 32]), &sent)
        .await
        .unwrap();
}

/// Stubs of events no replica holds, by `author`, cut as `like`.
fn unheld(count: u8, like: &frasil_events::Event) -> Vec<frasil_units::Stub> {
    (0..count)
        .map(|i| {
            let mut id = [0xa0; 32];
            id[0] = i;
            frasil_units::Stub {
                id: EventId(id),
                author: *like.author(),
                seq: 1000 + u64::from(i),
                height: 3,
                kind: kind::UNIT,
                stream: None,
                cuts: frasil_events::Cuts::of(like),
            }
        })
        .collect()
}

/// What the replica asks for of `names`, and whether it compacts `doc`.
async fn effect(alice: &Engine, space: EventId, doc: &Opening, names: &BTreeSet<EventId>) {
    let wanted: Vec<EventId> = alice
        .read(&space, |r| r.wanted())
        .await
        .unwrap()
        .into_iter()
        .filter(|id| names.contains(id))
        .collect();
    assert_eq!(wanted, [], "asked for what the void unit names");
    alice
        .compact(space, doc.stream())
        .await
        .expect("compacts the stream");
}

/// Alice compacts and collects a document. A unit signed by a key no record
/// names, with her snapshot unit's body and stubs of events nobody holds,
/// is void at her. She asks for none of them and compacts again, before
/// and after opening again.
#[tokio::test]
async fn a_void_snapshot_unit_signed_by_a_stranger_changes_nothing() {
    let clock = Arc::new(ManualClock::new(100, Some(1_800_000_000)));
    let alice = Device::create(1, &clock).await;
    let space = alice.engine.create_space().await.unwrap();
    let doc = alice.engine.new_document().unwrap();
    write(&alice.engine, space, &doc, "0").await;
    write(&alice.engine, space, &doc, " a").await;
    let snapshot = alice.engine.compact(space, doc.stream()).await.unwrap();
    let tip = write(&alice.engine, space, &doc, " z").await;
    durable(&alice.engine, space).await;
    clock.advance(8 * DAY);
    assert!(!alice.engine.collect(space).await.unwrap().is_empty());
    let (body, tip_event) = alice
        .engine
        .read(&space, move |r| {
            let log = r.log().unwrap();
            let body = frasil_units::Unit::from_event(log.event(snapshot).unwrap().clone())
                .unwrap()
                .body;
            (body, log.event(tip).unwrap().clone())
        })
        .await
        .unwrap();
    let stubs = unheld(40, &tip_event);
    let names: BTreeSet<EventId> = stubs.iter().map(|stub| stub.id).collect();
    let mut body = body;
    body.compacts.as_mut().unwrap().stubs = stubs;
    let signer = Signer::from_seeds(&[0x51; 32], &[0x51; 32], None);
    let forged = Envelope {
        kind: kind::UNIT,
        log: Some(space),
        ed: *signer.identity_key(),
        kc: *signer.kc(),
        seq: 1,
        prev: None,
        parents: vec![tip],
        cuts: Vec::new(),
        body: body.encode(),
        scheme: Scheme::Ed25519,
    }
    .sign(&signer);
    let id = frasil_events::decode(&forged).unwrap().id();
    alice.engine.ingest(space, vec![forged]).await.unwrap();
    let void = alice
        .engine
        .read(&space, move |r| {
            r.log().unwrap().contains(id) && r.status(&id).is_some_and(|s| !s.is_valid())
        })
        .await
        .unwrap();
    assert!(void, "the forged unit is placed and void");
    effect(&alice.engine, space, &doc, &names).await;
    let alice = alice.open_again().await;
    effect(&alice.engine, space, &doc, &names).await;
    assert_eq!(text(&alice.engine, space, &doc).await, "0 a z");
}

/// Carol is removed while she is away. She compacts the document, and her
/// snapshot unit names stubs of events nobody holds; it reaches Alice
/// after the removal, void. Alice, who compacted and collected the
/// document before, asks for none of them and compacts again, before and
/// after opening again.
#[tokio::test]
async fn a_void_snapshot_unit_signed_by_a_removed_member_changes_nothing() {
    let clock = Arc::new(ManualClock::new(100, Some(1_800_000_000)));
    let alice = Device::create(1, &clock).await;
    let carol = Device::create(3, &clock).await;
    let space = alice.engine.create_space().await.unwrap();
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
    let doc = alice.engine.new_document().unwrap();
    write(&alice.engine, space, &doc, "0").await;
    carry(&alice.engine, &carol.engine, space).await;
    let theirs = write(&carol.engine, space, &doc, " c").await;
    carry(&carol.engine, &alice.engine, space).await;
    write(&alice.engine, space, &doc, " a").await;
    alice.engine.compact(space, doc.stream()).await.unwrap();
    write(&alice.engine, space, &doc, " z").await;
    carry(&alice.engine, &carol.engine, space).await;
    durable(&alice.engine, space).await;
    clock.advance(8 * DAY);
    assert!(!alice.engine.collect(space).await.unwrap().is_empty());
    alice
        .engine
        .remove(space, MemberRef::device(carol.engine.device_id()))
        .await
        .unwrap();
    let like = carol
        .engine
        .read(&space, move |r| {
            r.log().unwrap().event(theirs).unwrap().clone()
        })
        .await
        .unwrap();
    let stubs = unheld(40, &like);
    let names: BTreeSet<EventId> = stubs.iter().map(|stub| stub.id).collect();
    crate::compaction::COMPACTED_WITH_STUBS.with(|more| *more.borrow_mut() = stubs);
    let snapshot = carol.engine.compact(space, doc.stream()).await;
    crate::compaction::COMPACTED_WITH_STUBS.with(|more| more.borrow_mut().clear());
    let snapshot = snapshot.unwrap();
    carry(&carol.engine, &alice.engine, space).await;
    let void = alice
        .engine
        .read(&space, move |r| {
            r.log().unwrap().contains(snapshot)
                && r.status(&snapshot).is_some_and(|s| !s.is_valid())
        })
        .await
        .unwrap();
    assert!(void, "Carol's snapshot unit is placed and void");
    effect(&alice.engine, space, &doc, &names).await;
    let alice = alice.open_again().await;
    effect(&alice.engine, space, &doc, &names).await;
    assert_eq!(text(&alice.engine, space, &doc).await, "0 c a z");
}

/// What `a` asks `b` for in one sync session, with `b` answering as a peer
/// or as the member it is.
async fn session_asks(a: &Engine, b: &Engine, space: EventId, as_peer: bool) -> Vec<EventId> {
    use crate::advanced::sync::SyncSession;
    use frasil_units::messages::Message;
    let (mut sa, mut sb) = (SyncSession::new(space), SyncSession::new(space));
    let mut to_b = a.sync_start(&mut sa).await.unwrap();
    let mut to_a = b.sync_start(&mut sb).await.unwrap();
    let mut asked = Vec::new();
    for _ in 0..256 {
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
        for message in std::mem::take(&mut to_b) {
            if let Message::Want { ids, .. } = &message.message {
                asked.extend(ids.iter().copied());
            }
            let by = Acknowledger::Member(a.device_id().0);
            to_a.extend(b.sync_receive(&mut sb, by, message).await.unwrap());
        }
        for message in std::mem::take(&mut to_a) {
            let by = if as_peer {
                Acknowledger::Peer([9; 32])
            } else {
                Acknowledger::Member(b.device_id().0)
            };
            to_b.extend(a.sync_receive(&mut sa, by, message).await.unwrap());
        }
    }
    asked
}

/// Carol, a writer, compacts the document with stubs of events nobody
/// holds, and Alice judges her snapshot unit valid. Dave's removal of
/// Carol, concurrent with it, then reaches Alice and makes it void. The
/// stubs are no units of its cover: 40 are past Carol's frontier there,
/// and one is at the `seq` of a unit of hers that Alice holds. Alice asks
/// for none of them, in a session either, and compacts the document,
/// before and after opening again.
#[tokio::test]
async fn a_snapshot_unit_a_removal_makes_void_stands_for_no_stub_outside_its_cover() {
    let clock = Arc::new(ManualClock::new(100, Some(1_800_000_000)));
    let alice = Device::create(1, &clock).await;
    let carol = Device::create(3, &clock).await;
    let dave = Device::create(4, &clock).await;
    let space = alice.engine.create_space().await.unwrap();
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
    alice
        .engine
        .grant_device_at(
            space,
            dave.engine.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.engine.new_document().unwrap();
    write(&alice.engine, space, &doc, "0").await;
    carry(&alice.engine, &carol.engine, space).await;
    carry(&alice.engine, &dave.engine, space).await;
    let theirs = write(&carol.engine, space, &doc, " c").await;
    carry(&carol.engine, &alice.engine, space).await;
    carry(&carol.engine, &dave.engine, space).await;
    write(&alice.engine, space, &doc, " a").await;
    carry(&alice.engine, &carol.engine, space).await;
    carry(&alice.engine, &dave.engine, space).await;
    dave.engine
        .remove(space, MemberRef::device(carol.engine.device_id()))
        .await
        .unwrap();
    let like = carol
        .engine
        .read(&space, move |r| {
            r.log().unwrap().event(theirs).unwrap().clone()
        })
        .await
        .unwrap();
    let mut stubs = unheld(41, &like);
    stubs[40].seq = like.seq();
    let names: BTreeSet<EventId> = stubs.iter().map(|stub| stub.id).collect();
    crate::compaction::COMPACTED_WITH_STUBS.with(|more| *more.borrow_mut() = stubs);
    let snapshot = carol.engine.compact(space, doc.stream()).await;
    crate::compaction::COMPACTED_WITH_STUBS.with(|more| more.borrow_mut().clear());
    let snapshot = snapshot.unwrap();
    carry(&carol.engine, &alice.engine, space).await;
    let valid = alice
        .engine
        .read(&space, move |r| {
            r.status(&snapshot).is_some_and(|s| s.is_valid())
        })
        .await
        .unwrap();
    assert!(valid, "Carol's snapshot unit is valid at Alice first");
    carry(&dave.engine, &alice.engine, space).await;
    let void = alice
        .engine
        .read(&space, move |r| {
            r.status(&snapshot).is_some_and(|s| !s.is_valid())
        })
        .await
        .unwrap();
    assert!(void, "the removal makes it void");
    let asked = session_asks(&alice.engine, &dave.engine, space, false).await;
    assert!(!asked.iter().any(|id| names.contains(id)), "{asked:?}");
    effect(&alice.engine, space, &doc, &names).await;
    let alice = alice.open_again().await;
    let asked = session_asks(&alice.engine, &dave.engine, space, false).await;
    assert!(!asked.iter().any(|id| names.contains(id)), "{asked:?}");
    write(&alice.engine, space, &doc, " y").await;
    effect(&alice.engine, space, &doc, &names).await;
    assert_eq!(text(&alice.engine, space, &doc).await, "0 c a y");
}
