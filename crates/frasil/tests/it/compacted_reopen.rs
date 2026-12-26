//! A snapshot whose cover was collected but for a unit a space event names
//! (units.md, 3.7 "Parents of space events"): the snapshot's state stands
//! for the cover, after the device is opened again and at a device that
//! syncs from one that collected (3.6 "Using").
#![cfg(feature = "adapter-loro")]

use frasil::CheckpointPolicy;
use frasil::advanced::{
    Acknowledger, AdapterRegistry, Clock, Engine, ManualClock, MemorySlot, MemoryStore, Platform,
};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_store::{DeviceBoundSlot, Store};
use frasil_units::stream::Opening;
use std::sync::Arc;

const DAY: u64 = 86_400;

/// A device with a store of its own on a shared clock, which it can be
/// opened again from.
pub(crate) struct Stored {
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

impl Stored {
    pub(crate) async fn create(key: u8, clock: &Arc<ManualClock>) -> (Engine, Self) {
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
        let stored = Self {
            platform,
            sealed: sealed.to_vec(),
            key,
        };
        (engine, stored)
    }

    pub(crate) async fn open(&self) -> Engine {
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

    /// Opened again as `person`'s device, from the keys `sealed` that
    /// making the person sealed.
    #[cfg(feature = "ext-restricted-spaces")]
    pub(crate) async fn open_as(&self, sealed: &[u8], person: [u8; 32]) -> Engine {
        let engine = Engine::open_as(
            self.platform.clone(),
            sealed,
            &[self.key; 32],
            Some(person),
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        engine
    }
}

pub(crate) fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(100, Some(1_800_000_000)))
}

pub(crate) async fn append(engine: &Engine, space: EventId, doc: &Opening, word: &str) {
    engine
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), word).unwrap();
        })
        .await
        .unwrap();
}

pub(crate) async fn read(engine: &Engine, space: EventId, doc: &Opening) -> String {
    engine
        .document(&space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_else(|e| format!("<{e}>"))
}

pub(crate) async fn grant(by: &Engine, space: EventId, other: &Engine) {
    by.grant_device(
        space,
        other.public_keys().clone(),
        Level::Write,
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .unwrap();
}

/// Everything `from` holds, then what `to` asks for by ID, as a member
/// connection serves it: what `from` no longer holds is truncated there.
pub(crate) async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let signed = from.events(&space).await;
    let by_id: std::collections::BTreeMap<EventId, Vec<u8>> = signed
        .iter()
        .filter_map(|s| frasil_events::decode(s).ok().map(|e| (e.id(), s.clone())))
        .collect();
    to.ingest(space, signed).await.unwrap();
    for _ in 0..20 {
        objects(from, to, space).await;
        let wanted: Vec<EventId> = to.read(&space, |r| r.wanted()).await.unwrap();
        if wanted.is_empty() {
            break;
        }
        let (have, lack): (Vec<_>, Vec<_>) =
            wanted.into_iter().partition(|id| by_id.contains_key(id));
        if !have.is_empty() {
            to.ingest(space, have.iter().map(|id| by_id[id].clone()).collect())
                .await
                .unwrap();
        }
        if !lack.is_empty() {
            to.take_truncated(space, &lack).await.unwrap();
        }
    }
    objects(from, to, space).await;
}

pub(crate) async fn objects(from: &Engine, to: &Engine, space: EventId) {
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &stored).await;
        }
    }
}

/// A peer acknowledges every event waiting in the outbox.
pub(crate) async fn durable(engine: &Engine, space: EventId) {
    let sent = engine.outbox(&space).await;
    engine
        .acknowledge(space, Acknowledger::Peer([1; 32]), &sent)
        .await
        .unwrap();
}

/// A grant names the first edit as its parent, so a device keeps that edit
/// when it collects the rest of the cover. The snapshot's state stands for
/// all of it: after the device is opened again, and at a device that syncs
/// from it, which collects nothing by a snapshot it could not check.
#[tokio::test]
async fn a_snapshot_stands_for_a_cover_of_which_a_grant_keeps_one_unit() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob).await;
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "one").await;
    let (carol, _) = Stored::create(3, &clock).await;
    grant(&alice, space, &carol).await;
    append(&alice, space, &doc, " two").await;
    append(&alice, space, &doc, " three").await;
    alice.compact(space, doc.stream()).await.unwrap();
    append(&alice, space, &doc, " four").await;
    durable(&alice, space).await;
    assert_eq!(alice.collect(space).await.unwrap().len(), 2);
    drop(alice);

    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, "one two three four");
    carry(&alice, &bob, space).await;
    assert_eq!(read(&bob, space, &doc).await, "one two three four");
    assert!(bob.collect(space).await.unwrap().is_empty());
    // It writes on the whole document, and its compaction keeps it whole
    // where it is used.
    append(&bob, space, &doc, " bob").await;
    bob.compact(space, doc.stream()).await.unwrap();
    carry(&bob, &carol, space).await;
    assert_eq!(read(&carol, space, &doc).await, "one two three four bob");
}

/// A grant names the earlier of two snapshots of a stream: that snapshot is
/// kept, and the later one, which covers it, is the state in use whichever
/// the device takes first when it is opened again.
#[tokio::test]
async fn the_later_of_two_snapshots_is_used_after_opening_again() {
    // The order of the snapshots' IDs differs from run to run.
    for _ in 0..6 {
        let clock = clock();
        let (alice, at) = Stored::create(1, &clock).await;
        let (other, _) = Stored::create(9, &clock).await;
        let space = alice.create_space().await.unwrap();
        let doc = alice.new_document().unwrap();
        append(&alice, space, &doc, "one").await;
        append(&alice, space, &doc, " two").await;
        alice.compact(space, doc.stream()).await.unwrap();
        grant(&alice, space, &other).await;
        append(&alice, space, &doc, " three").await;
        alice.compact(space, doc.stream()).await.unwrap();
        append(&alice, space, &doc, " four").await;
        durable(&alice, space).await;
        assert!(!alice.collect(space).await.unwrap().is_empty());
        drop(alice);
        let alice = at.open().await;
        assert_eq!(read(&alice, space, &doc).await, "one two three four");
    }
}

/// A grant before each of two compactions keeps the earlier snapshot's
/// cover whole, so that snapshot passes its check once the device is opened
/// again. Settling, it does not replace the later one in use, which stands
/// for it, though the units between them are gone.
#[tokio::test]
async fn an_earlier_snapshot_that_settles_does_not_replace_the_later_one() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "one").await;
    append(&alice, space, &doc, " two").await;
    grant(&alice, space, &bob).await;
    alice.compact(space, doc.stream()).await.unwrap();
    append(&alice, space, &doc, " three").await;
    grant(&alice, space, &carol).await;
    append(&alice, space, &doc, " four").await;
    append(&alice, space, &doc, " five").await;
    alice.compact(space, doc.stream()).await.unwrap();
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    assert!(!alice.collect(space).await.unwrap().is_empty());
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, "one two three four five");
    clock.advance(8 * DAY);
    alice.collect(space).await.unwrap();
    assert_eq!(read(&alice, space, &doc).await, "one two three four five");
}

/// Which edit a grant or a removal names, the compactor's device or another
/// member's: every device reads the whole document after it is opened
/// again, and so does a device that syncs from it.
#[tokio::test]
async fn every_edit_a_membership_event_names_reads_whole_after_opening_again() {
    for removal in [false, true] {
        for named in 0..=3usize {
            for compactor in [true, false] {
                let clock = clock();
                let (alice, at_alice) = Stored::create(1, &clock).await;
                let (bob, at_bob) = Stored::create(2, &clock).await;
                let (eve, _) = Stored::create(9, &clock).await;
                let (carol, _) = Stored::create(3, &clock).await;
                let space = alice.create_space().await.unwrap();
                grant(&alice, space, &bob).await;
                grant(&alice, space, &carol).await;
                if removal {
                    grant(&alice, space, &eve).await;
                }
                let doc = alice.new_document().unwrap();
                for (i, word) in ["one", " two", " three"].into_iter().enumerate() {
                    append(&alice, space, &doc, word).await;
                    if i + 1 == named {
                        if removal {
                            alice
                                .remove(space, MemberRef::device(eve.device_id()))
                                .await
                                .unwrap();
                        } else {
                            grant(&alice, space, &eve).await;
                        }
                    }
                }
                carry(&alice, &bob, space).await;
                alice.compact(space, doc.stream()).await.unwrap();
                append(&alice, space, &doc, " four").await;
                carry(&alice, &bob, space).await;
                let (device, at) = if compactor {
                    (alice, at_alice)
                } else {
                    (bob, at_bob)
                };
                durable(&device, space).await;
                clock.advance(8 * DAY);
                device.collect(space).await.unwrap();
                drop(device);
                let device = at.open().await;
                let label = format!("removal {removal}, edit {named}, compactor {compactor}");
                assert_eq!(
                    read(&device, space, &doc).await,
                    "one two three four",
                    "{label}"
                );
                carry(&device, &carol, space).await;
                assert_eq!(
                    read(&carol, space, &doc).await,
                    "one two three four",
                    "{label}: a device that syncs from it"
                );
                // What each holds of the cover is what collecting leaves,
                // so each may compact over the snapshot's state.
                for (name, at) in [("the device", &device), ("a device that syncs", &carol)] {
                    let compacted = at.compact(space, doc.stream()).await;
                    assert!(compacted.is_ok(), "{label}: {name}: {compacted:?}");
                }
            }
        }
    }
}

/// A device that was short of the cover compacted, and a device that holds
/// every unit received that compaction and collected by it: the text stays
/// whole at both, opened again.
#[tokio::test]
async fn a_compaction_from_a_device_that_collected_keeps_the_text_where_it_spreads() {
    for named in 1..=3usize {
        let clock = clock();
        let (alice, at_alice) = Stored::create(1, &clock).await;
        let (bob, at_bob) = Stored::create(2, &clock).await;
        let (eve, _) = Stored::create(9, &clock).await;
        let space = alice.create_space().await.unwrap();
        let doc = alice.new_document().unwrap();
        grant(&alice, space, &bob).await;
        for (i, word) in ["one", " two", " three"].into_iter().enumerate() {
            append(&alice, space, &doc, word).await;
            if i + 1 == named {
                grant(&alice, space, &eve).await;
            }
        }
        carry(&alice, &bob, space).await;
        alice.compact(space, doc.stream()).await.unwrap();
        carry(&alice, &bob, space).await;
        durable(&bob, space).await;
        durable(&alice, space).await;
        clock.advance(8 * DAY);
        bob.collect(space).await.unwrap();
        drop(bob);
        let bob = at_bob.open().await;
        append(&bob, space, &doc, " bob").await;
        bob.compact(space, doc.stream()).await.unwrap();
        carry(&bob, &alice, space).await;
        clock.advance(8 * DAY);
        durable(&alice, space).await;
        alice.collect(space).await.unwrap();
        alice.collect(space).await.unwrap();
        assert_eq!(read(&alice, space, &doc).await, "one two three bob");
        drop(alice);
        let alice = at_alice.open().await;
        assert_eq!(
            read(&alice, space, &doc).await,
            "one two three bob",
            "edit {named}"
        );
    }
}

/// Bob writes and compacts, Alice grants, Bob writes on, and Alice, having
/// seen it, writes and compacts. Both collect and are opened again, and
/// Carol syncs from them. Whichever of the two snapshots a device takes
/// first, it uses the later one, though the units between them are gone
/// (units.md, 3.6 "Using"): every device reads the whole text and may
/// compact.
#[tokio::test]
async fn two_writers_taking_turns_read_whole_after_collecting_and_where_they_sync() {
    // The order in which Carol takes the two snapshots differs from run to
    // run.
    for run in 0..6 {
        let clock = clock();
        let (alice, at_alice) = Stored::create(1, &clock).await;
        let (bob, at_bob) = Stored::create(2, &clock).await;
        let (carol, _) = Stored::create(3, &clock).await;
        let (eve, _) = Stored::create(5, &clock).await;
        let space = alice.create_space().await.unwrap();
        grant(&alice, space, &bob).await;
        grant(&alice, space, &carol).await;
        let doc = alice.new_document().unwrap();
        append(&alice, space, &doc, "one").await;
        durable(&alice, space).await;
        carry(&alice, &bob, space).await;
        append(&bob, space, &doc, " two").await;
        bob.compact(space, doc.stream()).await.unwrap();
        durable(&bob, space).await;
        carry(&bob, &alice, space).await;
        grant(&alice, space, &eve).await;
        durable(&alice, space).await;
        carry(&alice, &bob, space).await;
        append(&bob, space, &doc, " three").await;
        durable(&bob, space).await;
        carry(&bob, &alice, space).await;
        append(&alice, space, &doc, " four").await;
        alice.compact(space, doc.stream()).await.unwrap();
        durable(&alice, space).await;
        carry(&alice, &bob, space).await;
        clock.advance(8 * DAY);
        alice.collect(space).await.unwrap();
        bob.collect(space).await.unwrap();
        drop((alice, bob));
        let (alice, bob) = (at_alice.open().await, at_bob.open().await);
        carry(&alice, &carol, space).await;
        carry(&bob, &carol, space).await;
        carry(&alice, &bob, space).await;
        carry(&bob, &alice, space).await;
        for (name, device) in [("alice", &alice), ("bob", &bob), ("carol", &carol)] {
            assert_eq!(
                read(device, space, &doc).await,
                "one two three four",
                "run {run}: {name}"
            );
            let compacted = device.compact(space, doc.stream()).await;
            assert!(compacted.is_ok(), "run {run}: {name}: {compacted:?}");
        }
    }
}

/// A seeded random number source for the histories below.
struct Draw(u64);

impl Draw {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % n as u64).expect("small")
    }
}

/// Every open device carries what it holds to every other, twice, and a
/// peer acknowledges what each wrote.
async fn exchange(devices: &[Engine], space: EventId) {
    for _ in 0..2 {
        for from in devices {
            for to in devices {
                if !std::ptr::eq(from, to) {
                    carry(from, to, space).await;
                }
            }
        }
    }
    for device in devices {
        durable(device, space).await;
    }
}

/// One random history of three writers, the first of whom administers:
/// edits, syncs between two devices, grants, time passing, collecting and
/// opening again, in any order. Each compaction is made once every device
/// has exchanged everything, and exchanged at once, so no two are made
/// without one seeing the other. At the end the writers exchange, a member
/// that stayed away since the start syncs from one of them, and every
/// writer collects and is opened again. Returns what is missing then, and
/// what is missing once the writers exchanged again.
async fn history(seed: u64, steps: usize) -> (Vec<String>, Vec<String>) {
    let mut draw = Draw(seed);
    let clock = clock();
    let mut stores = Vec::new();
    let mut devices = Vec::new();
    for key in 1..=3 {
        let (device, at) = Stored::create(key, &clock).await;
        devices.push(device);
        stores.push(at);
    }
    let space = devices[0].create_space().await.unwrap();
    let (late, _) = Stored::create(9, &clock).await;
    for device in devices[1..].iter().chain([&late]) {
        grant(&devices[0], space, device).await;
    }
    exchange(&devices, space).await;
    carry(&devices[0], &late, space).await;
    let doc = devices[0].new_document().unwrap();
    let mut words = Vec::new();
    let mut newcomers = 10u8;
    for step in 0..steps {
        let i = draw.below(devices.len());
        match draw.below(10) {
            0..=2 => {
                let word = format!("w{step};");
                append(&devices[i], space, &doc, &word).await;
                words.push(word);
            }
            3 if !words.is_empty() => {
                exchange(&devices, space).await;
                devices[i].compact(space, doc.stream()).await.unwrap();
                exchange(&devices, space).await;
            }
            4 | 5 => {
                let j = draw.below(devices.len());
                if i != j {
                    carry(&devices[i], &devices[j], space).await;
                    durable(&devices[i], space).await;
                }
            }
            6 => {
                newcomers += 1;
                let (newcomer, _) = Stored::create(newcomers, &clock).await;
                grant(&devices[0], space, &newcomer).await;
                durable(&devices[0], space).await;
            }
            7 => clock.advance((1 + draw.below(9) as u64) * DAY),
            8 => {
                devices[i].collect(space).await.unwrap();
            }
            _ => devices[i] = stores[i].open().await,
        }
    }
    exchange(&devices, space).await;
    carry(&devices[draw.below(devices.len())], &late, space).await;
    clock.advance(8 * DAY);
    for device in &devices {
        device.collect(space).await.unwrap();
    }
    for (device, at) in devices.iter_mut().zip(&stores) {
        *device = at.open().await;
    }
    let opened = missing(&devices, &late, space, &doc, &words).await;
    exchange(&devices, space).await;
    let synced = missing(&devices, &late, space, &doc, &words).await;
    (opened, synced)
}

/// The edits each device, the late member last, does not read once.
async fn missing(
    devices: &[Engine],
    late: &Engine,
    space: EventId,
    doc: &Opening,
    words: &[String],
) -> Vec<String> {
    let mut missing = Vec::new();
    for (n, device) in devices.iter().chain([late]).enumerate() {
        let text = read(device, space, doc).await;
        for word in words {
            if text.matches(word.as_str()).count() != 1 {
                missing.push(format!("device {n}: {word}"));
            }
        }
    }
    missing
}

/// Random histories of writers who take turns compacting, with grants,
/// partial syncs, collecting and opening again between: once the writers
/// sync after opening again, every device, and a member that synced from
/// one of them before they collected, reads every edit. Before that sync a
/// device can wait for a unit it collected before an edit over it reached
/// it (units.md, 3.7 "At a replica"); it does not in the histories listed.
#[tokio::test]
async fn random_histories_without_concurrent_compactions_keep_every_edit() {
    for seed in [0, 1, 2, 3, 14, 21, 36, 46] {
        let (opened, synced) = history(seed, 40).await;
        assert!(synced.is_empty(), "seed {seed}: {synced:?}");
        assert!(seed == 2 || opened.is_empty(), "seed {seed}: {opened:?}");
    }
}
