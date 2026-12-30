//! A device opens a space whole in whatever order its store reads the
//! events back (events.md, 3.2 "Placement and order"): a store reads them
//! in the order of their addresses, which says nothing of the order they
//! were placed in. The limits on events that wait for a parent count what
//! still waits once everything read was placed, and never what waits only
//! for an event read later.
#![cfg(feature = "adapter-loro")]

use frasil::advanced::outbox::Acknowledger;
use frasil::advanced::replica::{MAX_PENDING_BYTES, MAX_PENDING_EVENTS, MAX_PENDING_PER_AUTHOR};
use frasil::advanced::{AdapterRegistry, Engine, MemorySlot, MemoryStore, Platform, Replica};
use frasil::{CheckpointPolicy, Device, Error, Options, SpaceId};
use frasil_crypto::schemes::{Scheme, Signer};
use frasil_events::envelope::Envelope;
use frasil_events::{EventId, kind};
use frasil_space::{DeviceKeys, HistoryMode, Level, Via};
use frasil_store::Store;
use frasil_store::store::{BoxFuture, Commit, Records, StoreError};
use frasil_units::stream::Opening;
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The order a store reads its records back in.
#[derive(Clone, Copy, Debug)]
enum Order {
    /// The newest first, but the second oldest last of all: a space's
    /// genesis starts its log while every later event waits for the one
    /// after the genesis.
    SecondLast,
    /// The order they were first written in.
    OldestFirst,
    /// An order drawn from a seed.
    Shuffled(u64),
    /// The order they were first written in, without the hundredth of a
    /// long table: a store that lost an event early in a space.
    OneLost,
}

/// A store that reads its records back in an order the test chooses, where
/// another reads them in the order of their addresses, which are random.
struct Ordered {
    inner: MemoryStore,
    /// When each address was first written.
    written: Mutex<BTreeMap<Vec<u8>, u64>>,
    order: Mutex<Order>,
}

/// `value` mixed with `seed` (SplitMix64).
fn mixed(seed: u64, value: u64) -> u64 {
    let mut z = value.wrapping_add(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

impl Ordered {
    /// Where the store holds a record now.
    #[cfg(feature = "partial-replicas")]
    async fn records(&self) -> std::collections::BTreeSet<Vec<u8>> {
        let records = self.inner.scan(&[]).await.unwrap();
        records.into_iter().map(|(address, _)| address).collect()
    }

    /// How many addresses were written so far.
    fn mark(&self) -> u64 {
        self.written.lock().unwrap().len() as u64
    }

    /// Loses the largest record first written since `mark`: after one
    /// write, the event it signed.
    async fn lose_since(&self, mark: u64) {
        self.lose(std::slice::from_ref(&(mark..self.mark()))).await;
    }

    /// Loses the largest record first written in each of these ranges.
    async fn lose(&self, ranges: &[Range<u64>]) {
        let records = self.inner.scan(&[]).await.unwrap();
        let lost = {
            let written = self.written.lock().unwrap();
            let largest = |range: &Range<u64>| {
                records
                    .iter()
                    .filter(|(address, _)| range.contains(&written[address]))
                    .max_by_key(|(_, record)| record.len())
                    .unwrap()
                    .0
                    .clone()
            };
            ranges.iter().map(largest).collect()
        };
        let commit = Commit::new(Vec::new(), lost);
        assert!(self.inner.commit(&commit).await.unwrap());
    }
}

impl Store for Ordered {
    fn get<'a>(&'a self, address: &'a [u8]) -> BoxFuture<'a, Result<Option<Vec<u8>>, StoreError>> {
        self.inner.get(address)
    }

    fn scan<'a>(&'a self, prefix: &'a [u8]) -> BoxFuture<'a, Result<Records, StoreError>> {
        Box::pin(async move {
            let mut records = self.inner.scan(prefix).await?;
            let order = *self.order.lock().unwrap();
            let written = self.written.lock().unwrap();
            records.sort_by_key(|(address, _)| written[address]);
            match order {
                Order::OldestFirst => {}
                Order::SecondLast => {
                    records.reverse();
                    if let Some(second) = records.len().checked_sub(2) {
                        let second = records.remove(second);
                        records.push(second);
                    }
                }
                Order::OneLost => {
                    if records.len() > MAX_PENDING_PER_AUTHOR {
                        records.remove(99);
                    }
                }
                Order::Shuffled(seed) => {
                    records.sort_by_key(|(address, _)| mixed(seed, written[address]));
                }
            }
            Ok(records)
        })
    }

    fn commit<'a>(&'a self, commit: &'a Commit) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut written = self.written.lock().unwrap();
        for (address, _) in &commit.puts {
            let next = written.len() as u64;
            written.entry(address.clone()).or_insert(next);
        }
        drop(written);
        self.inner.commit(commit)
    }
}

/// A device on such a store.
struct Stored {
    store: Arc<Ordered>,
    platform: Platform,
    sealed: Vec<u8>,
    key: [u8; 32],
}

impl Stored {
    async fn create(key: u8) -> (Engine, Self) {
        Self::create_on(key, |platform| platform).await
    }

    /// A device whose platform is as `with` makes it.
    async fn create_on(key: u8, with: impl FnOnce(Platform) -> Platform) -> (Engine, Self) {
        let store = Arc::new(Ordered {
            inner: MemoryStore::new(),
            written: Mutex::default(),
            order: Mutex::new(Order::OldestFirst),
        });
        let platform = with(Platform::new(store.clone(), Arc::new(MemorySlot::new())));
        let key = [key; 32];
        let (engine, sealed) =
            Engine::create(platform.clone(), &key, AdapterRegistry::with_builtins())
                .await
                .unwrap();
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        let stored = Self {
            store,
            platform,
            sealed: sealed.to_vec(),
            key,
        };
        (engine, stored)
    }

    /// Opens the device again, its store read in `order`.
    async fn open(&self, order: Order) -> Engine {
        *self.store.order.lock().unwrap() = order;
        let engine = Engine::open(
            self.platform.clone(),
            &self.sealed,
            &self.key,
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        engine
    }
}

async fn append(device: &Engine, space: EventId, doc: &Opening, words: &str) -> EventId {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), words).unwrap();
        })
        .await
        .unwrap()
}

/// What a device placed, in canonical order, and how many events wait.
async fn held(device: &Engine, space: EventId) -> (Vec<EventId>, usize) {
    device
        .read(&space, |r| {
            r.log().map_or((Vec::new(), 0), |log| {
                (log.canonical(), log.pending_count())
            })
        })
        .await
        .unwrap()
}

/// Every order a test reads a store back in.
const ORDERS: [Order; 4] = [
    Order::SecondLast,
    Order::Shuffled(1),
    Order::Shuffled(2),
    Order::OldestFirst,
];

/// The device opened again in each order holds `space` as it held it, and
/// still does once it wrote and was opened again: nothing went from its
/// store. Returns it.
async fn opens_whole(device: Engine, at: &Stored, space: EventId, doc: &Opening) -> Engine {
    let (mut placed, waiting) = held(&device, space).await;
    assert_eq!(waiting, 0);
    let mut words = text(&device, space, doc).await;
    drop(device);
    for order in ORDERS {
        let device = at.open(order).await;
        let (now, waiting) = held(&device, space).await;
        assert_eq!((now.len(), waiting), (placed.len(), 0), "{order:?}");
        assert_eq!(now, placed, "{order:?}");
        assert_eq!(text(&device, space, doc).await, words, "{order:?}");
        // What the device drops goes from its store with its next commit.
        append(&device, space, doc, "+").await;
        words.push('+');
        let (after, waiting) = held(&device, space).await;
        assert_eq!(waiting, 0, "{order:?}");
        assert!(after.len() > placed.len() && placed.iter().all(|id| after.contains(id)));
        placed = after;
    }
    let device = at.open(Order::OldestFirst).await;
    let (now, waiting) = held(&device, space).await;
    assert_eq!((now, waiting), (placed, 0));
    device
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    let doc = device.document(&space, &doc.stream()).await.unwrap();
    doc.get_text("body").to_string()
}

async fn grant(by: &Engine, space: EventId, to: DeviceKeys, level: Level) {
    by.grant_device_at(
        space,
        to,
        level,
        (level == Level::Administer).then_some(10),
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .unwrap();
}

/// `size` characters that do not compress.
fn noise(seed: u64, size: usize) -> String {
    (0..size as u64)
        .map(|at| char::from(b'!' + u8::try_from(mixed(seed, at) % 90).unwrap()))
        .collect()
}

/// The device signs nothing in the space, and says so however it is asked.
async fn refuses(device: &Engine, space: EventId, words: &str) {
    let before = held(device, space).await;
    let doc = device.new_document().unwrap();
    let refused = device
        .edit_document(space, &doc, |d| {
            d.get_text("body").insert(0, words).unwrap();
        })
        .await;
    assert_eq!(refused.unwrap_err(), Error::SyncBeforeWriting);
    assert!(
        !device.may_sign(&space).await,
        "no more ready than it writes"
    );
    assert_eq!(held(device, space).await, before);
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    // The first two events alone, so that the store has them as the oldest
    // it wrote: `Order::SecondLast` then holds back what all others rest on.
    let mut events = from.events(&space).await;
    let rest = events.split_off(events.len().min(2));
    for event in events {
        to.ingest(space, vec![event]).await.unwrap();
    }
    to.ingest(space, rest).await.unwrap();
}

/// More events of one author than the limit for one.
const MANY: usize = MAX_PENDING_PER_AUTHOR + 200;

#[tokio::test]
async fn a_long_document_opens_whole() {
    Replica::pause_refresh_checks(true);
    let (alice, at) = Stored::create(1).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    for _ in 0..MANY {
        append(&alice, space, &doc, "x").await;
    }
    opens_whole(alice, &at, space, &doc).await;
}

#[tokio::test]
async fn a_space_of_many_documents_opens_whole() {
    Replica::pause_refresh_checks(true);
    let (alice, at) = Stored::create(1).await;
    let space = alice.create_space().await.unwrap();
    let mut docs = Vec::new();
    for _ in 0..MANY {
        let doc = alice.new_document().unwrap();
        append(&alice, space, &doc, "x").await;
        docs.push(doc);
    }
    let alice = opens_whole(alice, &at, space, &docs[MANY - 1]).await;
    for doc in &docs[..MANY - 1] {
        assert_eq!(text(&alice, space, doc).await, "x");
    }
}

/// A space whose history before a checkpoint the device forgot: what it
/// kept rests on parents it dropped, which the load takes back after the
/// events.
#[tokio::test]
async fn a_space_that_forgot_its_history_opens_whole() {
    Replica::pause_refresh_checks(true);
    let (alice, at) = Stored::create(1).await;
    let (bob, _) = Stored::create(2).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "before").await;
    grant(&alice, space, bob.public_keys().clone(), Level::Write).await;
    append(&alice, space, &doc, "x").await;
    alice.propose_checkpoint(space).await.unwrap();
    let pending = alice.outbox(&space).await;
    alice
        .acknowledge(space, Acknowledger::Peer([1; 32]), &pending)
        .await
        .unwrap();
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    for _ in 0..MANY {
        append(&alice, space, &doc, "y").await;
    }
    opens_whole(alice, &at, space, &doc).await;
}

/// A space reached through one it grants, whose member opens both again.
#[tokio::test]
async fn a_granted_space_opens_whole() {
    Replica::pause_refresh_checks(true);
    let (alice, _) = Stored::create(1).await;
    let (carol, at) = Stored::create(3).await;
    let team = alice.create_space().await.unwrap();
    let project = alice.create_space().await.unwrap();
    let (notes, doc) = (alice.new_document().unwrap(), alice.new_document().unwrap());
    for _ in 0..MANY {
        append(&alice, project, &doc, "p").await;
    }
    append(&alice, team, &notes, "t").await;
    grant(&alice, team, carol.public_keys().clone(), Level::Write).await;
    carry(&alice, &carol, team).await;
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    carry(&alice, &carol, project).await;
    let read = held(&carol, team).await;
    assert_eq!(read.1, 0);
    let carol = opens_whole(carol, &at, project, &doc).await;
    assert_eq!(held(&carol, team).await, read);
    assert_eq!(text(&carol, team, &notes).await, "t");
}

/// A partial replica's events rest on a witness its store does not keep:
/// opened again, it cannot place them, and more wait than the limit for one
/// author. It deletes none that it had placed, also once it wrote, and holds
/// all of them once the witness came back.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn a_partial_replica_deletes_nothing_it_had_placed() {
    Replica::pause_refresh_checks(true);
    let (alice, _) = Stored::create(1).await;
    let (carol, at) = Stored::create_on(3, Platform::holding_streams_only).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, carol.public_keys().clone(), Level::Write).await;
    carry(&alice, &carol, space).await;
    let mine = carol.new_document().unwrap();
    append(&carol, space, &mine, "c").await;
    carry(&carol, &alice, space).await;
    let other = alice.new_document().unwrap();
    append(&alice, space, &other, "a").await;
    for _ in 0..MANY {
        append(&alice, space, &mine, "a").await;
    }
    carry(&alice, &carol, space).await;
    let (whole, _) = held(&carol, space).await;
    drop(carol);

    let carol = at.open(Order::SecondLast).await;
    assert!(held(&carol, space).await.1 >= MAX_PENDING_PER_AUTHOR);
    let stored = at.store.records().await;
    let note = carol.new_document().unwrap();
    append(&carol, space, &note, "n").await;
    // What it asks for again and takes while the others still wait is past
    // the limit too, and stays stored.
    let copy = alice.events(&space).await;
    let last = copy[copy.len() - 2..].to_vec();
    carol.ingest(space, last).await.unwrap();
    append(&carol, space, &note, "n").await;
    let after = at.store.records().await;
    assert!(stored.is_subset(&after), "records were deleted");

    carol.ingest(space, copy).await.unwrap();
    let (placed, _) = held(&carol, space).await;
    assert!(whole.iter().all(|id| placed.contains(id)));
}

/// `count` units with bodies of `size` bytes by each of `authors` writers
/// of Alice's space, each chain resting on the last grant: no body reads,
/// so each is placed and refused.
async fn chains(
    alice: &Engine,
    space: EventId,
    authors: usize,
    count: usize,
    size: usize,
) -> Vec<Vec<u8>> {
    let mut signers = Vec::new();
    for author in 0..authors {
        let seed = 10 + u8::try_from(author).unwrap();
        let (other, _) = Stored::create(seed).await;
        let xwing = other.public_keys().keys.xwing();
        let signer = Signer::from_seeds(&[seed; 32], &[seed; 32], xwing);
        let keys = DeviceKeys {
            ed: *signer.identity_key(),
            keys: signer.keys().clone(),
        };
        grant(alice, space, keys, Level::Write).await;
        signers.push(signer);
    }
    let last = alice.read(&space, |r| r.log().unwrap().heads()).await;
    let last = last.unwrap();
    let mut out = Vec::new();
    for signer in &signers {
        let mut prev = None;
        for seq in 1..=count {
            let signed = Envelope {
                kind: kind::UNIT,
                log: Some(space),
                ed: *signer.identity_key(),
                kc: *signer.kc(),
                seq: seq as u64,
                prev,
                parents: prev.map_or_else(|| last.clone(), |prev| vec![prev]),
                cuts: Vec::new(),
                body: vec![0; size],
                scheme: Scheme::Ed25519,
            }
            .sign(signer);
            prev = Some(frasil_events::decode(&signed).unwrap().id());
            out.push(signed);
        }
    }
    out
}

/// More events than the limit in all, of authors none of whom passes the
/// limit for one.
#[tokio::test]
async fn a_space_of_many_authors_opens_whole() {
    Replica::pause_refresh_checks(true);
    let (alice, at) = Stored::create(1).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "a").await;
    let authors = MAX_PENDING_EVENTS / 1_000 + 1;
    let events = chains(&alice, space, authors, 1_000, 16).await;
    assert!(events.len() > MAX_PENDING_EVENTS);
    alice.ingest(space, events).await.unwrap();
    opens_whole(alice, &at, space, &doc).await;
}

/// Fewer events than either limit counts, and more bytes than the limit.
#[tokio::test]
async fn a_space_of_large_events_opens_whole() {
    Replica::pause_refresh_checks(true);
    let (alice, at) = Stored::create(1).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "a").await;
    let size = 1_000_000;
    let events = chains(&alice, space, 1, MAX_PENDING_BYTES / size + 4, size).await;
    alice.ingest(space, events).await.unwrap();
    opens_whole(alice, &at, space, &doc).await;
}

/// A newcomer that takes a long history in one batch, the genesis in its
/// midst, places all of it; one that takes it in pages drops what passes
/// the limits meanwhile, and holds all of it once it asked again for what
/// it lacks.
#[tokio::test]
async fn a_long_history_arrives_in_any_order() {
    Replica::pause_refresh_checks(true);
    let (alice, _) = Stored::create(1).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    for _ in 0..2 * MAX_PENDING_PER_AUTHOR {
        append(&alice, space, &doc, "x").await;
    }
    let whole = held(&alice, space).await.0;
    let mut events = alice.events(&space).await;
    let second = events.remove(1);
    events.reverse();
    events.push(second);

    let (bob, _) = Stored::create(2).await;
    bob.follow(space).await;
    bob.ingest(space, events.clone()).await.unwrap();
    assert_eq!(held(&bob, space).await, (whole.clone(), 0), "one batch");

    let (carol, _) = Stored::create(3).await;
    carol.follow(space).await;
    let mut rounds = 0;
    while held(&carol, space).await.0 != whole {
        rounds += 1;
        assert!(rounds <= 3, "{rounds} rounds");
        let lacking = {
            let mut lacking = Vec::new();
            for signed in &events {
                let id = frasil_events::decode(signed).unwrap().id();
                let holds = carol.read(&space, |r| r.event(id).is_some()).await;
                if !holds.unwrap_or(false) {
                    lacking.push(signed.clone());
                }
            }
            lacking
        };
        for page in lacking.chunks(256) {
            carol.ingest(space, page.to_vec()).await.unwrap();
            assert!(held(&carol, space).await.1 <= MAX_PENDING_PER_AUTHOR);
        }
    }
    assert_eq!(held(&carol, space).await, (whole, 0), "in pages");
    assert!(rounds > 1, "the limits still hold for what arrives");
}

/// A device whose store lost one of its own events, on which more of them
/// rest than it keeps waiting: it signs nothing it would drop at once, and
/// says that it must sync. Once a copy came back, the space is whole and it
/// writes again.
#[tokio::test]
async fn a_device_signs_no_event_it_would_drop() {
    Replica::pause_refresh_checks(true);
    let (alice, at) = Stored::create(1).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    for _ in 0..MANY {
        append(&alice, space, &doc, "x").await;
    }
    let whole = held(&alice, space).await;
    let copy = alice.events(&space).await;
    drop(alice);

    let alice = at.open(Order::OneLost).await;
    let (_, waiting) = held(&alice, space).await;
    assert_eq!(waiting, MAX_PENDING_PER_AUTHOR);
    let other = alice.new_document().unwrap();
    refuses(&alice, space, "new").await;

    alice.ingest(space, copy).await.unwrap();
    assert_eq!(held(&alice, space).await, whole);
    append(&alice, space, &other, "new").await;
    let alice = opens_whole(alice, &at, space, &doc).await;
    assert_eq!(text(&alice, space, &other).await, "new");
}

/// A device that signed an event its store no longer holds, which nobody
/// acknowledged: its next event would name one that may be nowhere, and wait
/// for ever. It signs none, also once it synced with a member that holds
/// all that came before, until the event is back.
#[tokio::test]
async fn a_device_whose_last_event_is_nowhere_signs_none() {
    Replica::pause_refresh_checks(true);
    let (alice, at) = Stored::create(1).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "a").await;
    append(&alice, space, &doc, "b").await;
    let before = alice.events(&space).await;
    let mark = at.store.mark();
    append(&alice, space, &doc, "c").await;
    let copy = alice.events(&space).await;
    drop(alice);
    at.store.lose_since(mark).await;

    let alice = at.open(Order::OldestFirst).await;
    assert_eq!(held(&alice, space).await.0.len(), before.len());
    refuses(&alice, space, "new").await;
    alice.ingest(space, before).await.unwrap();
    assert_eq!(held(&alice, space).await.1, 0, "nothing waits");
    refuses(&alice, space, "new").await;

    alice.ingest(space, copy).await.unwrap();
    assert!(alice.may_sign(&space).await);
    append(&alice, space, &doc, "d").await;
    assert_eq!(text(&alice, space, &doc).await, "abcd");
}

/// The limit on the bytes that wait counts for the device's own next event
/// as the limit on their number does.
#[tokio::test]
async fn a_device_signs_no_event_past_the_bytes_that_wait() {
    const SIZE: usize = 900_000;
    Replica::pause_refresh_checks(true);
    let (alice, at) = Stored::create(1).await;
    let space = alice.create_space().await.unwrap();
    let mark = at.store.mark();
    for seed in 0..=(MAX_PENDING_BYTES / SIZE) as u64 {
        let doc = alice.new_document().unwrap();
        append(&alice, space, &doc, &noise(seed, SIZE)).await;
        if seed == 0 {
            at.store.lose_since(mark).await;
        }
    }
    drop(alice);
    let alice = at.open(Order::OldestFirst).await;
    let (_, waiting) = held(&alice, space).await;
    assert!(
        waiting > 60 && waiting < MAX_PENDING_PER_AUTHOR,
        "{waiting}"
    );
    refuses(&alice, space, &noise(1_000, SIZE)).await;
}

/// The limit on all the events that wait counts too, where the device's own
/// are the most of them.
#[tokio::test]
async fn a_device_signs_no_event_past_the_number_that_wait() {
    Replica::pause_refresh_checks(true);
    let (alice, at) = Stored::create(1).await;
    let space = alice.create_space().await.unwrap();
    let authors = 8;
    let others = chains(&alice, space, authors, 1_001, 16).await;
    let doc = alice.new_document().unwrap();
    let mark = at.store.mark();
    append(&alice, space, &doc, "x").await;
    at.store.lose_since(mark).await;
    for _ in 0..1_010 {
        append(&alice, space, &doc, "x").await;
    }
    drop(alice);
    let alice = at.open(Order::OldestFirst).await;
    // Each chain but its first event, on which the rest wait.
    for chain in others.chunks(1_001) {
        alice.ingest(space, chain[1..].to_vec()).await.unwrap();
    }
    assert_eq!(held(&alice, space).await.1, MAX_PENDING_EVENTS);
    refuses(&alice, space, "new").await;
}

/// A store as one that lost an early event of a device's own was left by a
/// device that went on writing past the limit: as many of its events wait as
/// it keeps, and of the 800 it signed after them none is stored. A member
/// then hands over all that was written before the loss. Each write shows,
/// or is refused: none is said to be written and never shows.
#[tokio::test]
async fn no_write_is_lost_after_a_store_lost_many() {
    const BEFORE: usize = 300;
    const EARLY: usize = 100;
    const AFTER: usize = 800;
    Replica::pause_refresh_checks(true);
    let (alice, at) = Stored::create(1).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    let mut marks = vec![at.store.mark()];
    let mut copy = Vec::new();
    for count in 1..=EARLY + 1 + MAX_PENDING_PER_AUTHOR + AFTER {
        append(&alice, space, &doc, "x").await;
        marks.push(at.store.mark());
        if count == BEFORE {
            copy = alice.events(&space).await;
        }
    }
    let kept = held(&alice, space).await.0.len() - AFTER;
    drop(alice);
    let lost: Vec<Range<u64>> = marks.windows(2).map(|pair| pair[0]..pair[1]).collect();
    at.store.lose(&lost[EARLY..=EARLY]).await;
    at.store.lose(&lost[lost.len() - AFTER..]).await;

    let alice = at.open(Order::Shuffled(1)).await;
    let (_, waiting) = held(&alice, space).await;
    assert_eq!(waiting, MAX_PENDING_PER_AUTHOR);
    refuses(&alice, space, "new").await;
    alice.ingest(space, copy).await.unwrap();
    let (placed, waiting) = held(&alice, space).await;
    assert_eq!((placed.len(), waiting), (kept, 0), "all but the last 800");

    // The document it had, and new ones.
    let mut docs = vec![doc];
    docs.extend((0..3).map(|_| alice.new_document().unwrap()));
    for doc in &docs {
        let written = alice
            .edit_document(space, doc, |d| {
                d.get_text("body").insert(0, "new").unwrap();
            })
            .await;
        match written {
            Ok(id) => {
                assert!(held(&alice, space).await.0.contains(&id));
                assert!(text(&alice, space, doc).await.contains("new"));
            }
            Err(error) => assert_eq!(error, Error::SyncBeforeWriting),
        }
    }
    refuses(&alice, space, "new").await;
}

/// What an application asks before it writes says the same as the write: not
/// while the device lacks an event of its own, and yes, told to whoever
/// waits or observes, once a member handed the event over.
#[tokio::test]
async fn write_readiness_follows_the_devices_own_events() {
    Replica::pause_refresh_checks(true);
    let (engine, at) = Stored::create(1).await;
    let id = engine.create_space().await.unwrap();
    let doc = engine.new_document().unwrap();
    append(&engine, id, &doc, "a").await;
    let mark = at.store.mark();
    append(&engine, id, &doc, "b").await;
    let copy = engine.events(&id).await;
    drop(engine);
    at.store.lose_since(mark).await;

    let engine = at.open(Order::OldestFirst).await;
    let device = Device::from_engine(engine.clone(), Options::new()).unwrap();
    let space = device.space(SpaceId::from_bytes(id.0)).await.unwrap();
    let mut observed = space.observe_write_ready();
    assert_eq!(observed.ready().await.as_deref(), Some(&false));
    assert!(!space.is_write_ready().await);
    let waited = space.wait_write_ready(Duration::from_millis(100)).await;
    assert_eq!(waited, Err(Error::SyncBeforeWriting));
    refuses(&engine, id, "new").await;

    let (waited, ()) = tokio::join!(space.wait_write_ready(Duration::from_secs(60)), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        engine.ingest(id, copy).await.unwrap();
    });
    waited.unwrap();
    assert!(space.is_write_ready().await);
    let told = tokio::time::timeout(Duration::from_secs(60), async {
        while observed.ready().await.as_deref() != Some(&true) {
            observed.changed().await.unwrap();
        }
    });
    told.await.expect("the observer is told");
    append(&engine, id, &doc, "c").await;
    assert_eq!(text(&engine, id, &doc).await, "abc");
}
