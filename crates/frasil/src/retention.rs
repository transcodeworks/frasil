//! What a device keeps of the blobs it stores (at-rest.md, "Retention").
//!
//! A blob's object on a device is kept, cached or absent. A kept object
//! stays until the application drops it. A cached one counts against the
//! device's budget of stored bytes, and the device drops whole cached
//! objects, the one read longest ago first, to stay within it. An object
//! the device stores with no `retention` record is kept, so a store
//! written before the table existed loses nothing.
//!
//! An object this device sealed is put: it stays as a kept one does while
//! no always-on peer is known to hold it, since this device may hold its
//! only copy. It is released once one peer, which has acknowledged a unit
//! that names the object and still stands, answers a question put to it
//! after that acknowledgement that it holds the object whole
//! ([`Engine::object_at_peer`]): cached from then on, or kept if the
//! application asked to keep it or it was kept before the put. An answer
//! to a question put before the acknowledgement releases nothing, whatever
//! its age: the peer may have held the object with no unit that names it,
//! and collected it since. That the application asked to keep it never
//! takes away that it is put: the record carries both. Whether a unit is
//! durable says nothing of who holds its objects: a member's
//! acknowledgement makes a unit durable in a space whose peer has not been
//! heard, and covers events alone. The device asks a peer again for each
//! object still put ([`Engine::puts_to_offer`]): once that peer
//! acknowledged a unit that names it, at each connection, and at upkeep.
//! An object still put that no unit of the device's log names any more is
//! one no peer will keep, and is put no longer
//! ([`Engine::settle_unnamed`]).
//!
//! [`Engine::must_stay`] is the one place that says what the device never
//! drops by itself: Frasil's own objects, an object of a unit this device
//! signed that is not durable yet, an object a read or a fetch is using,
//! and a kept object. Eviction asks it for every candidate. A drop the
//! application asks for asks it too, and may take a kept object alone.
//! What a space's log and outbox say of it is kept from one pass to the
//! next. Only the events placed since are read while the log changed in no
//! other way; once it did, as when the signature of an event another
//! party sent is checked, the whole log is read again, so a space that
//! receives events is read whole after most of them.
//!
//! A read says what it wants of an object it fetches when it starts to use
//! it ([`Engine::want_object`]), and the device records the object as
//! cached when its first part arrives ([`Engine::admit`]): a read that
//! fetches nothing writes nothing. A reader that is to store nothing takes
//! the chunks that arrive for it into its own memory, and the device
//! records and stores nothing of them ([`Engine::passes`]). An object
//! whose header names more than the whole budget, fetched for a read that
//! caches, is held beside the cache: its bytes count against no budget and
//! make no other object go, and it is dropped by the eviction pass that
//! follows the last read that used it. What the device holds beyond its
//! budget is therefore only what running reads hold.
//!
//! The budget is the device's own count. A store may hold less: one that
//! refuses the parts of an object another party sent for want of room
//! ([`StoreError::full`](frasil_store::StoreError::full)) makes the device
//! drop cached objects until as many bytes went as the parts take
//! ([`Engine::make_room`]), and write once more. Parts still refused are
//! stored nowhere: the object's open readers take them into their own
//! memory, and with no reader the store's failure is the fetch's.
//!
//! An object goes whole or not at all: its `retention` record and every
//! part are deleted in one commit, and the device then forgets what it
//! found out about the stored bytes, so that whatever it holds of the
//! object later is checked from the start (units.md, 3.3 Reading an
//! object).

#![cfg_attr(not(feature = "adapter-blobs"), allow(dead_code))]

use crate::at_rest::Batch;
use crate::device::{Engine, State};
use crate::error::{Error, Result};
use crate::replica::{Replica, object_id};
use frasil_adapter::Locator;
use frasil_events::EventId;
use frasil_store::tables::{RETENTION_READ_STEP, Retention};
use frasil_store::{Table, TableValue};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::watch;

/// The budget of a device that names none: 256 MiB of stored bytes.
pub(crate) const DEFAULT_BLOB_CACHE: u64 = 256 << 20;

/// How long the device waits, at upkeep, before it asks a peer again
/// whether it holds an object this device put, in seconds of the timeline
/// (at-rest.md, "Retention", an object the device put). It is a rule that
/// waits, and counts by the lower estimate (overview.md, "The two
/// estimates"): time the timeline does not count makes the wait longer.
pub(crate) const PUT_OFFER: u64 = 1_800;

/// An object, by the space whose replica stores it and its object ID.
type Key = (EventId, [u8; 32]);

/// What the device notes of an object that has a `retention` record, or
/// would have one if its log were not kept in memory alone.
#[derive(Debug, Clone, Copy)]
struct Entry {
    retention: Retention,
    /// The stored bytes the device holds of it.
    bytes: u64,
    /// Its place among the reads since the device opened, which orders
    /// the objects read within one step of the record's last read.
    order: u64,
    /// Whether a cached object is held beside the cache: fetched for a
    /// read that is to store nothing, or larger than the whole budget. Its
    /// bytes count against no budget and make no other object go, and it
    /// is dropped once no read uses it.
    passing: bool,
}

impl Entry {
    /// Whether its bytes count against the budget.
    fn counts(&self) -> bool {
        matches!(self.retention, Retention::Cached { .. }) && !self.passing
    }
}

/// What the device knows of an object it put, while its record says so:
/// kept while the device runs, and never at rest.
#[derive(Debug, Default)]
struct PutFacts {
    /// The always-on peers the device asked whether they hold the object,
    /// each with its latest question.
    asked: BTreeMap<crate::outbox::Acknowledger, Asked>,
    /// The always-on peers that refused the object on the connection they
    /// have now: none is offered it again before its next connection.
    refused: BTreeSet<crate::outbox::Acknowledger>,
}

/// A question put to a peer: whether it holds an object this device put.
#[derive(Debug, Clone, Copy)]
struct Asked {
    /// The timeline's reading when it was put.
    at: u64,
    /// Whether the peer had by then acknowledged a unit that names the
    /// object and stands: only the answer to such a question releases
    /// the object.
    after: bool,
}

/// What a space's log says of the units that name some objects, by object
/// ID ([`naming`]).
#[derive(Debug, Default)]
struct Naming {
    /// The units that name an object and stand, each with the locator it
    /// names the object by: a unit the log holds that is neither replaced
    /// nor released, which is what makes an object referenced at a peer
    /// (peers.md, "Objects").
    standing: BTreeMap<[u8; 32], Vec<(EventId, Locator)>>,
    /// The objects that a unit names of which the log does not say whether
    /// it stands: one in the cover of a snapshot unit the replica does not
    /// use yet, or one of a released stream, which a restore brings back.
    doubtful: BTreeSet<[u8; 32]>,
    /// The locators those units, standing or in doubt, name each object
    /// by.
    locators: BTreeMap<[u8; 32], BTreeSet<Locator>>,
}

/// Reads from a replica's log the units that name the objects `ids`. A
/// unit in the cover of a snapshot unit the replica uses is replaced, and
/// names nothing. One in the cover of a snapshot unit the replica holds
/// and does not use yet, and one of a released stream, is in doubt: it
/// releases nothing, and the object is still named.
fn naming(replica: &Replica, ids: &BTreeSet<[u8; 32]>) -> Naming {
    let mut out = Naming::default();
    let Some(log) = replica.log() else {
        return out;
    };
    let mut snapshots = Vec::new();
    let mut named = Vec::new();
    for event in log.events() {
        if event.kind() != frasil_events::kind::UNIT {
            continue;
        }
        let Ok(unit) = frasil_units::Unit::from_event(event.clone()) else {
            continue;
        };
        for locator in &unit.body.objects {
            if ids.contains(&object_id(locator)) {
                named.push((event.id(), unit.body.stream, *locator));
            }
        }
        if let Some(compacts) = unit.body.compacts {
            snapshots.push((event.id(), unit.body.stream, compacts.covers));
        }
    }
    if named.is_empty() {
        return out;
    }
    let mut replaced = BTreeSet::new();
    let mut claimed = BTreeSet::new();
    for (id, stream, covers) in &snapshots {
        let cover = frasil_units::compaction::cover_set(
            log,
            |unit| crate::compaction::stream_of(log, unit),
            covers,
            stream,
        );
        if replica.used_snapshots().contains(id) {
            replaced.extend(cover);
        } else {
            claimed.extend(cover);
        }
    }
    let mut released = BTreeMap::new();
    for (unit, stream, locator) in named {
        let id = object_id(&locator);
        if replaced.contains(&unit) {
            continue;
        }
        let released = *released
            .entry(stream)
            .or_insert_with(|| crate::release::released(replica, &stream));
        out.locators.entry(id).or_default().insert(locator);
        if released || claimed.contains(&unit) {
            out.doubtful.insert(id);
        } else {
            out.standing.entry(id).or_default().push((unit, locator));
        }
    }
    out
}

/// Which stored objects are kept and which cached, with the bytes each
/// holds: built from the `retention` records when the device opens, and
/// kept as parts arrive and go.
#[derive(Debug, Default)]
pub(crate) struct Retained {
    entries: BTreeMap<Key, Entry>,
    /// The stored bytes of the cached objects that count against the
    /// budget.
    cached: u64,
    /// The stored bytes of the cached objects held beside the cache while
    /// reads use them.
    beside: u64,
    /// The cached objects to look at when a read ends: those held beside
    /// the cache, and those whose record was put before any part.
    settle: BTreeSet<Key>,
    /// The reads counted since the device opened.
    reads: u64,
    /// What is known of the objects whose record says the device put them.
    puts: BTreeMap<Key, PutFacts>,
    /// Objects this device sealed and stored while it held nothing of
    /// them and they had no record: the put that names one is its first.
    /// An object with parts and no record that is not here was kept
    /// before the device put it.
    sealed: BTreeSet<Key>,
    /// What must stay in each space, as its log and its outbox say.
    staying: BTreeMap<EventId, Staying>,
    /// How many events of logs were read to find what must stay.
    log_reads: std::sync::atomic::AtomicU64,
}

impl Retained {
    /// An object's retention, if it has a record.
    pub(crate) fn get(&self, key: &Key) -> Option<Retention> {
        self.entries.get(key).map(|entry| entry.retention)
    }

    /// Takes a record found at open, with the bytes the store holds.
    pub(crate) fn load(&mut self, space: EventId, id: [u8; 32], retention: Retention, bytes: u64) {
        self.set((space, id), retention, bytes);
    }

    fn set(&mut self, key: Key, retention: Retention, bytes: u64) {
        let puts = self.puts.remove(&key);
        // A cached object held beside the cache stays so when it is read.
        let settle = self.settle.contains(&key);
        let passing = matches!(retention, Retention::Cached { .. })
            && self.entries.get(&key).is_some_and(|entry| entry.passing);
        self.remove(&key);
        if matches!(retention, Retention::Put { .. }) {
            self.puts.insert(key, puts.unwrap_or_default());
        }
        self.reads += 1;
        let entry = Entry {
            retention,
            bytes,
            order: self.reads,
            passing,
        };
        self.add(&entry);
        self.entries.insert(key, entry);
        if matches!(retention, Retention::Cached { .. }) && (settle || bytes == 0) {
            self.settle.insert(key);
        }
    }

    /// Counts an entry's bytes where they belong.
    fn add(&mut self, entry: &Entry) {
        if entry.counts() {
            self.cached = self.cached.saturating_add(entry.bytes);
        } else if entry.passing {
            self.beside = self.beside.saturating_add(entry.bytes);
        }
    }

    /// Takes an entry's bytes from where they were counted.
    fn subtract(&mut self, entry: &Entry) {
        if entry.counts() {
            self.cached = self.cached.saturating_sub(entry.bytes);
        } else if entry.passing {
            self.beside = self.beside.saturating_sub(entry.bytes);
        }
    }

    fn remove(&mut self, key: &Key) -> bool {
        self.puts.remove(key);
        self.settle.remove(key);
        let Some(entry) = self.entries.remove(key) else {
            return false;
        };
        self.subtract(&entry);
        true
    }

    /// Holds a cached object beside the cache, or counts it in the cache.
    fn set_passing(&mut self, key: &Key, passing: bool) {
        let Some(mut entry) = self.entries.get(key).copied() else {
            return;
        };
        if entry.passing == passing || !matches!(entry.retention, Retention::Cached { .. }) {
            return;
        }
        self.subtract(&entry);
        entry.passing = passing;
        self.add(&entry);
        self.entries.insert(*key, entry);
        if passing {
            self.settle.insert(*key);
        }
    }

    /// Whether an object's bytes count against the budget: it is cached,
    /// and not held beside the cache.
    pub(crate) fn counts(&self, key: &Key) -> bool {
        self.entries.get(key).is_some_and(Entry::counts)
    }

    /// Notes the stored bytes the device now holds of an object.
    pub(crate) fn resize(&mut self, key: &Key, bytes: u64) {
        let Some(mut entry) = self.entries.get(key).copied() else {
            return;
        };
        self.subtract(&entry);
        entry.bytes = bytes;
        self.add(&entry);
        self.entries.insert(*key, entry);
        // A cached record with no part left says nothing once no read
        // waits for its parts.
        if bytes == 0 && matches!(entry.retention, Retention::Cached { .. }) {
            self.settle.insert(*key);
        }
    }

    /// Forgets an object the device no longer retains: the application
    /// holds its plaintext now.
    pub(crate) fn forget_object(&mut self, space: &EventId, id: &[u8; 32]) {
        self.remove(&(*space, *id));
        self.sealed.remove(&(*space, *id));
    }

    /// Forgets a space the device no longer holds.
    pub(crate) fn forget_space(&mut self, space: &EventId) {
        let keys: Vec<Key> = self
            .entries
            .range((*space, [0; 32])..)
            .take_while(|((of, _), _)| of == space)
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            self.remove(&key);
        }
        self.sealed.retain(|(of, _)| of != space);
        self.staying.remove(space);
    }

    /// How many events of logs were read to find what must stay.
    #[cfg(test)]
    pub(crate) fn log_reads(&self) -> u64 {
        self.log_reads.load(Ordering::Relaxed)
    }

    /// The cached objects that count against the budget, the one read
    /// longest ago first.
    fn oldest_first(&self) -> Vec<Key> {
        let mut cached: Vec<(u64, u64, Key)> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.counts())
            .filter_map(|(key, entry)| match entry.retention {
                Retention::Cached { read } => Some((read, entry.order, *key)),
                Retention::Kept | Retention::Put { .. } => None,
            })
            .collect();
        cached.sort_unstable();
        cached.into_iter().map(|(_, _, key)| key).collect()
    }
}

/// What a use of an object says of the parts that arrive for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Want {
    /// Nothing: the object is only not to be dropped.
    Hold,
    /// A read fetches the object, and leaves it in the cache.
    Cache,
    /// A read fetches the object, and is to store nothing once it ends.
    Pass,
}

/// What a use of an object is ([`InUse`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    /// A read's, or anything else that is not to lose the object, saying
    /// what it wants of the parts that arrive.
    Read(Want),
    /// The write of parts a transfer brought, until the replica notes
    /// them ([`Engine::write_object`]).
    Write,
}

/// How many uses of an object there are, of each kind.
#[derive(Debug, Clone, Copy, Default)]
struct Using {
    hold: usize,
    cache: usize,
    pass: usize,
    write: usize,
}

impl Using {
    fn of(&mut self, kind: Use) -> &mut usize {
        match kind {
            Use::Read(Want::Hold) => &mut self.hold,
            Use::Read(Want::Cache) => &mut self.cache,
            Use::Read(Want::Pass) => &mut self.pass,
            Use::Write => &mut self.write,
        }
    }

    /// The uses that are not writes of parts.
    fn reads(&self) -> usize {
        self.hold + self.cache + self.pass
    }
}

/// The objects that reads and writes are using, by how many use each.
#[derive(Debug)]
pub(crate) struct Uses {
    count: Mutex<BTreeMap<Key, Using>>,
    /// Changes each time a write of parts ends its use of an object.
    written: watch::Sender<u64>,
}

impl Default for Uses {
    fn default() -> Self {
        Self {
            count: Mutex::default(),
            written: watch::channel(0).0,
        }
    }
}

impl Uses {
    fn count(&self) -> std::sync::MutexGuard<'_, BTreeMap<Key, Using>> {
        self.count.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A use of an object: the device drops nothing of the object while one is
/// held.
#[derive(Debug)]
pub(crate) struct InUse {
    uses: Arc<Uses>,
    key: Key,
    kind: Use,
}

impl Drop for InUse {
    fn drop(&mut self) {
        {
            let mut count = self.uses.count();
            if let Some(using) = count.get_mut(&self.key) {
                let of = using.of(self.kind);
                *of = of.saturating_sub(1);
                if using.reads() + using.write == 0 {
                    count.remove(&self.key);
                }
            }
        }
        if self.kind == Use::Write {
            self.uses.written.send_modify(|ended| *ended += 1);
        }
    }
}

/// Why an object stays ([`Engine::must_stay`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stays {
    /// It is Frasil's own: the device reads it back from its store.
    Own,
    /// A unit this device signed names it, and is not durable yet.
    Pending,
    /// A read or a fetch is using it.
    InUse,
    /// It is kept: by its record, or for want of one; or this device put
    /// it and no always-on peer is known to hold it.
    Kept,
}

/// Why the device would drop what it stores of an object
/// ([`Engine::drop_stored`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dropping {
    /// To make room, or because no read uses any more what one held
    /// beside the cache: only an object that nothing makes stay
    /// ([`Engine::must_stay`]).
    Evicted,
    /// A reader goes on through its own memory, and lets go of what was
    /// stored for it beside the cache: only a cached object, whatever
    /// uses it.
    LetGo,
    /// The application asked: anything but Frasil's own objects and an
    /// object in use.
    Asked,
    /// A check found that the bytes held are not the object's, or cannot
    /// all be: a part that opens under another header than the one held,
    /// bytes that do not hash to the locator, a chunk given that came
    /// again as other bytes. Anything but an object the device holds
    /// whole whose stored bytes hash to its locator: those are the
    /// object's, and a fault found in them stands (units.md, 3.3 Reading
    /// an object). What this device sealed is such an object, so nothing
    /// it put goes this way.
    Doubted,
}

/// How a blob's object stands on a device ([`Engine::retention_of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BlobState {
    /// The device keeps it until the application drops it. A kept blob
    /// that is not whole here yet is fetched by the device itself. A blob
    /// this device put is kept until an always-on peer holds its bytes and
    /// has acknowledged the change that put it; from then on it is cached,
    /// or still kept if the application asked to keep it. Until then
    /// [`Blobs::drop_local`](crate::Blobs::drop_local) refuses it in a
    /// space with an always-on peer, kept by the application or not.
    Kept,
    /// The device holds it within its cache's budget, and may drop it.
    Cached,
    /// The device holds nothing of it. A read fetches it.
    Absent,
}

/// What a device's blobs take, from
/// [`Device::blob_cache_usage`](crate::Device::blob_cache_usage), in stored
/// bytes: a blob's sealed chunks and its header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlobCacheUsage {
    /// The budget of the cache, as the device was opened with.
    pub budget: u64,
    /// The bytes of the cached blobs, whole or in part: within the
    /// budget, but for what running reads hold beside the cache, a blob
    /// fetched for a read that is to store nothing or one larger than the
    /// whole budget.
    pub cached: u64,
    /// The bytes of the blobs the device keeps, outside the budget.
    pub kept: u64,
}

/// Calls `found` with each of Frasil's own objects that a replica names
/// outside its log, until it answers `true`: the space snapshot a newcomer
/// awaits and the one it adopted and stores, the stream snapshot objects
/// not yet loaded, and the record objects of the checkpoints it opened
/// (roster.md, "The record object"). Whether one answered `true`.
fn any_own_beside_log(replica: &Replica, mut found: impl FnMut(&Locator) -> bool) -> bool {
    replica.awaited_snapshot().is_some_and(&mut found)
        || replica.adopted_snapshot().is_some_and(&mut found)
        || replica.fresh_snapshots().iter().any(&mut found)
        || replica.pending_stream_objects().any(&mut found)
        || replica
            .checkpoint_facts()
            .parts
            .values()
            .any(|part| found(&part.locator))
}

/// The objects an event of a log makes Frasil's own: those that a unit of
/// the system stream names, and those that a snapshot unit names (units.md,
/// "Frasil's own units"). Of a snapshot unit of one of the streams `blobs`
/// it is the stream snapshot object alone: such a unit also lists the
/// object of every current entry (adapter-blobs.md, "Compaction"), and
/// those are blobs, which the device fetches when they are read and may
/// drop.
fn own_of_event(
    event: &frasil_events::Event,
    system: Option<&frasil_units::StreamId>,
    blobs: &BTreeSet<frasil_units::StreamId>,
) -> Vec<Locator> {
    if event.kind() != frasil_events::kind::UNIT {
        return Vec::new();
    }
    let Ok(unit) = frasil_units::Unit::from_event(event.clone()) else {
        return Vec::new();
    };
    match unit.body.compacts {
        _ if Some(&unit.body.stream) == system => unit.body.objects,
        Some(compacts) if blobs.contains(&unit.body.stream) => vec![compacts.object],
        Some(_) => unit.body.objects,
        None => Vec::new(),
    }
}

/// The streams of a replica whose entries name blobs.
fn blob_streams(replica: &Replica) -> BTreeSet<frasil_units::StreamId> {
    #[cfg(feature = "adapter-blobs")]
    return replica
        .streams()
        .filter(|(_, adapter)| *adapter == frasil_adapter_blobs::TYPE)
        .map(|(id, _)| *id)
        .collect();
    #[cfg(not(feature = "adapter-blobs"))]
    {
        let _ = replica;
        BTreeSet::new()
    }
}

/// Whether an object is Frasil's own, by its ID: read by Frasil and never
/// by the application, stored sealed under every policy, and never
/// dropped. It reads the whole log: eviction asks [`Engine::must_stay`],
/// which keeps what the log says.
pub(crate) fn frasils_own(replica: &Replica, id: &[u8; 32]) -> bool {
    if any_own_beside_log(replica, |locator| locator[..32] == id[..]) {
        return true;
    }
    let system = replica.system_stream();
    let blobs = blob_streams(replica);
    replica.log().is_some_and(|log| {
        log.events().any(|event| {
            own_of_event(event, system.as_ref(), &blobs)
                .iter()
                .any(|locator| locator[..32] == id[..])
        })
    })
}

/// What must stay in a space besides what its records keep, as its log and
/// its outbox say: kept from one eviction pass to the next, and brought up
/// to date before each from what changed ([`Retained::refresh`]).
#[derive(Debug, Default)]
struct Staying {
    /// How many events the log had placed when it was last read, the last
    /// of them, the log's revision then, the system stream, and the
    /// streams whose entries name blobs.
    placed: usize,
    last: Option<EventId>,
    revision: u64,
    system: Option<frasil_units::StreamId>,
    blobs: BTreeSet<frasil_units::StreamId>,
    /// The objects the log's units make Frasil's own.
    own: BTreeSet<[u8; 32]>,
    /// The events this device signed that are not durable yet, and the
    /// objects their units name.
    outbox: Vec<EventId>,
    pending: BTreeSet<[u8; 32]>,
}

impl Retained {
    /// Brings what must stay in a space up to date. The log is read whole
    /// the first time, and when it changed other than by placing events,
    /// or lost some: otherwise only the events placed since are read. A
    /// log changes otherwise each time a copy of an event is replaced, a
    /// stub or a witness is added, or a signature is checked
    /// (`Log::revision`), which is after most events another party sends:
    /// reading only what is new is what a pass costs in a space this
    /// device alone writes in, or between two passes with nothing
    /// received. The
    /// units of the outbox are read again when the outbox changed. An
    /// object once found stays in the set until the log is read whole
    /// again, so that a doubt keeps an object.
    fn refresh(
        &mut self,
        space: &EventId,
        replica: Option<&Replica>,
        outbox: Option<&crate::outbox::Outbox>,
    ) {
        let Some(log) = replica.and_then(Replica::log) else {
            self.staying.remove(space);
            return;
        };
        let staying = self.staying.entry(*space).or_default();
        let system = replica.and_then(Replica::system_stream);
        let blobs = replica.map(blob_streams).unwrap_or_default();
        let placed = log.placed_since(0);
        let grown = staying.revision == log.revision()
            && staying.system == system
            && staying.blobs == blobs
            && staying.placed <= placed.len()
            && staying
                .placed
                .checked_sub(1)
                .map_or(staying.last.is_none(), |at| {
                    placed.get(at) == staying.last.as_ref()
                });
        if !grown {
            staying.own.clear();
            staying.placed = 0;
        }
        let new = &placed[staying.placed..];
        self.log_reads
            .fetch_add(new.len() as u64, Ordering::Relaxed);
        for id in new {
            if let Some(event) = log.event(*id) {
                staying.own.extend(
                    own_of_event(event, system.as_ref(), &blobs)
                        .iter()
                        .map(object_id),
                );
            }
        }
        staying.placed = placed.len();
        staying.last = placed.last().copied();
        staying.revision = log.revision();
        staying.system = system;
        staying.blobs = blobs;
        // An event leaves the outbox when it becomes durable (units.md,
        // 3.13 "Durable").
        let outbox: Vec<EventId> = outbox
            .into_iter()
            .flat_map(crate::outbox::Outbox::pending)
            .map(|(_, id)| *id)
            .collect();
        if !grown || outbox != staying.outbox {
            staying.pending = outbox
                .iter()
                .filter_map(|id| log.event(*id))
                .filter(|event| event.kind() == frasil_events::kind::UNIT)
                .filter_map(|event| frasil_units::Unit::from_event(event.clone()).ok())
                .flat_map(|unit| unit.body.objects.to_vec())
                .map(|locator| object_id(&locator))
                .collect();
            staying.outbox = outbox;
        }
    }
}

#[cfg(all(test, feature = "adapter-blobs", feature = "adapter-loro"))]
mod tests;

impl Engine {
    /// Sets the budget of the blob cache, in stored bytes: what the device
    /// holds of the blobs it fetched to read, across all its spaces. Zero
    /// means that a read stores nothing once it ends.
    pub fn set_blob_cache(&self, bytes: u64) {
        self.blob_cache_cell().store(bytes, Ordering::SeqCst);
    }

    /// The budget of the blob cache, in stored bytes.
    pub fn blob_cache(&self) -> u64 {
        self.blob_cache_cell().load(Ordering::SeqCst)
    }

    /// Fetches every blob the device's spaces name, and keeps each: a full
    /// copy for use with no connection. Nothing is evicted meanwhile.
    pub fn keep_all_blobs(&self) {
        self.keep_all_blobs_cell().store(true, Ordering::SeqCst);
    }

    /// Whether the device fetches and keeps every blob.
    pub(crate) fn keeps_all_blobs(&self) -> bool {
        self.keep_all_blobs_cell().load(Ordering::SeqCst)
    }

    /// Uses an object: nothing of it is dropped until the use is dropped.
    /// A reader takes it before it looks whether the device holds the
    /// object, so that what it found stays.
    pub(crate) fn use_object(&self, space: EventId, locator: &Locator) -> InUse {
        self.want_object(space, locator, Want::Hold)
    }

    /// Uses an object as [`use_object`](Self::use_object) does, and says
    /// what a read that fetches it wants of the parts that arrive
    /// meanwhile: left in the cache, or stored only until the read ends.
    /// The device records nothing for it until a part arrives, so that a
    /// read that fetches nothing writes nothing.
    pub(crate) fn want_object(&self, space: EventId, locator: &Locator, want: Want) -> InUse {
        self.use_as(space, locator, Use::Read(want))
    }

    /// Uses an object while parts a transfer brought are written outside
    /// the device's lock: taken under the lock that found the device means
    /// to hold them, and dropped under the one that notes them. The device
    /// drops nothing of the object meanwhile, and an application that
    /// asks to drop it waits for the write to end
    /// ([`drop_local_object`](Self::drop_local_object)).
    pub(crate) fn write_object(&self, space: EventId, locator: &Locator) -> InUse {
        self.use_as(space, locator, Use::Write)
    }

    fn use_as(&self, space: EventId, locator: &Locator, kind: Use) -> InUse {
        let key = (space, object_id(locator));
        *self.uses().count().entry(key).or_default().of(kind) += 1;
        InUse {
            uses: self.uses().clone(),
            key,
            kind,
        }
    }

    /// What the reads that use an object want of the parts that arrive for
    /// it: the cache, if any of them does; else to store nothing after;
    /// `None` when no read fetches it.
    pub(crate) fn wanted(&self, key: &Key) -> Option<Want> {
        let count = self.uses().count();
        let using = count.get(key)?;
        if using.cache > 0 {
            Some(Want::Cache)
        } else if using.pass > 0 {
            Some(Want::Pass)
        } else {
            None
        }
    }

    /// An object's stored length, by the header the device holds of it or
    /// the one a part carries.
    fn stored_total(
        state: &State,
        space: &EventId,
        locator: &Locator,
        header: Option<&[u8]>,
    ) -> Option<u64> {
        state
            .replicas
            .get(space)
            .and_then(|replica| replica.object_header(locator))
            .or(header)
            .and_then(crate::replica::stored_length)
    }

    /// Whether a read or a write of parts uses an object, or a request
    /// for its chunks is still wanted ([`Engine::fetch_chunks`]).
    fn in_use(&self, space: &EventId, id: &[u8; 32]) -> bool {
        self.uses().count().contains_key(&(*space, *id)) || self.fetched(space, id)
    }

    /// Whether a request for an object's chunks is still wanted.
    fn fetched(&self, space: &EventId, id: &[u8; 32]) -> bool {
        self.fetches()
            .of(space)
            .iter()
            .any(|request| request.locator[..32] == id[..])
    }

    /// Of an object in use, one that only writes of parts use
    /// ([`write_object`](Self::write_object)): the receiver changes when
    /// one of them ends. `None` while a read or a fetch uses it, or
    /// nothing does.
    fn only_written(&self, space: &EventId, id: &[u8; 32]) -> Option<watch::Receiver<u64>> {
        let count = self.uses().count();
        let using = count.get(&(*space, *id))?;
        if using.write == 0 || using.reads() > 0 || self.fetched(space, id) {
            return None;
        }
        Some(self.uses().written.subscribe())
    }

    /// Why the device does not drop an object by itself, if it does not
    /// (at-rest.md, "Retention", what is never dropped): it is Frasil's
    /// own; a unit this device signed names it and is not durable yet; a
    /// read or a fetch is using it; or it is kept, by a record of state 1
    /// or 3 or for want of any record. `None` for a cached object none of
    /// these holds for, which is the only kind eviction takes.
    pub(crate) fn must_stay(
        &self,
        state: &mut State,
        space: &EventId,
        locator: &Locator,
    ) -> Option<Stays> {
        Self::refresh_staying(state, space);
        self.stays(state, space, &object_id(locator))
    }

    /// Brings what must stay in a space up to date with its log and its
    /// outbox: once before any number of [`stays`](Self::stays).
    fn refresh_staying(state: &mut State, space: &EventId) {
        state
            .retained
            .refresh(space, state.replicas.get(space), state.outboxes.get(space));
    }

    /// [`must_stay`](Self::must_stay), by what the space's log and outbox
    /// said when [`refresh_staying`](Self::refresh_staying) last read
    /// them. A space never read keeps everything.
    fn stays(&self, state: &State, space: &EventId, id: &[u8; 32]) -> Option<Stays> {
        let Some(staying) = state.retained.staying.get(space) else {
            return Some(Stays::Own);
        };
        let beside = state
            .replicas
            .get(space)
            .is_some_and(|replica| any_own_beside_log(replica, |locator| locator[..32] == id[..]));
        if beside || staying.own.contains(id) {
            return Some(Stays::Own);
        }
        if staying.pending.contains(id) {
            return Some(Stays::Pending);
        }
        if self.in_use(space, id) {
            return Some(Stays::InUse);
        }
        match state.retained.get(&(*space, *id)) {
            Some(Retention::Cached { .. }) if !self.keeps_all_blobs() => None,
            _ => Some(Stays::Kept),
        }
    }

    /// Whether a space has an always-on peer, as far as this device knows:
    /// one acknowledged its events since the device opened, one grants it
    /// the space on a connection now, or the device keeps a peer of the
    /// space at rest. It decides only whether the application may drop an
    /// object no peer holds yet, never whether the device may. An unhosted
    /// space never has one, whatever peers the device kept for it
    /// (ext-unhosted-spaces.md, "Retention").
    async fn has_peer(&self, state: &mut State, space: &EventId) -> bool {
        if state
            .replicas
            .get(space)
            .is_some_and(crate::replica::Replica::is_unhosted)
        {
            return false;
        }
        if state.peered.contains(space) {
            return true;
        }
        #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
        if self
            .syncing()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(of, _)| of == space)
        {
            return true;
        }
        // The `peers` record: the space's peers and its library's home
        // peer (at-rest.md, "Tables").
        matches!(
            state.vault.get(&space.0, Table::Peers, &[]).await,
            Ok(Some(TableValue::Peers(peers))) if !peers.hints.is_empty() || peers.home.is_some()
        )
    }

    /// Whether the device means to hold an object that another party
    /// sends a part of, so that the part is stored, and under which
    /// retention (at-rest.md, "Retention", recording). It does when the
    /// object has a record; when the device holds chunks of it, which with
    /// no record are kept; when the device keeps every blob, or the
    /// application holds the space's objects; when a read fetches it, or a
    /// request for its chunks is still wanted ([`Engine::fetch_chunks`]),
    /// for which a record of state 2 is committed here, before the part:
    /// with no record the part would be kept, and the device would fetch
    /// the rest of the object by itself; when the application asked for
    /// the object; or when it is not an object the device fetches only
    /// when it is read, so that the device fetches it by itself, as it
    /// does Frasil's own. A request for chunks of an object that no unit
    /// the device holds names yet is recorded as one for a blob's: with a
    /// record, an object that proves Frasil's own is fetched and stays
    /// all the same. An object the device dropped, or meant to fetch for
    /// a read that gave up, is none of these.
    ///
    /// A cached object is held beside the cache, where its bytes count
    /// against no budget, while only reads that are to store nothing fetch
    /// it, or when it is larger than the whole budget (at-rest.md,
    /// "Retention", when).
    ///
    /// `stores` says the part was asked for the store. One that was not,
    /// asked for a reader that stores nothing, joins an object the device
    /// holds part of or has a record of, and begins no cached object: no
    /// record is committed for it, whatever other reads use the object.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn admit(
        &self,
        state: &mut State,
        space: EventId,
        locator: &Locator,
        header: Option<&[u8]>,
        stores: bool,
    ) -> Result<bool> {
        let key = (space, object_id(locator));
        // What arrives for readers that store nothing, and for nothing
        // else, is theirs: no record, and no part in the store.
        if self.passes(state, &space, locator) {
            return Ok(false);
        }
        if self.keeps_all_blobs() || self.is_held_space(state, &space) {
            return Ok(true);
        }
        let want = self.wanted(&key);
        let large = Self::stored_total(state, &space, locator, header)
            .is_some_and(|total| total > self.blob_cache());
        if let Some(entry) = state.retained.entries.get(&key).copied() {
            if matches!(entry.retention, Retention::Cached { .. }) {
                // A read that leaves it in the cache takes it from those
                // that would not.
                let beside = large || (entry.passing && want != Some(Want::Cache));
                state.retained.set_passing(&key, beside);
            }
            return Ok(true);
        }
        let Some(replica) = state.replicas.get(&space) else {
            return Ok(true);
        };
        let holds = replica
            .object_locators(&key.1)
            .iter()
            .any(|locator| replica.holds_chunks(locator));
        if holds {
            return Ok(true);
        }
        if let Some(want) = want.filter(|_| stores) {
            let read = self.read_now(state);
            self.record(state, space, key.1, Retention::Cached { read })
                .await?;
            state
                .retained
                .set_passing(&key, large || want == Want::Pass);
            return Ok(true);
        }
        if state.held.asked_for(&space, locator) {
            return Ok(true);
        }
        let requested = self.fetches().stores(&space, locator);
        if !crate::objects::fetched_on_read(replica, locator)
            && (!requested || crate::objects::fetched_by_itself(replica, locator))
        {
            return Ok(true);
        }
        // A request for chunks asks for those chunks, not to keep the
        // object: what it brings is the cache's, as a read's is, and so
        // is what it brings of an object no unit the device holds names
        // yet, which may be a blob's.
        let requested = requested && stores;
        if requested {
            let read = self.read_now(state);
            self.record(state, space, key.1, Retention::Cached { read })
                .await?;
            state.retained.set_passing(&key, large);
        }
        Ok(requested)
    }

    /// Drops what the device stores of a cached object it holds beside
    /// the cache, with its record, for a reader that found the object
    /// larger than the whole budget and reads the rest of it through its
    /// own memory. Nothing is dropped while a read still means its parts
    /// for the cache, while anything but that reader uses the object or
    /// asks for chunks of it for the store, or where the object is one
    /// the device does not drop by itself for another reason than its
    /// use: what an open reader reads from the store is not removed under
    /// it, and goes once the last of them ends ([`evict_in`](Self::evict_in)).
    /// `own` is how many uses of the object the reader holds itself.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn let_go_beside(
        &self,
        space: EventId,
        locator: &Locator,
        own: usize,
    ) -> Result<()> {
        let mut state = self.lock().await;
        let key = (space, object_id(locator));
        let beside = state.retained.entries.get(&key).is_some_and(|entry| {
            entry.passing && matches!(entry.retention, Retention::Cached { .. })
        });
        if !beside || self.keeps_all_blobs() || self.wanted(&key) == Some(Want::Cache) {
            return Ok(());
        }
        let used = self
            .uses()
            .count()
            .get(&key)
            .map_or(0, |using| using.reads() + using.write);
        if used > own || self.fetches().stores(&space, locator) {
            return Ok(());
        }
        Self::refresh_staying(&mut state, &space);
        self.drop_stored(&mut state, space, &key.1, true, Dropping::LetGo)
            .await
            .map(drop)
    }

    /// Whether the space's objects have no retention on this device: the
    /// application holds them as files (at-rest.md, "Held objects").
    fn is_held_space(&self, state: &State, space: &EventId) -> bool {
        self.provider_of(state, space).is_some()
    }

    /// The last read to record for a read made now: the timeline's `T`,
    /// rounded down.
    fn read_now(&self, state: &mut State) -> u64 {
        let now = self.timeline_now(state);
        now - now % RETENTION_READ_STEP
    }

    /// Puts an object's retention in the state and, for a log the store
    /// keeps, in a record committed at once.
    async fn record(
        &self,
        state: &mut State,
        space: EventId,
        id: [u8; 32],
        retention: Retention,
    ) -> Result<()> {
        let mut batch = Batch::default();
        if state.vault.has_log(&space.0) {
            state.vault.put(
                &mut batch,
                &space.0,
                Table::Retention,
                &id,
                &TableValue::Retention(retention),
            )?;
        }
        state.vault.commit(batch).await?;
        let bytes = state
            .replicas
            .get(&space)
            .map_or(0, |replica| replica.object_bytes_stored(&id));
        state.retained.set((space, id), retention, bytes);
        Ok(())
    }

    /// Says how the device retains a blob's object, and commits its record
    /// at once (at-rest.md, "Retention", recording): kept with `keep`,
    /// cached otherwise. A read that fetches an object into the cache says
    /// so with [`want_object`](Self::want_object) instead, which records
    /// nothing until a part arrives. An object the device holds
    /// parts of with no record is kept already and stays so; a cached one
    /// becomes kept with `keep`, and a kept one never becomes cached. An
    /// object this device put stays put, and its record notes with `keep`
    /// that the application asked for it: it is kept once a peer holds it.
    /// In a space whose objects the application holds, nothing is
    /// recorded.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`]; [`Error::NotAllowed`] to keep an object of
    /// a space kept in memory alone (ext-guests.md, "Nothing at rest");
    /// the store's.
    pub(crate) async fn retain(&self, space: EventId, locator: &Locator, keep: bool) -> Result<()> {
        let mut state = self.lock().await;
        self.refresh_held(&mut state);
        if keep && state.vault.is_memory_only(&space.0) {
            return Err(Error::NotAllowed(
                "the space's grant asked for nothing at rest",
            ));
        }
        if self.is_held_space(&state, &space) {
            return Ok(());
        }
        let id = object_id(locator);
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let holds = replica.knows_object_id(&id);
        let retention = match (state.retained.get(&(space, id)), keep) {
            // A read that leaves the object in the cache takes it from a
            // read that fetched it to store nothing, unless it is larger
            // than the whole budget.
            (Some(Retention::Cached { .. }), false) => {
                let large = Self::stored_total(&state, &space, locator, None)
                    .is_some_and(|total| total > self.blob_cache());
                let beside = state
                    .retained
                    .entries
                    .get(&(space, id))
                    .is_some_and(|entry| entry.passing);
                state.retained.set_passing(&(space, id), large);
                // Taken into the cache: its bytes count from now on, and
                // other objects make room for them. The read that asks
                // uses it, so it is not the one to go.
                if beside && !large {
                    self.evict_in(&mut state, 0, &BTreeSet::new()).await?;
                }
                return Ok(());
            }
            (Some(Retention::Kept), _)
            | (Some(Retention::Put { .. }), false)
            | (Some(Retention::Put { keep: true }), true) => return Ok(()),
            // That this device put it stands until a peer holds it,
            // whatever the application asks.
            (Some(Retention::Put { keep: false }), true) => Retention::Put { keep: true },
            (_, true) => Retention::Kept,
            // Parts with no record: kept.
            (None, false) if holds || self.keeps_all_blobs() => return Ok(()),
            (None, false) => Retention::Cached {
                read: self.read_now(&mut state),
            },
        };
        self.record(&mut state, space, id, retention).await
    }

    /// Notes, before the device stores parts of objects it sealed itself,
    /// which of them it holds nothing of and has no record for: the put
    /// that names such an object is its first
    /// ([`retain_put`](Self::retain_put)).
    pub(crate) fn note_sealed<'a>(
        state: &mut State,
        space: EventId,
        locators: impl IntoIterator<Item = &'a Locator>,
    ) {
        let Some(replica) = state.replicas.get(&space) else {
            return;
        };
        for locator in locators {
            let key = (space, object_id(locator));
            if state.retained.get(&key).is_none() && replica.object_bytes_stored(&key.1) == 0 {
                state.retained.sealed.insert(key);
            }
        }
    }

    /// [`note_sealed`](Self::note_sealed), for parts stored without the
    /// device's lock.
    pub(crate) async fn mark_sealed<'a>(
        &self,
        space: EventId,
        locators: impl IntoIterator<Item = &'a Locator>,
    ) {
        let mut state = self.lock().await;
        Self::note_sealed(&mut state, space, locators);
    }

    /// Records that this device put an object, which a unit just written
    /// here names: it stays until an always-on peer holds it (at-rest.md,
    /// "Retention", what is never dropped), whatever makes the unit
    /// durable. An object that was kept before, by a record of state 1 or
    /// by parts with no record, stays kept once a peer holds it: its
    /// record of state 3 says so (at-rest.md, "Retention", recording). A
    /// cached one is no longer the cache's until then. A record of state
    /// 3 stays as it is.
    pub(crate) async fn retain_put(
        &self,
        state: &mut State,
        space: EventId,
        locator: &Locator,
    ) -> Result<()> {
        let key = (space, object_id(locator));
        // Whether the device held nothing of it before it sealed it.
        let first = state.retained.sealed.remove(&key);
        if self.is_held_space(state, &space) {
            return Ok(());
        }
        let stored = state
            .replicas
            .get(&space)
            .is_some_and(|replica| replica.holds_chunks(locator) && !replica.is_held(locator));
        let put = match state.retained.get(&key) {
            Some(Retention::Put { .. }) => return Ok(()),
            _ if !stored => return Ok(()),
            Some(Retention::Kept) => Retention::Put { keep: true },
            Some(Retention::Cached { .. }) => Retention::Put { keep: false },
            // Parts with no record are kept, unless this put stored them.
            None => Retention::Put { keep: !first },
        };
        self.record(state, space, key.1, put).await
    }

    /// The objects of a space whose record says this device put them.
    fn put_ids(state: &State, space: &EventId) -> BTreeSet<[u8; 32]> {
        state
            .retained
            .puts
            .range((*space, [0; 32])..)
            .take_while(|((of, _), _)| of == space)
            .map(|((_, id), _)| *id)
            .collect()
    }

    /// Whether the heads the always-on peer `by` last acknowledged have in
    /// their past a unit that names `locator` and stands ([`naming`]): the
    /// object is then referenced at that peer while it holds it, and is
    /// not collected there as an orphan (peers.md, "Objects").
    fn acknowledged_naming(
        state: &State,
        space: &EventId,
        by: &crate::outbox::Acknowledger,
        locator: &Locator,
    ) -> bool {
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        let Some(log) = replica.log() else {
            return false;
        };
        let acknowledged = state
            .outboxes
            .get(space)
            .map(|outbox| outbox.acknowledged_past(log, by))
            .unwrap_or_default();
        if acknowledged.is_empty() {
            return false;
        }
        let id = object_id(locator);
        naming(replica, &BTreeSet::from([id]))
            .standing
            .get(&id)
            .is_some_and(|units| {
                units
                    .iter()
                    .any(|(unit, named)| named == locator && acknowledged.contains(unit))
            })
    }

    /// Notes that the device asks the always-on peer `by` now whether it
    /// holds an object, by the upload a writer makes (units.md, "What a
    /// writer does", item 7) or a request for one of its chunks. Whether
    /// the question is put after that peer acknowledged a unit that names
    /// the object and stands: only then does its answer release an object
    /// this device put ([`object_at_peer`](Self::object_at_peer)). `false`
    /// for an object whose record does not say that this device put it.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn put_asking(
        &self,
        space: EventId,
        by: crate::outbox::Acknowledger,
        locator: &Locator,
    ) -> bool {
        let mut state = self.lock().await;
        let key = (space, object_id(locator));
        if !matches!(state.retained.get(&key), Some(Retention::Put { .. })) {
            return false;
        }
        let after = Self::acknowledged_naming(&state, &space, &by, locator);
        let at = self.timeline_now(&mut state);
        state
            .retained
            .puts
            .entry(key)
            .or_default()
            .asked
            .insert(by, Asked { at, after });
        after
    }

    /// Notes that the always-on peer `by` refused an object this device
    /// put: it is not offered to that peer again before its next
    /// connection ([`puts_to_offer`](Self::puts_to_offer)).
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn put_refused(
        &self,
        space: EventId,
        by: crate::outbox::Acknowledger,
        locator: &Locator,
    ) {
        let mut state = self.lock().await;
        if let Some(facts) = state.retained.puts.get_mut(&(space, object_id(locator))) {
            facts.refused.insert(by);
        }
    }

    /// Takes the answer of the always-on peer `by` that it holds an object
    /// whole. `after` says that the question was put after that peer
    /// acknowledged a unit that names the object
    /// ([`put_asking`](Self::put_asking)), and that the answer is to that
    /// question and no earlier one. An object this device put is then
    /// released, if such a unit still stands in the past of the heads
    /// that peer last acknowledged: the peer stores a unit that refers to
    /// the object and holds its bytes, so the object is referenced there
    /// and this device no longer holds the only copy (at-rest.md,
    /// "Retention", an object the device put). Any other answer releases
    /// nothing: a peer that holds an object no unit names collects it,
    /// and may do so before the unit arrives.
    ///
    /// # Errors
    ///
    /// The store's.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn object_at_peer(
        &self,
        space: EventId,
        by: crate::outbox::Acknowledger,
        locator: &Locator,
        after: bool,
    ) -> Result<()> {
        let mut state = self.lock().await;
        let id = object_id(locator);
        if !after
            || !matches!(
                state.retained.get(&(space, id)),
                Some(Retention::Put { .. })
            )
            || !Self::acknowledged_naming(&state, &space, &by, locator)
        {
            return Ok(());
        }
        self.release_put(&mut state, space, id).await
    }

    /// Makes an object this device put kept, where the application asked
    /// to keep it, and cached otherwise; a cached one is then counted
    /// against the budget, and the device drops what no longer fits
    /// (at-rest.md, "Retention", when).
    async fn release_put(&self, state: &mut State, space: EventId, id: [u8; 32]) -> Result<()> {
        let retention = match state.retained.get(&(space, id)) {
            Some(Retention::Put { keep: true }) => Retention::Kept,
            Some(Retention::Put { keep: false }) => Retention::Cached {
                read: self.read_now(state),
            },
            _ => return Ok(()),
        };
        self.record(state, space, id, retention).await?;
        if retention == Retention::Kept {
            return Ok(());
        }
        self.evict_in(state, 0, &BTreeSet::new()).await
    }

    /// Makes each object of a space put no longer that no unit of the
    /// device's log names any more: one whose units a snapshot the replica
    /// uses replaced without listing it, so that no entry names it. No
    /// peer keeps such an object, since none holds a unit that references
    /// it, so the device would wait for good; and no reader reaches it
    /// through this device's log. It becomes kept where the application
    /// asked to keep it, and cached otherwise. An object that a unit in
    /// doubt names stays put ([`naming`]), and so does every object of a
    /// partial replica, whose log does not hold every unit.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn settle_unnamed(&self, state: &mut State, space: EventId) -> Result<()> {
        let ids = Self::put_ids(state, &space);
        if ids.is_empty() {
            return Ok(());
        }
        let Some(replica) = state.replicas.get(&space) else {
            return Ok(());
        };
        if replica.log().is_none() || replica.held_streams().is_some() {
            return Ok(());
        }
        let naming = naming(replica, &ids);
        for id in ids {
            if !naming.standing.contains_key(&id) && !naming.doubtful.contains(&id) {
                self.release_put(state, space, id).await?;
            }
        }
        Ok(())
    }

    /// The objects of a space to ask the always-on peer `by` for now
    /// (at-rest.md, "Retention", an object the device put): those this
    /// device put and holds whole, whose record still says so, that no
    /// unit of the outbox names, and that `by` did not refuse on this
    /// connection. A unit of the outbox is sent behind the upload of its
    /// objects, so its objects need no other. Of these:
    ///
    /// - with `connected`, the connection was just granted the space, and
    ///   every one is asked for;
    /// - one that `by` has acknowledged a unit of since it was last asked
    ///   is asked for at once, since the answer to that question is the
    ///   one that releases it;
    /// - any other is asked for once in [`PUT_OFFER`], so that upkeep
    ///   brings the object to a peer that lost it or never took it.
    ///
    /// The caller notes each question it then puts
    /// ([`put_asking`](Self::put_asking)). Objects that no unit names any
    /// more are settled first ([`settle_unnamed`](Self::settle_unnamed)).
    ///
    /// # Errors
    ///
    /// The store's.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn puts_to_offer(
        &self,
        space: EventId,
        by: crate::outbox::Acknowledger,
        connected: bool,
    ) -> Result<Vec<Locator>> {
        let mut state = self.lock().await;
        self.settle_unnamed(&mut state, space).await?;
        let ids = Self::put_ids(&state, &space);
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let now = self.timeline_now(&mut state);
        Self::refresh_staying(&mut state, &space);
        let State {
            retained,
            replicas,
            outboxes,
            ..
        } = &mut *state;
        let Some(replica) = replicas.get(&space) else {
            return Ok(Vec::new());
        };
        let Some(log) = replica.log() else {
            return Ok(Vec::new());
        };
        let pending = retained
            .staying
            .get(&space)
            .map(|staying| staying.pending.clone())
            .unwrap_or_default();
        let acknowledged = outboxes
            .get(&space)
            .map(|outbox| outbox.acknowledged_past(log, &by))
            .unwrap_or_default();
        let naming = naming(replica, &ids);
        let mut offer = Vec::new();
        for id in ids {
            let Some(facts) = retained.puts.get_mut(&(space, id)) else {
                continue;
            };
            if connected {
                facts.refused.remove(&by);
                facts.asked.remove(&by);
            }
            if pending.contains(&id) || facts.refused.contains(&by) {
                continue;
            }
            let asked = facts.asked.get(&by).copied();
            // By the locator a unit names it by, which is what the peer
            // stores it under.
            let whole = naming.locators.get(&id).and_then(|locators| {
                locators
                    .iter()
                    .find(|locator| replica.holds_object(locator) && !replica.is_held(locator))
            });
            let Some(locator) = whole else {
                continue;
            };
            let after = naming.standing.get(&id).is_some_and(|units| {
                units
                    .iter()
                    .any(|(unit, named)| named == locator && acknowledged.contains(unit))
            });
            let due = asked.is_none_or(|asked| {
                (after && !asked.after) || now.saturating_sub(asked.at) > PUT_OFFER
            });
            if due {
                offer.push(*locator);
            }
        }
        Ok(offer)
    }

    /// Notes that a cached object was read: it is the last the device
    /// drops. Its record is put again when its last read, rounded down,
    /// changed.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn touch(&self, space: EventId, locator: &Locator) -> Result<()> {
        let mut state = self.lock().await;
        let id = object_id(locator);
        let Some(Retention::Cached { read }) = state.retained.get(&(space, id)) else {
            return Ok(());
        };
        let now = self.read_now(&mut state);
        if now == read {
            // Its place among the reads alone.
            let bytes = state
                .retained
                .entries
                .get(&(space, id))
                .map_or(0, |entry| entry.bytes);
            state
                .retained
                .set((space, id), Retention::Cached { read }, bytes);
            return Ok(());
        }
        self.record(&mut state, space, id, Retention::Cached { read: now })
            .await
    }

    /// Notes the stored bytes the device now holds of objects, after parts
    /// of them were kept.
    pub(crate) fn resize_retained(state: &mut State, space: EventId, locators: &[Locator]) {
        let Some(replica) = state.replicas.get(&space) else {
            return;
        };
        for locator in locators {
            let id = object_id(locator);
            if state.retained.get(&(space, id)).is_some() {
                let bytes = replica.object_bytes_stored(&id);
                state.retained.resize(&(space, id), bytes);
            }
        }
    }

    /// Whether the device may drop what it stores of an object, for this
    /// reason ([`Dropping`]): the one guard every drop passes. It goes by
    /// what the space's log and outbox said when they were last read
    /// ([`must_stay`](Self::must_stay) reads them).
    pub(crate) fn may_drop(
        &self,
        state: &State,
        space: &EventId,
        id: &[u8; 32],
        why: Dropping,
    ) -> bool {
        match why {
            Dropping::Evicted => self.stays(state, space, id).is_none(),
            Dropping::LetGo => !matches!(
                self.stays(state, space, id),
                Some(Stays::Own | Stays::Pending | Stays::Kept)
            ),
            Dropping::Asked => !matches!(
                self.stays(state, space, id),
                Some(Stays::Own | Stays::InUse)
            ),
            Dropping::Doubted => !state.replicas.get(space).is_some_and(|replica| {
                replica
                    .object_locators(id)
                    .iter()
                    .any(|locator| replica.holds_object(locator) && replica.is_checked(locator))
            }),
        }
    }

    /// Forgets what the device holds of an object, under every locator it
    /// knows it by, and deletes its parts' records, the header with the
    /// chunks, in one commit; with `record`, its `retention` record too,
    /// so that the device no longer means to hold it. What the device
    /// found out about the stored bytes goes with them. Nothing is done
    /// where the device may not drop the object for this reason
    /// ([`may_drop`](Self::may_drop)). Whether it dropped anything of it,
    /// or a record.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn drop_stored(
        &self,
        state: &mut State,
        space: EventId,
        id: &[u8; 32],
        record: bool,
        why: Dropping,
    ) -> Result<bool> {
        if !self.may_drop(state, &space, id, why) {
            return Ok(false);
        }
        let Some(replica) = state.replicas.get(&space) else {
            return Ok(false);
        };
        let locators = replica.object_locators(id);
        let whole: Vec<Locator> = locators
            .iter()
            .filter(|locator| replica.holds_object(locator))
            .copied()
            .collect();
        let mut stored = None;
        for locator in &locators {
            if let Some(indices) = replica.object_stored(locator) {
                stored.get_or_insert_with(BTreeSet::new).extend(indices);
            }
        }
        let recorded = state.retained.get(&(space, *id)).is_some();
        if stored.is_none() && !(record && recorded) {
            return Ok(false);
        }
        let mut by_id = [0; 64];
        by_id[..32].copy_from_slice(id);
        let mut batch = Batch::default();
        if let Some(stored) = &stored {
            crate::objects::delete_object_records(&state.vault, &mut batch, &space, &by_id, stored);
        }
        if record {
            state
                .vault
                .delete(&mut batch, &space.0, Table::Retention, id);
        }
        // The store first: a commit that fails leaves the device holding
        // the object, in memory as at rest.
        state.vault.commit(batch).await?;
        if let Some(replica) = state.replicas.get_mut(&space) {
            for locator in &locators {
                replica.forget_object(locator);
            }
        }
        if record {
            state.retained.remove(&(space, *id));
            state.retained.sealed.remove(&(space, *id));
        } else {
            state.retained.resize(&(space, *id), 0);
        }
        self.forget_checks(&space, id);
        for locator in whole {
            self.dropped(space, locator);
        }
        Ok(true)
    }

    /// Drops what no read uses any more of the objects held beside the
    /// cache, and the cached records left with no part; then drops cached
    /// objects, first any larger than the whole budget, then the one read
    /// longest ago first, until the cached bytes and `incoming` more fit
    /// the budget, or nothing more may go (at-rest.md, "Retention", when):
    /// never an object that [`must_stay`](Self::must_stay), nor one of
    /// `writing`, the objects the incoming bytes are parts of.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn evict_in(
        &self,
        state: &mut State,
        incoming: u64,
        writing: &BTreeSet<[u8; 32]>,
    ) -> Result<()> {
        if self.keeps_all_blobs() {
            return Ok(());
        }
        let budget = self.blob_cache();
        // What must stay is brought up to date once for each space in a
        // pass; a drop changes neither a log nor an outbox.
        let mut read: BTreeSet<EventId> = BTreeSet::new();
        // The objects each space holds by itself, read when first needed.
        let mut itself: BTreeMap<EventId, BTreeSet<[u8; 32]>> = BTreeMap::new();
        let settle: Vec<Key> = state.retained.settle.iter().copied().collect();
        for (space, id) in settle {
            let Some(entry) = state.retained.entries.get(&(space, id)).copied() else {
                state.retained.settle.remove(&(space, id));
                continue;
            };
            if writing.contains(&id) {
                continue;
            }
            if read.insert(space) {
                Self::refresh_staying(state, &space);
            }
            if entry.bytes > 0 && Self::held_by_itself(state, &mut itself, &space, &id) {
                self.unrecord(state, space, id).await?;
                continue;
            }
            // One a read still uses is looked at again when a read ends.
            if self.stays(state, &space, &id).is_some() {
                continue;
            }
            if entry.passing || entry.bytes == 0 {
                self.drop_stored(state, space, &id, true, Dropping::Evicted)
                    .await?;
            } else {
                state.retained.settle.remove(&(space, id));
            }
        }
        let over = |state: &State| state.retained.cached.saturating_add(incoming) > budget;
        if !over(state) {
            return Ok(());
        }
        // An object that cannot fit goes before any that can.
        let oldest = state.retained.oldest_first();
        let (large, fitting): (Vec<Key>, Vec<Key>) = oldest.into_iter().partition(|key| {
            state
                .retained
                .entries
                .get(key)
                .is_some_and(|entry| entry.bytes > budget)
        });
        for (space, id) in large.into_iter().chain(fitting) {
            if !over(state) {
                break;
            }
            if writing.contains(&id) {
                continue;
            }
            if read.insert(space) {
                Self::refresh_staying(state, &space);
            }
            if Self::held_by_itself(state, &mut itself, &space, &id) {
                self.unrecord(state, space, id).await?;
                continue;
            }
            if self.stays(state, &space, &id).is_some() {
                continue;
            }
            self.drop_stored(state, space, &id, true, Dropping::Evicted)
                .await?;
        }
        Ok(())
    }

    /// Whether an object is one the device holds by itself, as a unit its
    /// log holds shows: Frasil's own, or an object that a unit names and
    /// no blob stream's entry does, which the device fetches without
    /// being asked. Such an object has no `retention` record (at-rest.md,
    /// "Retention"). `itself` keeps, for an eviction pass, what each
    /// space's log says.
    fn held_by_itself(
        state: &State,
        itself: &mut BTreeMap<EventId, BTreeSet<[u8; 32]>>,
        space: &EventId,
        id: &[u8; 32],
    ) -> bool {
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        let own = state
            .retained
            .staying
            .get(space)
            .is_some_and(|staying| staying.own.contains(id))
            || any_own_beside_log(replica, |locator| locator[..32] == id[..]);
        own || itself
            .entry(*space)
            .or_insert_with(|| crate::objects::fetched_by_itself_ids(replica))
            .contains(id)
    }

    /// Deletes the cached record of an object the device holds by itself
    /// ([`held_by_itself`](Self::held_by_itself)), and no longer counts
    /// its bytes in the cache. A request for chunks of an object that no
    /// unit the device held named yet left such a record
    /// ([`admit`](Self::admit)); with none, the object is held as the
    /// device holds its own, and fetched by the device where it is not
    /// whole.
    async fn unrecord(&self, state: &mut State, space: EventId, id: [u8; 32]) -> Result<()> {
        let mut batch = Batch::default();
        state
            .vault
            .delete(&mut batch, &space.0, Table::Retention, &id);
        state.vault.commit(batch).await?;
        state.retained.remove(&(space, id));
        Ok(())
    }

    /// Deletes the cached record of an object the device holds no byte
    /// of: the one [`admit`](Self::admit) made for a part whose request
    /// ended before the part was stored. No part is dropped by it.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn unrecord_empty(
        &self,
        state: &mut State,
        space: EventId,
        id: [u8; 32],
    ) -> Result<()> {
        let empty = state
            .retained
            .entries
            .get(&(space, id))
            .is_some_and(|entry| {
                entry.bytes == 0 && matches!(entry.retention, Retention::Cached { .. })
            });
        let holds = state.replicas.get(&space).is_some_and(|replica| {
            replica
                .object_locators(&id)
                .iter()
                .any(|locator| replica.holds_chunks(locator))
        });
        if empty && !holds {
            self.unrecord(state, space, id).await?;
        }
        Ok(())
    }

    /// Drops cached objects, as [`evict_in`](Self::evict_in) does, until
    /// as many stored bytes went as `parts` take, for a store that had no
    /// room for them though the cache was within its budget: the medium
    /// holds less than the budget names. Never an object the parts are
    /// of. Whether anything went.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn make_room(
        &self,
        space: EventId,
        parts: &[&crate::snapshots::ObjectPart],
    ) -> Result<bool> {
        let need: usize = parts
            .iter()
            .map(|part| {
                part.chunk
                    .len()
                    .saturating_add(part.header.as_ref().map_or(0, Vec::len))
            })
            .sum();
        let writing: BTreeSet<[u8; 32]> =
            parts.iter().map(|part| object_id(&part.locator)).collect();
        let mut state = self.lock().await;
        if !state.replicas.contains_key(&space) {
            return Ok(false);
        }
        let before = state.retained.cached;
        // As if the budget ended where the cache stands now.
        let incoming = self
            .blob_cache()
            .saturating_sub(before)
            .saturating_add(need as u64);
        self.evict_in(&mut state, incoming, &writing).await?;
        Ok(state.retained.cached < before)
    }

    /// [`evict_in`](Self::evict_in) with nothing more to come: at upkeep,
    /// and once a read ends.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn evict(&self) -> Result<()> {
        let mut state = self.lock().await;
        self.evict_in(&mut state, 0, &BTreeSet::new()).await
    }

    /// Drops what this device holds of a blob's object, kept or cached, so
    /// that it is absent: the device no longer means to hold it, and
    /// fetches it when it is read. Dropping an object the device holds
    /// nothing of changes nothing. A blob the application holds as a file
    /// is released ([`Engine::release_held`]). Parts a transfer brought
    /// that are still being written, when no read or fetch uses the object
    /// any more, are written first: the drop waits for them.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] while the object must stay: it is Frasil's
    /// own, a read or a fetch is using it, this device put it in a space
    /// with an always-on peer and no peer is known to hold it yet, or the
    /// device keeps every blob ([`Engine::keep_all_blobs`]) and would
    /// fetch it again at once; the store's and the provider's.
    pub async fn drop_local_object(&self, space: EventId, locator: &Locator) -> Result<()> {
        // The refusals that waiting would not change come first. Then a
        // write of parts a fetch brought, with no read or fetch that uses
        // the object any more, as when a reader went part way through:
        // it ends once the replica notes them, and the drop waits for it.
        let mut state = loop {
            let mut state = self.lock().await;
            self.refresh_held(&mut state);
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            let held = replica.is_held(locator);
            let written = self.only_written(&space, &object_id(locator));
            if !held {
                if self.keeps_all_blobs() {
                    return Err(Error::NotAllowed(
                        "this device keeps every blob, and would fetch it again",
                    ));
                }
                match self.must_stay(&mut state, &space, locator) {
                    Some(Stays::Own) => {
                        return Err(Error::NotAllowed(
                            "the object is Frasil's own, and the device cannot run without it",
                        ));
                    }
                    Some(Stays::InUse) if written.is_none() => {
                        return Err(Error::NotAllowed("a read or a fetch is using the blob"));
                    }
                    // With no always-on peer the unit may never be durable,
                    // and the application decides.
                    Some(Stays::Pending) => {
                        if self.has_peer(&mut state, &space).await {
                            return Err(Error::NotAllowed(
                                "this device put the blob, and no peer holds it yet",
                            ));
                        }
                    }
                    Some(Stays::InUse | Stays::Kept) | None => {}
                }
            }
            let Some(mut written) = written else {
                if held {
                    drop(state);
                    return self.release_held(&space, locator).await;
                }
                break state;
            };
            drop(state);
            // The sender lives as long as the engine.
            let _ = written.changed().await;
        };
        // An object this device put that no peer is known to hold: the
        // peer of the space is about to take it, unless no unit names the
        // object any more. With no always-on peer no party is bound to,
        // and the application decides.
        self.settle_unnamed(&mut state, space).await?;
        if matches!(
            state.retained.get(&(space, object_id(locator))),
            Some(Retention::Put { .. })
        ) && self.has_peer(&mut state, &space).await
        {
            return Err(Error::NotAllowed(
                "this device put the blob, and no peer holds it yet",
            ));
        }
        self.drop_stored(
            &mut state,
            space,
            &object_id(locator),
            true,
            Dropping::Asked,
        )
        .await
        .map(drop)
    }

    /// How a blob's object stands in a space on this device, and the
    /// stored bytes the device holds of it: for an object the application
    /// holds as a file, kept, with its stored length.
    pub(crate) async fn retention_of(
        &self,
        space: &EventId,
        locator: &Locator,
    ) -> (BlobState, u64) {
        let mut state = self.lock().await;
        self.refresh_held(&mut state);
        let Some(replica) = state.replicas.get(space) else {
            return (BlobState::Absent, 0);
        };
        if replica.is_held(locator) {
            let bytes = replica
                .object_bytes_held(locator)
                .map_or(0, |(held, _)| held);
            return (BlobState::Kept, bytes);
        }
        let id = object_id(locator);
        let bytes = replica.object_bytes_stored(&id);
        let holds = replica
            .object_locators(&id)
            .iter()
            .any(|locator| replica.holds_chunks(locator));
        match state.retained.get(&(*space, id)) {
            Some(Retention::Cached { .. }) if !self.keeps_all_blobs() => {
                if holds {
                    (BlobState::Cached, bytes)
                } else {
                    (BlobState::Absent, 0)
                }
            }
            Some(_) => (BlobState::Kept, if holds { bytes } else { 0 }),
            None if holds => (BlobState::Kept, bytes),
            None => (BlobState::Absent, 0),
        }
    }

    /// Whether the device means to hold an object of a blob stream whole
    /// without being asked again: it has a record of state 1 or 3, or the
    /// device holds chunks of it with no record, which are kept. Such an
    /// object is fetched by the device itself while it is not whole.
    pub(crate) fn keeps_object(state: &State, space: &EventId, locator: &Locator) -> bool {
        match state.retained.get(&(*space, object_id(locator))) {
            Some(Retention::Kept | Retention::Put { .. }) => true,
            Some(Retention::Cached { .. }) => false,
            None => state
                .replicas
                .get(space)
                .is_some_and(|replica| replica.holds_chunks(locator)),
        }
    }

    /// The budget of the blob cache, and the stored bytes of the blobs the
    /// device caches and keeps. Frasil's own objects count in neither, nor
    /// do blobs the application holds as files.
    pub async fn blob_cache_usage(&self) -> BlobCacheUsage {
        let mut state = self.lock().await;
        let spaces: Vec<EventId> = state.replicas.keys().copied().collect();
        let mut kept = 0u64;
        for space in &spaces {
            // What the space's log gained since it was last read, or the
            // whole log where it changed otherwise.
            Self::refresh_staying(&mut state, space);
            let Some(replica) = state.replicas.get(space) else {
                continue;
            };
            for (id, bytes) in replica.stored_object_bytes() {
                let cached = matches!(
                    state.retained.get(&(*space, id)),
                    Some(Retention::Cached { .. })
                ) && !self.keeps_all_blobs();
                if !cached && self.stays(&state, space, &id) != Some(Stays::Own) {
                    kept = kept.saturating_add(bytes);
                }
            }
        }
        BlobCacheUsage {
            budget: self.blob_cache(),
            cached: if self.keeps_all_blobs() {
                0
            } else {
                state.retained.cached.saturating_add(state.retained.beside)
            },
            kept,
        }
    }
}
