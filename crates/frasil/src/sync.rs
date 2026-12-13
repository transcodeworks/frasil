//! Baseline sync (units.md, "Sync"), sans-IO, over one replica.
//!
//! **The exchange.**
//!
//! 1. Each side sends `Heads`. A side that holds every head the other sent
//!    computes exactly what the other lacks, every event it holds outside
//!    the past of those heads, and sends them in `Events`, in canonical
//!    order, space events first (transport.md, "Order on a connection").
//! 2. A side that lacks some of the other's heads asks for them by `Want`
//!    with IDs.
//! 3. Each side places what arrives. An event that stays pending names
//!    parents to ask for by ID.
//! 4. A side asked for an event it does not hold says so in `Missing`.
//! 5. Once it has stored what it received durably, a side sends `Ack`;
//!    toward a member, so does a side whose replica holds every head the
//!    member last sent, as soon as it does and once per set of heads.
//!
//! A [`SyncSession`] is one side of this for one space on one connection.
//! It turns what arrives into [`Action`]s; the device places events, stores
//! them and sends what the session asks.

use crate::fetch::{Asks, CHUNKS_PER_WANT, Expected, Requests, Taker, Want};
use crate::replica::{HeldObject, Replica};
use frasil_adapter::Locator;
use frasil_crypto::device::DeviceId;
use frasil_events::{EventId, Log, kind};
use frasil_transport::roster::Serving;
use frasil_units::decisions::{BaseUse, HeldAs, acknowledges_held};
use frasil_units::limits::{MAX_MESSAGE_BYTES, MAX_MESSAGE_ITEMS};
use frasil_units::messages::{Message, SyncMessage, VectorEntry};
use frasil_units::snapshot::StreamEntry;
use frasil_units::stream::StreamId;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

/// The room a message keeps for its own keys, beside its events.
const MESSAGE_OVERHEAD: usize = 64;

/// The most objects a session keeps as announced by the other side that
/// the replica did not know when they were announced: those that no unit,
/// snapshot or stream snapshot it held named, and of which it held
/// nothing (units.md, "Sync", sources between members). Objects the
/// replica knows are kept whatever their number, which the replica's own
/// size bounds.
pub const MAX_UNKNOWN_ANNOUNCED: usize = 65_536;

/// What the device does for a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send this message.
    Send(SyncMessage),
    /// Place and store these signed events, then call
    /// [`SyncSession::stored`].
    Ingest(Vec<Vec<u8>>),
    /// The other side acknowledged these heads: every event in their past
    /// is durable there (units.md, "Heads, acknowledgements and
    /// durability").
    Acknowledged(Vec<EventId>),
    /// A `Missing` named these IDs: the other side does not hold them,
    /// which may show it lost what it acknowledged, or, for a head
    /// statement's heads, withholding or a junk statement (units.md, 3.13).
    Missing(Vec<EventId>),
    /// `ObjectWant` from a side this one serves: answer each chunk asked
    /// for in its own `ObjectChunks` (units.md, "Sync", objects).
    ServeObject {
        /// The object.
        locator: Locator,
        /// The first chunk asked for.
        first: u64,
        /// How many.
        count: u64,
    },
    /// `ObjectChunks`: a chunk to keep, if the device lacks its object,
    /// then ask for the next ones.
    ObjectChunk(crate::snapshots::ObjectPart),
    /// `ObjectHave`: objects the other side holds, which the device may
    /// ask it for.
    ObjectsHeld(Vec<Locator>),
    /// `ObjectMissing` from a member: it does not hold these objects
    /// whole, and the session no longer counts it as a source of them;
    /// only those it counted it a source of, asked it for, or took a
    /// request for.
    /// The device stops waiting on it for their chunks (units.md, "Sync",
    /// sources between members).
    ObjectsMissing(Vec<Locator>),
    /// `SnapshotWant` from a member this side serves: answer with a space
    /// snapshot and the objects it names, for the streams it named
    /// ([`SyncSession::take_snapshot_wanted`]).
    SnapshotWanted,
    /// `SnapshotOffer`: a space snapshot, which a device waiting for one
    /// uses before it places the space's events.
    SnapshotOffered(Vec<u8>),
    /// A `Missing` named units that carry stubs of events this side asked
    /// for, as pairs `[ID, unit ID]`: the device asks for each carrier and
    /// places against its stubs (units.md, "Sync", step 4), then calls
    /// [`SyncSession::stored`].
    Carried(Vec<(EventId, EventId)>),
    /// A `Path` arrived: a partial replica witnesses its events if it
    /// checks (units.md, "Partial replicas"), then calls
    /// [`SyncSession::stored`].
    Path {
        /// The event the path starts beneath.
        from: EventId,
        /// The event the path reaches.
        to: EventId,
        /// The signed events of the path.
        events: Vec<Vec<u8>>,
    },
}

/// Where a session is with a space snapshot this side asked of the other
/// (units.md, `SnapshotWant`; admission.md, "The newcomer's snapshot").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SnapshotAsk {
    /// This side sent no `SnapshotWant` on the session: an offer is not
    /// taken.
    NotAsked,
    /// This side sent `SnapshotWant`: one offer is taken.
    Asked,
    /// An offer from the other side was adopted: the chunks of the objects
    /// it names follow unasked.
    Adopted,
}

/// What an entry answering an ask for a fresh state must reach: for each
/// writer, the greatest `seq` of the units stranded in the stream and of
/// the units its state rested on when this side asked (units.md, 3.8
/// Rebuilds, "A stranded unit", step 3).
pub(crate) type Floor = BTreeMap<DeviceId, u64>;

/// What the other side's heads show it holds ([`reach`]).
#[derive(Debug, Clone, Default)]
struct Reached {
    /// The events and stubs they reach.
    ids: BTreeSet<EventId>,
    /// Whether they reach every head of the base the replica started
    /// from: the other side then holds every unit in its past, those the
    /// replica holds as stubs among them.
    base: bool,
}

/// A stream stranded in the replica, as last read.
#[derive(Debug, Clone)]
struct Stranded {
    /// The units stranded in it.
    units: BTreeSet<EventId>,
    /// Every unit its state rests on ([`Replica::rests_on`]).
    rests_on: BTreeSet<EventId>,
}

/// One side of baseline sync for one space on one connection.
#[derive(Debug, Clone)]
pub struct SyncSession {
    space: EventId,
    /// The other side's heads, as it last sent them.
    theirs: Option<Vec<EventId>>,
    /// The vector it last sent with them.
    their_vector: Option<Vec<VectorEntry>>,
    /// Whether the state its last `Heads` show was judged whole for
    /// detected loss (units.md, 3.13 "Detected loss").
    judged: bool,
    /// The heads the other side had acknowledged when its last `Heads`
    /// arrived: that state lacks only what it acknowledged before it, and
    /// an acknowledgement after it is of a later state (units.md, 3.13
    /// "Detected loss").
    acknowledged_at_heads: Vec<EventId>,
    /// Whether its `Heads` show its whole state, so that detected loss
    /// reads them: toward a peer, only under the fetch right, since one
    /// that may not fetch is listed less.
    judges: bool,
    /// Head statements' heads asked for on this session.
    stated: BTreeSet<EventId>,
    /// Whether the other side answered `Missing` for a statement's head
    /// for the first time since [`SyncSession::take_stated_missing`].
    stated_missing: bool,
    /// Events this side has sent on this session.
    known: BTreeSet<EventId>,
    /// Events the other side showed it holds on this session: those it
    /// sent, and the heads of its `Heads` and `Ack`s. With `known`, what
    /// this side does not offer it again; alone, with the past of those
    /// heads, what shows that it holds an event, as events this side sent
    /// it do not (units.md, 3.8 Rebuilds, "A stranded unit").
    shown: BTreeSet<EventId>,
    /// Under catch-up, the parents of the events this side has served on
    /// this session, which it serves by ID (peers.md, "Catch-up").
    served_parents: BTreeSet<EventId>,
    /// IDs asked for and not yet received.
    asked: BTreeSet<EventId>,
    /// `Path`s asked for, with the replica's heads when they were: asked
    /// again only once the heads move.
    paths: BTreeMap<(EventId, EventId), Vec<EventId>>,
    /// What this side may serve the other.
    serving: Serving,
    /// The chunks of objects asked for by `ObjectWant` and not yet
    /// arrived, and those yet to ask.
    asks: Asks,
    /// The device's requests for chunks taken on this session, by their
    /// numbers, with their objects.
    requested: BTreeMap<u64, Locator>,
    /// The session's place among the connections that take the device's
    /// requests, from the first time it takes them or gives an object
    /// up; copies of the session share it.
    taker: Option<Arc<Taker>>,
    /// The session's place among the connections still being made, until
    /// it takes the requests or is known not to.
    expected: Option<Arc<Expected>>,
    /// Objects the other side announced in `ObjectHave`: asked for once
    /// the device finds them missing, or a request names their chunks,
    /// until it says in `ObjectMissing` that it does not hold them, or the
    /// session ends.
    announced: BTreeSet<Locator>,
    /// Of `announced`, those that count toward the bound: not found to be
    /// objects the replica knows. At most [`MAX_UNKNOWN_ANNOUNCED`].
    unknown: BTreeSet<Locator>,
    /// Whether the bound dropped an announcement: the other side is then a
    /// possible source of every object, but those in `lacking`.
    overflowed: bool,
    /// Objects the other side said in `ObjectMissing` it does not hold,
    /// of those this side counted it a source of, until it announces them
    /// again.
    lacking: BTreeSet<Locator>,
    /// Whether this side knows which objects the other side announced
    /// when it admitted this side: until it does, a request for an object
    /// the other side has not announced is not declined (units.md,
    /// "Sync", sources between members).
    sources_known: bool,
    /// Objects that became whole at this side, to announce to the other
    /// in `ObjectHave` (units.md, "Sync", sources between members).
    to_announce: BTreeSet<Locator>,
    /// Objects announced with the units that name them since the last
    /// tick: not announced again on it.
    with_units: BTreeSet<Locator>,
    /// Objects whose chunks from the other side failed their checks: not
    /// asked of it again on this session (units.md, "Sync", objects).
    refused: BTreeSet<Locator>,
    /// Where this side is with a space snapshot asked of the other.
    snapshot: SnapshotAsk,
    /// The stranded streams this side asked the other for a fresh state
    /// of, with the units stranded in each when it last asked: asked again
    /// on this session only once more are (units.md, 3.8 Rebuilds, "A
    /// stranded unit", step 1).
    fresh_asked: BTreeMap<StreamId, BTreeSet<EventId>>,
    /// The asks no entry has answered yet, by stream, oldest first, each
    /// with what the entry that answers it must reach: an offer's entry is
    /// taken for these streams alone, and answers the oldest (step 3).
    fresh_awaited: BTreeMap<StreamId, VecDeque<Floor>>,
    /// The entries this side took from offers of fresh states on this
    /// session, by their objects' locators, with what has arrived of each
    /// object and the largest object it may be: held in memory alone,
    /// never stored, and dropped with the session (units.md, 3.8 Rebuilds,
    /// "A stranded unit", step 5).
    fresh_arriving: BTreeMap<Locator, (StreamEntry, u64, HeldObject)>,
    /// The streams the other side's last `SnapshotWant` named.
    snapshot_wanted: Vec<StreamId>,
    /// The streams stranded in the replica, with their stranded units and
    /// the units their states rest on, as last read, at the replica's
    /// [`Replica::strand_epoch`] then.
    stranded: BTreeMap<StreamId, Stranded>,
    stranded_at: Option<u64>,
    /// Whether what is stranded, or what the other side shows it holds,
    /// may have changed since this side last looked whether to ask it.
    fresh_due: bool,
    /// The heads of the other side's last `Ack`.
    their_ack: Vec<EventId>,
    /// What the other side's `Heads` and last `Ack` show it holds, with
    /// those heads, until they change: the events and stubs they reach,
    /// and whether they reach every head of the replica's base.
    reached: Option<(Vec<EventId>, Reached)>,
    /// The streams a partial replica's `Heads` named: of units, only
    /// theirs are sent in answer.
    their_streams: Option<Vec<StreamId>>,
    /// Events this side never sends on this session: on a space-traffic
    /// connection, this device's own skeleton events (peers.md,
    /// "Administration connections").
    withheld: BTreeSet<EventId>,
    /// Whether this side acknowledges what it stores: toward a member, not
    /// toward a peer.
    acknowledges: bool,
    /// The heads this side last acknowledged on this session: heads the
    /// other side restates that are among them, or in their past, call for
    /// no second `Ack` (units.md, 3.14 "Sync", step 5). The other side
    /// keeps only the last `Ack` of this side, and so does this.
    acked: BTreeSet<EventId>,
    /// The heads the other side last sent in `Heads`, toward a member,
    /// until this side has acknowledged them or found them acknowledged:
    /// looked at again whenever the device may have come to hold them
    /// ([`SyncSession::acknowledge_due`]).
    held: Vec<EventId>,
    /// Whether both sides have sent `Admit` for the attach: until then
    /// this side sends no `Ack` (transport.md, 3.9 "Sync, head statements,
    /// list events and adapter sync").
    admitted_each_other: bool,
    /// Whether the device follows the space only to check a welcome: this
    /// side sends no `Ack` meanwhile (units.md, 3.14 "Sync", step 5).
    under_check: bool,
    /// Whether this side held back an `Ack` of what it stored: sent, of
    /// its heads then, once it may acknowledge.
    owed: bool,
    /// Whether the last look for `Ack`s due found that this side may not
    /// send one yet: a connection's tick looks again, as a base comes into
    /// use or a welcome's check ends with nothing placed.
    gated: bool,
    /// The stubs of units the replica had yet to judge when the last look
    /// found `held` placed against one of them: the log is walked again
    /// for `held` only once that set changes, or `held` or `acked` do.
    stub_wait: Option<BTreeSet<EventId>>,
}

impl SyncSession {
    /// A session for a space, serving everything.
    pub fn new(space: EventId) -> Self {
        Self {
            space,
            theirs: None,
            their_vector: None,
            judged: false,
            acknowledged_at_heads: Vec::new(),
            judges: true,
            stated: BTreeSet::new(),
            stated_missing: false,
            known: BTreeSet::new(),
            shown: BTreeSet::new(),
            served_parents: BTreeSet::new(),
            asked: BTreeSet::new(),
            paths: BTreeMap::new(),
            serving: Serving::Everything,
            asks: Asks::default(),
            requested: BTreeMap::new(),
            taker: None,
            expected: None,
            announced: BTreeSet::new(),
            unknown: BTreeSet::new(),
            overflowed: false,
            lacking: BTreeSet::new(),
            sources_known: true,
            to_announce: BTreeSet::new(),
            with_units: BTreeSet::new(),
            refused: BTreeSet::new(),
            snapshot: SnapshotAsk::NotAsked,
            fresh_asked: BTreeMap::new(),
            fresh_awaited: BTreeMap::new(),
            fresh_arriving: BTreeMap::new(),
            snapshot_wanted: Vec::new(),
            stranded: BTreeMap::new(),
            stranded_at: None,
            fresh_due: true,
            their_ack: Vec::new(),
            reached: None,
            their_streams: None,
            withheld: BTreeSet::new(),
            acknowledges: true,
            acked: BTreeSet::new(),
            held: Vec::new(),
            admitted_each_other: true,
            under_check: false,
            owed: false,
            gated: false,
            stub_wait: None,
        }
    }

    /// Sets whether this side sends `Ack` once it stored what arrived: a
    /// device acknowledges to members, never to a peer.
    pub fn set_acknowledges(&mut self, acknowledges: bool) {
        self.acknowledges = acknowledges;
    }

    /// Sets whether both sides have sent `Admit` for the attach, as a
    /// member connection learns it; a new session counts them admitted.
    /// Until they have, this side sends no `Ack`, and sends the ones it
    /// held back once they have ([`SyncSession::acknowledge_due`]).
    pub fn set_admitted_each_other(&mut self, admitted: bool) {
        self.admitted_each_other = admitted;
    }

    /// Sets whether the device follows the space only to check a welcome
    /// (admission.md, 3.10 Welcomes, "Taking a welcome"): while it does,
    /// this side sends no `Ack`.
    pub fn set_under_check(&mut self, under_check: bool) {
        self.under_check = under_check;
    }

    /// Sets whether the other side's `Heads` show its whole state, which
    /// detected loss reads (units.md, 3.13 "Detected loss").
    pub fn set_judges(&mut self, judges: bool) {
        self.judges = judges;
    }

    /// The state the other side's last `Heads` show, not yet judged
    /// whole, when detected loss reads it.
    pub fn unjudged(&self) -> Option<crate::outbox::Served> {
        if !self.judges || self.judged {
            return None;
        }
        Some(crate::outbox::Served {
            heads: self.theirs.clone()?,
            vector: self.their_vector.clone(),
        })
    }

    /// The state the other side's last `Heads` show was judged whole.
    pub fn mark_judged(&mut self) {
        self.judged = true;
    }

    /// Keeps the heads the other side had acknowledged as its `Heads`
    /// arrive.
    pub(crate) fn keep_acknowledged_at_heads(&mut self, heads: Vec<EventId>) {
        self.acknowledged_at_heads = heads;
    }

    /// The heads the other side had acknowledged when its last `Heads`
    /// arrived.
    pub(crate) fn acknowledged_at_heads(&self) -> &[EventId] {
        &self.acknowledged_at_heads
    }

    /// `Want` for head statements' heads not yet asked for on this
    /// session (units.md, 3.13 "Head statements").
    pub fn ask_stated(&mut self, ids: Vec<EventId>) -> Vec<Action> {
        let ids: Vec<EventId> = ids
            .into_iter()
            .filter(|id| self.stated.insert(*id))
            .collect();
        self.want(ids)
    }

    /// `Want` again for head statements' heads asked for on this session
    /// before, once `withholding_grace` has passed since the other side's
    /// first `Missing` for them (units.md, 3.13 "Head statements").
    pub fn ask_stated_again(&mut self, ids: Vec<EventId>) -> Vec<Action> {
        for id in &ids {
            self.stated.remove(id);
        }
        self.ask_stated(ids)
    }

    /// Notes that the other side answered `Missing` for a statement's
    /// head for the first time.
    pub fn note_stated_missing(&mut self) {
        self.stated_missing = true;
    }

    /// Whether the other side answered `Missing` for a statement's head
    /// for the first time since the last call: the connection then asks
    /// again after `withholding_grace`.
    pub fn take_stated_missing(&mut self) -> bool {
        std::mem::take(&mut self.stated_missing)
    }

    /// Forgets that the other side was sent these events, so that they are
    /// offered again: an event the other side refused for now.
    pub fn forget(&mut self, ids: &[EventId]) {
        for id in ids {
            self.known.remove(id);
            self.shown.remove(id);
        }
    }

    /// Whether this side acknowledges what it stores: a session with a
    /// member.
    pub fn acknowledges(&self) -> bool {
        self.acknowledges
    }

    /// `ObjectWant` for the first chunks of an object the other side holds,
    /// unless it is asked for already.
    pub fn want_object(&mut self, locator: Locator) -> Option<SyncMessage> {
        self.want_first(locator, CHUNKS_PER_WANT)
    }

    /// `ObjectWant` for the first chunk alone, which carries the header,
    /// of an object the other side holds, unless it is asked for already:
    /// a state object, whose header must name no more than its adapter
    /// loads before the rest is asked for.
    pub fn want_object_header(&mut self, locator: Locator) -> Option<SyncMessage> {
        self.want_first(locator, 1)
    }

    fn want_first(&mut self, locator: Locator, count: u64) -> Option<SyncMessage> {
        if self.asks.has(&locator) {
            return None;
        }
        self.want_chunks(locator, 0..u64::MAX, false, count, None, |_| false)
            .into_iter()
            .next()
    }

    /// `ObjectWant`s for the chunks `chunks` of an object the other side
    /// holds, from any first index (units.md, "Sync", objects), unless it
    /// refused the object on this session. `count` is the object's chunk
    /// count when the device holds its header, and `skip` says which
    /// chunks are not to be asked for: those the device holds, and those
    /// nobody wants any more. With `at_once`, the first chunks are asked
    /// for now, at most 64, beside whatever is awaited; the rest goes
    /// `batch` chunks at a time, the first batch now when nothing is
    /// awaited, and each of the others once the one before arrived.
    pub(crate) fn want_chunks(
        &mut self,
        locator: Locator,
        chunks: core::ops::Range<u64>,
        at_once: bool,
        batch: u64,
        count: Option<u64>,
        skip: impl Fn(u64) -> bool,
    ) -> Vec<SyncMessage> {
        if self.refused.contains(&locator) {
            return Vec::new();
        }
        let wants = self.asks.want(locator, chunks, at_once, batch, count, skip);
        self.wants(locator, wants)
    }

    fn wants(&self, locator: Locator, wants: Vec<Want>) -> Vec<SyncMessage> {
        wants
            .into_iter()
            .map(|(first, count)| SyncMessage {
                space: self.space,
                message: Message::ObjectWant {
                    locator,
                    first,
                    count,
                },
            })
            .collect()
    }

    /// Whether this side asked the other for chunks of an object on this
    /// session that have not all arrived, or has more of it to ask for.
    pub fn is_fetching(&self, locator: &Locator) -> bool {
        self.asks.has(locator)
    }

    /// Whether this side asked the other for this chunk on this session,
    /// and it has not arrived.
    pub fn awaits_chunk(&self, locator: &Locator, index: u64) -> bool {
        self.asks.awaits(locator, index)
    }

    /// A chunk of an object from the other side failed its checks: the
    /// object is not asked of it again on this session, and another party
    /// is asked (units.md, "Sync", objects).
    pub fn refuse_object(&mut self, locator: Locator) {
        self.asks.forget(&locator);
        self.unannounce(&locator);
        self.refused.insert(locator);
    }

    /// Notes a request for chunks of an object the device made: `true` the
    /// first time this session hears of it.
    pub(crate) fn take_request(&mut self, id: u64, locator: Locator) -> bool {
        self.requested.insert(id, locator).is_none()
    }

    /// The session's place among the connections that take the requests
    /// made of the device ([`Requests::attach`]), taken the first time
    /// this is called: through it the session says which objects it asks
    /// the other side for no further.
    pub(crate) fn taker(&mut self, requests: &Arc<Requests>) -> &Taker {
        let space = self.space;
        let taker = self
            .taker
            .get_or_insert_with(|| Arc::new(requests.attach(space)));
        // Among the takers from here on, and no longer awaited.
        self.expected = None;
        taker
    }

    /// The session's place among the connections that take the requests
    /// made of the device, if it has taken them ([`taker`](Self::taker)).
    pub(crate) fn taker_if_any(&self) -> Option<Arc<Taker>> {
        self.taker.clone()
    }

    /// Says that the session's connection is still being made and will
    /// take the space's requests ([`Requests::expect`]): none of them ends
    /// for want of a connection that will try until the session takes
    /// them ([`taker`](Self::taker)), is known not to
    /// ([`unexpect`](Self::unexpect)), or is dropped.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn expect(&mut self, requests: &Arc<Requests>) {
        if self.taker.is_none() && self.expected.is_none() {
            self.expected = Some(Arc::new(requests.expect(self.space)));
        }
    }

    /// The session will not take the space's requests for now: it was
    /// refused, has no right to fetch, or its space is paused.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn unexpect(&mut self) {
        self.expected = None;
    }

    /// Forgets the device's requests that ended.
    pub(crate) fn keep_requests(&mut self, live: &BTreeSet<u64>) {
        self.requested.retain(|id, _| live.contains(id));
    }

    /// Where this session is with a space snapshot asked of the other side.
    pub(crate) fn snapshot_ask(&self) -> SnapshotAsk {
        self.snapshot
    }

    /// Notes where this session is with a space snapshot.
    pub(crate) fn set_snapshot_ask(&mut self, ask: SnapshotAsk) {
        self.snapshot = ask;
    }

    /// Whether this side sent the other an event on this session, or the
    /// other showed it holds it.
    fn knows(&self, id: &EventId) -> bool {
        self.known.contains(id) || self.shown.contains(id)
    }

    /// Whether this side has not asked the other on this session for a
    /// fresh state of `stream` while all of `units` were stranded in it.
    fn unasked(&self, stream: &StreamId, units: &BTreeSet<EventId>) -> bool {
        self.fresh_asked
            .get(stream)
            .is_none_or(|before| !units.is_subset(before))
    }

    /// `SnapshotWant` for the stranded streams whose fresh state this side
    /// may ask the other for (units.md, 3.8 Rebuilds, "A stranded unit",
    /// step 1): toward a member that `may_set` the streams' states, each
    /// stream whose stranded units, and every unit its state rests on, the
    /// other side holds, as its `Heads`, its last `Ack` and the events it
    /// sent show, unless this side asked it on this session already while
    /// those units were stranded. It reads what is stranded, and what each
    /// stranded stream rests on, again only once units were handed to the
    /// streams or a stream's state was replaced, by an ingest, a fresh
    /// state loaded or a completed object; it looks whether to ask only
    /// once that or what the other side shows changed, and asks `may_set`
    /// only when a stream is left to ask for.
    pub(crate) fn want_fresh(
        &mut self,
        replica: &Replica,
        may_set: impl FnOnce() -> bool,
    ) -> Option<SyncMessage> {
        if !self.acknowledges {
            return None;
        }
        if self.stranded_at != Some(replica.strand_epoch()) {
            let units = replica.stranded_units();
            let streams: BTreeSet<StreamId> = units.keys().copied().collect();
            let mut rests_on = replica.rests_on(&streams);
            self.stranded = units
                .into_iter()
                .map(|(stream, units)| {
                    let rests_on = rests_on.remove(&stream).unwrap_or_default();
                    (stream, Stranded { units, rests_on })
                })
                .collect();
            self.stranded_at = Some(replica.strand_epoch());
            self.fresh_due = true;
        }
        if !std::mem::take(&mut self.fresh_due) {
            return None;
        }
        let candidates: Vec<StreamId> = self
            .stranded
            .iter()
            .filter(|(stream, stranded)| self.unasked(stream, &stranded.units))
            .map(|(stream, _)| *stream)
            .collect();
        if candidates.is_empty() || !may_set() {
            return None;
        }
        let mut heads: Vec<EventId> = self.theirs.clone().unwrap_or_default();
        heads.extend(self.their_ack.iter().copied());
        heads.sort_unstable();
        heads.dedup();
        if self.reached.as_ref().is_none_or(|(at, _)| *at != heads) {
            let ids = replica
                .log()
                .map(|log| reach(log, &heads))
                .unwrap_or_default();
            let base = replica
                .base_heads()
                .is_some_and(|base| base.iter().all(|head| ids.contains(head)));
            self.reached = Some((heads, Reached { ids, base }));
        }
        let mut streams = Vec::new();
        for stream in candidates {
            if streams.len() == MAX_MESSAGE_ITEMS {
                break;
            }
            let Some(stranded) = self.stranded.get(&stream) else {
                continue;
            };
            let reached = self.reached.as_ref().map(|(_, reached)| reached);
            let shown = &self.shown;
            let stubbed = |id: &EventId| {
                replica
                    .log()
                    .is_some_and(|log| !log.contains(*id) && log.stub(*id).is_some())
            };
            let held = stranded.units.iter().chain(&stranded.rests_on).all(|id| {
                shown.contains(id)
                    || reached.is_some_and(|reached| {
                        reached.ids.contains(id) || (reached.base && stubbed(id))
                    })
            });
            if !held {
                continue;
            }
            let floor = replica.floor_of(stranded.units.iter().chain(&stranded.rests_on));
            self.fresh_asked.insert(stream, stranded.units.clone());
            self.fresh_awaited
                .entry(stream)
                .or_default()
                .push_back(floor);
            streams.push(stream);
        }
        if streams.is_empty() {
            return None;
        }
        Some(SyncMessage {
            space: self.space,
            message: Message::SnapshotWant { streams },
        })
    }

    /// The streams the other side's last `SnapshotWant` named, which a
    /// [`Action::SnapshotWanted`] answers: the system stream, or 16 bytes
    /// of the space ID, for a whole space snapshot; other streams for their
    /// entries alone (units.md, 3.10 The space snapshot, "Answering
    /// `SnapshotWant`").
    pub fn take_snapshot_wanted(&mut self) -> Vec<StreamId> {
        std::mem::take(&mut self.snapshot_wanted)
    }

    /// An offer of fresh states carries an entry for each of `streams`:
    /// each such entry answers the oldest ask of its stream on this session
    /// that no entry has answered, taken or not, and comes with what it
    /// must reach (units.md, 3.8 Rebuilds, "A stranded unit", step 3). A
    /// stream not awaited gets nothing; the asks of streams the offer
    /// carries no entry for stay awaited.
    pub(crate) fn answer_asks(
        &mut self,
        streams: impl IntoIterator<Item = StreamId>,
    ) -> BTreeMap<StreamId, Floor> {
        let mut answered = BTreeMap::new();
        for stream in streams {
            let Some(asks) = self.fresh_awaited.get_mut(&stream) else {
                continue;
            };
            if let Some(floor) = asks.pop_front() {
                answered.insert(stream, floor);
            }
            if asks.is_empty() {
                self.fresh_awaited.remove(&stream);
            }
        }
        answered
    }

    /// Whether this side awaits an offer of fresh states on this session.
    pub(crate) fn awaits_fresh(&self) -> bool {
        !self.fresh_awaited.is_empty()
    }

    /// Takes entries of fresh states, each with the largest object it may
    /// name, whose objects then arrive unasked: each replaces any of its
    /// stream still arriving (units.md, 3.8 Rebuilds, "A stranded unit",
    /// step 4).
    pub(crate) fn expect_fresh(&mut self, entries: Vec<(StreamEntry, u64)>) {
        for (entry, limit) in entries {
            self.fresh_arriving
                .retain(|_, (arriving, _, _)| arriving.stream != entry.stream);
            self.fresh_arriving
                .insert(entry.object, (entry, limit, HeldObject::default()));
        }
    }

    /// Keeps a chunk of the object of a fresh state taken on this session
    /// in memory (units.md, 3.8 Rebuilds, "A stranded unit", step 5), with
    /// the header the first chunk carries. An object whose header does not
    /// read or names more than its limit, a chunk past its count or larger
    /// than a sealed chunk, or whole bytes that do not hash to its locator
    /// drop the entry. The entry and the object's bytes once it is whole;
    /// `None` for a chunk of any other object.
    pub(crate) fn fresh_part(
        &mut self,
        part: &crate::snapshots::ObjectPart,
    ) -> Option<(StreamEntry, Vec<u8>)> {
        use frasil_units::limits::{CHUNK_BYTES, SEALED_CHUNK_BYTES};
        let (_, limit, object) = self.fresh_arriving.get_mut(&part.locator)?;
        let limit = *limit;
        if object.header.is_none() {
            object.header.clone_from(&part.header);
        }
        let count = object
            .header
            .as_deref()
            .and_then(|header| frasil_units::objects::Header::read(header).ok())
            .filter(|header| header.size <= limit)
            .map(|header| frasil_units::objects::chunk_count(header.size, CHUNK_BYTES as u64));
        let Some(count) =
            count.filter(|count| part.index < *count && part.chunk.len() <= SEALED_CHUNK_BYTES)
        else {
            self.fresh_arriving.remove(&part.locator);
            return None;
        };
        object.chunks.insert(part.index, part.chunk.clone());
        if (object.chunks.len() as u64) < count {
            return None;
        }
        let (entry, _, object) = self.fresh_arriving.remove(&part.locator)?;
        let bytes = object.bytes()?;
        (frasil_crypto::primitives::sha256(&[&bytes])[..] == part.locator[32..])
            .then_some((entry, bytes))
    }

    /// Keeps objects the other side announced in `ObjectHave`, which this
    /// side may ask it for (units.md, "Sync", objects), counting each as
    /// one the replica does not know: of those, the session keeps at most
    /// [`MAX_UNKNOWN_ANNOUNCED`].
    pub fn note_announced(&mut self, locators: &[Locator]) {
        self.note_announced_with(locators, |_| false);
    }

    /// Keeps objects the other side announced in `ObjectHave`: each the
    /// replica knows, as `known` says, and of the others as many as keep
    /// those the replica did not know within [`MAX_UNKNOWN_ANNOUNCED`]. An
    /// announcement not kept is as if it was never made (units.md, "Sync",
    /// sources between members).
    /// Once the bound dropped one, the other side is a possible source of
    /// every object ([`is_source`](Self::is_source)).
    pub fn note_announced_with(&mut self, locators: &[Locator], known: impl Fn(&Locator) -> bool) {
        for locator in locators {
            self.lacking.remove(locator);
            if self.refused.contains(locator) || self.announced.contains(locator) {
                continue;
            }
            if !known(locator) {
                if self.unknown.len() >= MAX_UNKNOWN_ANNOUNCED {
                    self.overflowed = true;
                    continue;
                }
                self.unknown.insert(*locator);
            }
            self.announced.insert(*locator);
        }
    }

    /// Keeps the objects an `ObjectHave` announces. Each counts toward
    /// [`MAX_UNKNOWN_ANNOUNCED`] unless the replica holds something of it,
    /// for as long as they fit; what the replica knows by name is worked
    /// out, from its units, only when they would not: those it knows then
    /// stop counting, and of the new ones those it does not know are kept
    /// while they fit. Once the bound dropped one, the other side is a
    /// possible source of every object and the replica's units are not
    /// looked at again: what is not kept costs nothing more.
    fn note_held(&mut self, replica: &Replica, locators: &[Locator]) {
        if self.overflowed {
            self.note_announced_with(locators, |locator| replica.is_located(locator));
            return;
        }
        let fresh = locators
            .iter()
            .filter(|locator| {
                !self.announced.contains(*locator)
                    && !self.refused.contains(*locator)
                    && !replica.is_located(locator)
            })
            .count();
        if self.unknown.len().saturating_add(fresh) <= MAX_UNKNOWN_ANNOUNCED {
            self.note_announced_with(locators, |locator| replica.is_located(locator));
            return;
        }
        let named = crate::objects::known_objects(replica);
        let known = |locator: &Locator| replica.is_located(locator) || named.contains(locator);
        self.unknown.retain(|locator| !known(locator));
        self.note_announced_with(locators, known);
    }

    /// Forgets that the other side announced an object.
    fn unannounce(&mut self, locator: &Locator) {
        self.announced.remove(locator);
        self.unknown.remove(locator);
    }

    /// The other side does not hold these objects whole (`ObjectMissing`):
    /// it is no source of them until it announces them again. The chunks
    /// awaited of them are awaited no longer, and the requests for them
    /// this session took are taken again if it announces them again. Of
    /// the objects named, those this session counted the other side a
    /// source of, asked it for, or took a request for: the others change
    /// nothing.
    fn not_sources(&mut self, locators: &[Locator]) -> Vec<Locator> {
        let named: BTreeSet<Locator> = locators.iter().copied().collect();
        let mut taken = BTreeSet::new();
        self.requested.retain(|_, locator| {
            let named = named.contains(locator);
            if named {
                taken.insert(*locator);
            }
            !named
        });
        let mut removed = Vec::new();
        for locator in named {
            let announced = self.announced.remove(&locator);
            self.unknown.remove(&locator);
            let asked = self.asks.forget(&locator);
            if announced || asked || taken.contains(&locator) {
                self.lacking.insert(locator);
                removed.push(locator);
            }
        }
        removed
    }

    /// Whether this side counts the other as a source of an object: it
    /// announced it in `ObjectHave` and has not said in `ObjectMissing`
    /// that it does not hold it since; or the bound dropped an
    /// announcement of the other side's, and it has not said so of this
    /// object (units.md, "Sync", sources between members). Never one the
    /// other side was refused for.
    pub fn is_source(&self, locator: &Locator) -> bool {
        if self.refused.contains(locator) {
            return false;
        }
        self.announced.contains(locator) || (self.overflowed && !self.lacking.contains(locator))
    }

    /// Whether this side counts the other as a source of any object.
    pub fn has_sources(&self) -> bool {
        self.overflowed || !self.announced.is_empty()
    }

    /// Says whether this side knows which objects the other side
    /// announced when it admitted this side: a member connection's session
    /// does not until the other side admitted it. Until it does, the
    /// session declines no request ([`Taker::decline`]).
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) fn set_sources_known(&mut self, known: bool) {
        self.sources_known = known;
    }

    /// Whether this side knows which objects the other side announced
    /// when it admitted this side.
    pub(crate) fn sources_known(&self) -> bool {
        self.sources_known
    }

    /// Notes objects that became whole at this side, to announce to the
    /// other in `ObjectHave` with others that do
    /// ([`take_announcements`](Self::take_announcements)).
    /// One announced with the units that name it since the last tick is
    /// not announced again.
    pub fn note_whole(&mut self, locators: &[Locator]) {
        self.to_announce.extend(
            locators
                .iter()
                .copied()
                .filter(|locator| !self.with_units.contains(locator)),
        );
    }

    /// Notes objects announced with the units that name them: not
    /// announced again on the next tick, as objects that became whole.
    pub(crate) fn announced_with_units(&mut self, locators: &[Locator]) {
        for locator in locators {
            self.to_announce.remove(locator);
            self.with_units.insert(*locator);
        }
    }

    /// Whether objects that became whole at this side wait to be
    /// announced.
    pub fn has_announcements(&self) -> bool {
        !self.to_announce.is_empty()
    }

    /// `ObjectHave` for the objects that became whole at this side since
    /// the last call, those `held` says it still holds whole: 4,096 to a
    /// message (units.md, "Sync", sources between members). A new wait
    /// starts: the objects announced with units before it are announced
    /// again when they become whole after it.
    pub fn take_announcements(&mut self, held: impl Fn(&Locator) -> bool) -> Vec<SyncMessage> {
        self.with_units.clear();
        let locators: Vec<Locator> = std::mem::take(&mut self.to_announce)
            .into_iter()
            .filter(|locator| held(locator))
            .collect();
        locators
            .chunks(MAX_MESSAGE_ITEMS)
            .map(|chunk| SyncMessage {
                space: self.space,
                message: Message::ObjectHave {
                    locators: chunk.to_vec(),
                    counts: None,
                },
            })
            .collect()
    }

    /// The objects the other side announced on this session and that this
    /// side kept ([`MAX_UNKNOWN_ANNOUNCED`]), less those it was refused
    /// for and those it said in `ObjectMissing` it does not hold.
    /// [`is_source`](Self::is_source) says which objects this side may ask
    /// it for. They say what the other side holds, whatever this side holds:
    /// an object this side fetched whole and dropped since, or held when
    /// it was announced, is asked of the other side like one it never
    /// held.
    pub fn announced(&self) -> &BTreeSet<Locator> {
        &self.announced
    }

    /// After a chunk of an object asked for arrived: `ObjectWant`s for the
    /// next chunks once every chunk awaited is in, and the object is not
    /// yet whole. `count` is the object's chunk count, once its header is
    /// known, `kept` says whether the device kept the chunk, and `skip`
    /// says which chunks are not to be asked for.
    pub(crate) fn chunk_arrived(
        &mut self,
        locator: Locator,
        index: u64,
        count: Option<u64>,
        whole: bool,
        kept: bool,
        skip: impl Fn(u64) -> bool,
    ) -> Vec<SyncMessage> {
        if whole {
            self.asks.forget(&locator);
            return Vec::new();
        }
        let (_, wants) = self.asks.arrived(&locator, index, count, kept, skip);
        self.wants(locator, wants)
    }

    /// A chunk asked for arrived and was not kept, for want of a header
    /// or because the device does not take it yet: it is asked for
    /// again, in an answer of its own, whose first chunk carries the
    /// header (units.md, "Sync", objects). `true` when the object's
    /// chunks were asked for again so often, with none kept, that the
    /// session asks for it no further.
    pub(crate) fn chunk_again(
        &mut self,
        locator: Locator,
        index: u64,
        skip: impl Fn(u64) -> bool,
    ) -> (Vec<SyncMessage>, bool) {
        let (wants, ended) = self.asks.again(&locator, index, skip);
        (self.wants(locator, wants), ended)
    }

    /// The objects with chunks asked for and not yet arrived, or yet to
    /// ask for.
    pub(crate) fn fetching(&self) -> Vec<Locator> {
        self.asks.objects()
    }

    /// Time passed with nothing asked for arriving: chunks past the end
    /// of an object whose header is held by now are awaited no longer,
    /// those that got no answer for too long are given up and asked for
    /// again with what is yet to ask for, and the `ObjectWant`s follow.
    /// `true` when the object's chunks were given up so often, with none
    /// kept, that the session asks for it no further.
    pub(crate) fn chunks_waited(
        &mut self,
        locator: Locator,
        elapsed: std::time::Duration,
        count: Option<u64>,
        skip: impl Fn(u64) -> bool,
    ) -> (Vec<SyncMessage>, bool) {
        let (wants, ended) = self.asks.waited(&locator, elapsed, count, skip);
        (self.wants(locator, wants), ended)
    }

    /// Withholds these events from the other side: this device's own
    /// skeleton events, which travel only on administration connections
    /// (peers.md, "Administration connections").
    pub fn withhold(&mut self, events: BTreeSet<EventId>) {
        self.withheld = events;
    }

    /// The space.
    pub fn space(&self) -> EventId {
        self.space
    }

    /// Sets what this side may serve: nothing before it admits the other,
    /// catch-up during probation (transport.md, "The roster check").
    pub fn set_serving(&mut self, serving: Serving) {
        self.serving = serving;
    }

    /// Whether this side holds every head the other last sent: it is caught
    /// up with the other, as far as the other told.
    pub fn caught_up(&self, replica: &Replica) -> bool {
        self.theirs
            .as_ref()
            .is_some_and(|heads| heads.iter().all(|id| replica.holds(*id)))
    }

    /// The `Heads` this side opens with: its heads and its vector.
    pub fn start(&self, replica: &Replica) -> Vec<Action> {
        vec![Action::Send(SyncMessage {
            space: self.space,
            message: heads(replica),
        })]
    }

    /// Takes one sync message of this space.
    pub fn receive(&mut self, replica: &Replica, message: SyncMessage) -> Vec<Action> {
        if message.space != self.space {
            return Vec::new();
        }
        match message.message {
            Message::Heads {
                heads,
                vector,
                streams,
            } => {
                self.their_streams = (!streams.is_empty()).then_some(streams);
                self.their_vector = vector;
                self.judged = false;
                self.on_heads(replica, heads)
            }
            Message::Want { ids, ranges, .. } => {
                let mut wanted: Vec<EventId> = ids;
                if let Some(log) = replica.log() {
                    for range in ranges {
                        for id in log.chain(&range.author) {
                            let seq = log.event(id).map_or(0, |e| e.seq());
                            if (range.first..=range.last).contains(&seq) {
                                wanted.push(id);
                            }
                        }
                    }
                }
                self.answer(replica, wanted)
            }
            Message::Events { events } => {
                for signed in &events {
                    if let Ok(event) = frasil_events::decode(signed) {
                        self.asked.remove(&event.id());
                        self.shown.insert(event.id());
                    }
                }
                self.fresh_due = true;
                vec![Action::Ingest(events)]
            }
            Message::Missing { ids, carried } => {
                for id in &ids {
                    self.asked.remove(id);
                }
                let mut actions = Vec::new();
                if !ids.is_empty() {
                    actions.push(Action::Missing(ids));
                }
                if !carried.is_empty() {
                    actions.push(Action::Carried(carried));
                }
                actions
            }
            Message::Ack { heads } => {
                self.shown.extend(heads.iter().copied());
                self.their_ack.clone_from(&heads);
                self.fresh_due = true;
                vec![Action::Acknowledged(heads)]
            }
            Message::ObjectWant {
                locator,
                first,
                count,
            } if self.serving == Serving::Everything => vec![Action::ServeObject {
                locator,
                first,
                count,
            }],
            Message::ObjectChunks {
                locator,
                header,
                index,
                chunk,
            } => vec![Action::ObjectChunk(crate::snapshots::ObjectPart {
                locator,
                header,
                index,
                chunk,
            })],
            Message::ObjectHave { locators, .. } => {
                self.note_held(replica, &locators);
                vec![Action::ObjectsHeld(locators)]
            }
            // Between members only (units.md, "Sync", sources between
            // members): a peer never sends it.
            Message::ObjectMissing { locators } if self.acknowledges => {
                let removed = self.not_sources(&locators);
                if removed.is_empty() {
                    Vec::new()
                } else {
                    vec![Action::ObjectsMissing(removed)]
                }
            }
            Message::SnapshotWant { streams } if self.serving == Serving::Everything => {
                self.snapshot_wanted = streams;
                vec![Action::SnapshotWanted]
            }
            Message::SnapshotOffer { snapshot } => vec![Action::SnapshotOffered(snapshot)],
            // Live delivery is the device's to keep: every new event goes
            // to each session (`offer`).
            Message::Subscribe { .. } => Vec::new(),
            #[cfg(feature = "partial-replicas")]
            Message::Path { from, to, events } => vec![Action::Path { from, to, events }],
            #[cfg(feature = "partial-replicas")]
            Message::PathWant { from, to } => vec![self.path(replica, from, to)],
            _ => Vec::new(),
        }
    }

    fn on_heads(&mut self, replica: &Replica, heads: Vec<EventId>) -> Vec<Action> {
        self.shown.extend(heads.iter().copied());
        self.fresh_due = true;
        self.theirs = Some(heads.clone());
        if self.acknowledges {
            self.held.clone_from(&heads);
            self.stub_wait = None;
        }
        let mut actions = Vec::new();
        let lacking: Vec<EventId> = heads
            .iter()
            .copied()
            .filter(|id| !replica.holds(*id))
            .collect();
        if lacking.is_empty() {
            // Every event outside the past of their heads.
            let missing = self.narrowed(replica, after(replica, &heads));
            actions.extend(self.events(replica, missing, false));
        } else {
            actions.extend(self.want(lacking));
            // Send what they surely lack: everything outside the past of
            // the heads this side holds of theirs.
            let held: Vec<EventId> = heads
                .iter()
                .copied()
                .filter(|id| replica.holds(*id))
                .collect();
            let missing = self.narrowed(replica, after(replica, &held));
            actions.extend(self.events(replica, missing, false));
        }
        actions.extend(self.acknowledge_due(replica));
        actions.extend(self.ask_peer_stated(replica));
        actions
    }

    /// Whether this side may send `Ack` now: toward a member, once both
    /// sides have sent `Admit`, not while the space is under a welcome's
    /// check, and not while the replica's base is not in use (units.md,
    /// 3.13 "Heads, acknowledgements and durability"; 3.14 "Sync", step 5).
    fn may_acknowledge(&self, replica: &Replica) -> bool {
        self.acknowledges
            && self.admitted_each_other
            && !self.under_check
            && replica.base_use() != BaseUse::NotInUse
    }

    /// Whether an `Ack` waits for this side to come to hold something or
    /// to be allowed to send it: the other side's heads not yet
    /// acknowledged, or an `Ack` of what it stored that it held back.
    pub fn acknowledgement_due(&self) -> bool {
        self.owed || !self.held.is_empty()
    }

    /// Whether an `Ack` due waits on what no placement of events shows:
    /// this side may not send it yet, and may come to as a base comes
    /// into use or a welcome's check ends; or the heads wait on a stub's
    /// judgement. A connection's tick looks again for these; the device
    /// looks again for the rest whenever it places events of the space.
    pub fn acknowledgement_waits(&self) -> bool {
        self.acknowledgement_due() && (self.gated || self.stub_wait.is_some())
    }

    /// The `Ack`s due now (units.md, 3.14 "Sync", step 5): the one of what
    /// this side stored that it held back, of its heads now; and toward a
    /// member, of the heads it last sent once this side holds them. The
    /// device calls it whenever that may have changed: when it places
    /// events of the space from any route, when both sides have sent
    /// `Admit`, and on a connection's tick while
    /// [`SyncSession::acknowledgement_waits`], which sees a base come into
    /// use, a welcome's check end or a stub judged.
    pub fn acknowledge_due(&mut self, replica: &Replica) -> Vec<Action> {
        self.gated = !self.may_acknowledge(replica);
        if self.gated {
            return Vec::new();
        }
        let mut actions = Vec::new();
        if std::mem::take(&mut self.owed) {
            actions.extend(self.ack(replica.heads()));
        }
        actions.extend(self.acknowledge_held(replica));
        actions
    }

    /// Toward a member, `Ack` of the heads it last sent once this side
    /// holds them, though nothing arrives for it to store: it may hold them
    /// from another route, such as the connection that admitted it, and
    /// place them after the `Heads` arrived. Each must be placed, or a stub
    /// of a base in use; not for a head held only pending, waiting for the
    /// genesis or the system stream, or witnessed, which waits until it is
    /// placed; nor for heads placed against a stub not yet judged; nor for
    /// heads acknowledged on this session already, or in the past of heads
    /// that were, which are dropped (units.md, 3.14 "Sync", step 5).
    fn acknowledge_held(&mut self, replica: &Replica) -> Vec<Action> {
        if self.held.is_empty() {
            return Vec::new();
        }
        let Some(log) = replica.log() else {
            return Vec::new();
        };
        let base = replica.base_use();
        let held: Vec<HeldAs> = self.held.iter().map(|id| replica.held_as(*id)).collect();
        let decide = |unjudged: bool, acknowledged: bool| {
            acknowledges_held(
                self.acknowledges,
                self.admitted_each_other,
                self.under_check,
                base,
                &held,
                unjudged,
                acknowledged,
            )
        };
        // The checks that walk the log run only for heads all held as an
        // `Ack` may assert, and once per set of stubs not yet judged.
        if !decide(false, false) {
            return Vec::new();
        }
        let unjudged: BTreeSet<EventId> = log.provisional_stubs().collect();
        if self.stub_wait.as_ref() == Some(&unjudged) {
            return Vec::new();
        }
        self.stub_wait = None;
        if self.acknowledged_before(log, &self.held) {
            self.held.clear();
            return Vec::new();
        }
        if !decide(on_unjudged_stub(log, &self.held, &unjudged), false) {
            self.stub_wait = Some(unjudged);
            return Vec::new();
        }
        let heads = std::mem::take(&mut self.held);
        self.ack(heads)
    }

    /// `Ack` of `heads`, noted as the heads this side last acknowledged.
    fn ack(&mut self, heads: Vec<EventId>) -> Vec<Action> {
        if heads.is_empty() {
            return Vec::new();
        }
        let actions = heads
            .chunks(MAX_MESSAGE_ITEMS)
            .map(|chunk| {
                Action::Send(SyncMessage {
                    space: self.space,
                    message: Message::Ack {
                        heads: chunk.to_vec(),
                    },
                })
            })
            .collect();
        self.acked = heads.into_iter().collect();
        self.stub_wait = None;
        actions
    }

    /// Whether each of `heads` was acknowledged on this session, or lies in
    /// the past of heads that were.
    fn acknowledged_before(&self, log: &Log, heads: &[EventId]) -> bool {
        if heads.iter().all(|id| self.acked.contains(id)) {
            return true;
        }
        let mut covered: BTreeSet<EventId> = BTreeSet::new();
        for head in self.acked.iter().filter(|id| log.contains(**id)) {
            covered.extend(log.past(*head));
        }
        heads
            .iter()
            .all(|id| self.acked.contains(id) || covered.contains(id))
    }

    /// Toward a peer, `Want` for the head statements' heads asked of their
    /// authors and still lacking (units.md, 3.13 "Head statements").
    fn ask_peer_stated(&mut self, replica: &Replica) -> Vec<Action> {
        if self.acknowledges {
            return Vec::new();
        }
        self.ask_stated(replica.stated_asked_lacking())
    }

    fn want(&mut self, ids: Vec<EventId>) -> Vec<Action> {
        let ids: Vec<EventId> = ids
            .into_iter()
            .filter(|id| self.asked.insert(*id))
            .collect();
        ids.chunks(MAX_MESSAGE_ITEMS)
            .map(|chunk| {
                Action::Send(SyncMessage {
                    space: self.space,
                    message: Message::Want {
                        ids: chunk.to_vec(),
                        ranges: Vec::new(),
                        kinds: Vec::new(),
                        streams: Vec::new(),
                    },
                })
            })
            .collect()
    }

    fn answer(&mut self, replica: &Replica, wanted: Vec<EventId>) -> Vec<Action> {
        let mut found = Vec::new();
        let mut missing = Vec::new();
        for id in wanted {
            match replica.event(id) {
                Some(_) if self.may_serve_by_id(replica, id) => found.push(id),
                _ => missing.push(id),
            }
        }
        let mut actions = self.events(replica, found, true);
        if !missing.is_empty() {
            for chunk in missing.chunks(MAX_MESSAGE_ITEMS) {
                actions.push(Action::Send(SyncMessage {
                    space: self.space,
                    message: Message::Missing {
                        ids: chunk.to_vec(),
                        carried: Vec::new(),
                    },
                }));
            }
        }
        actions
    }

    /// After the device placed and stored what arrived: `Want` for every
    /// parent still missing, and at a partial replica for what it fetches
    /// to learn heights, `PathWant` for the orders its pending units wait
    /// on (units.md, "Partial replicas"), and `Ack` of its heads, or, while
    /// this side may not send it, a note to send it once it may
    /// ([`SyncSession::acknowledge_due`]).
    pub fn stored(&mut self, replica: &Replica) -> Vec<Action> {
        let wanted: Vec<EventId> = replica
            .wanted()
            .into_iter()
            .filter(|id| !replica.holds(*id))
            .collect();
        let mut actions = self.want(wanted);
        actions.extend(self.ask_peer_stated(replica));
        let heads = replica.heads();
        for &(from, to) in replica.paths_wanted() {
            if self.paths.get(&(from, to)) == Some(&heads) {
                continue;
            }
            self.paths.insert((from, to), heads.clone());
            actions.push(Action::Send(SyncMessage {
                space: self.space,
                message: Message::PathWant { from, to },
            }));
        }
        if self.acknowledges {
            self.gated = !self.may_acknowledge(replica);
            if self.gated {
                self.owed = true;
            } else {
                self.owed = false;
                actions.extend(self.ack(replica.heads()));
                actions.extend(self.acknowledge_held(replica));
            }
        }
        actions
    }

    /// `PathWant`: a path of placed events from `from` down to `to`, the
    /// first a parent of `from`, the last with `to` among its parents;
    /// empty when this side knows none.
    #[cfg(feature = "partial-replicas")]
    fn path(&self, replica: &Replica, from: EventId, to: EventId) -> Action {
        let mut events = Vec::new();
        if let Some(log) = replica.log()
            && let Some(start) = log.event(from)
            && !start.parents().contains(&to)
            && self.may_serve(replica, from)
        {
            // Breadth first from `from`'s parents to an event that has
            // `to` among its parents.
            let mut previous: BTreeMap<EventId, EventId> = BTreeMap::new();
            let mut queue: std::collections::VecDeque<EventId> = start
                .parents()
                .iter()
                .copied()
                .filter(|p| log.contains(*p))
                .collect();
            let mut seen: BTreeSet<EventId> = queue.iter().copied().collect();
            let mut end = None;
            while let Some(id) = queue.pop_front() {
                let Some(event) = log.event(id) else {
                    continue;
                };
                if event.parents().contains(&to) {
                    end = Some(id);
                    break;
                }
                for &parent in event.parents() {
                    if log.contains(parent) && seen.insert(parent) {
                        previous.insert(parent, id);
                        queue.push_back(parent);
                    }
                }
            }
            if let Some(mut id) = end {
                let mut ids = vec![id];
                while let Some(&before) = previous.get(&id) {
                    ids.push(before);
                    id = before;
                }
                ids.reverse();
                if ids.iter().all(|id| self.may_serve(replica, *id)) {
                    ids.truncate(MAX_MESSAGE_ITEMS);
                    events = ids
                        .iter()
                        .filter_map(|id| log.event(*id).map(frasil_events::Event::signed))
                        .collect();
                }
            }
        }
        Action::Send(SyncMessage {
            space: self.space,
            message: Message::Path { from, to, events },
        })
    }

    /// Live delivery: new events of this space the other has not been
    /// sent, space events first.
    pub fn offer(&mut self, replica: &Replica, ids: &[EventId]) -> Vec<Action> {
        let ids: Vec<EventId> = ids.iter().copied().filter(|id| !self.knows(id)).collect();
        let ids = self.narrowed(replica, ids);
        self.events(replica, ids, false)
    }

    /// The space events the other side lacks, as far as this side knows:
    /// each outside the past of the heads it last sent, that this side has
    /// neither sent nor taken on this session, space events first in
    /// canonical order. A member hands them over before a re-check detaches
    /// a device from an unhosted space, so that one whose membership they
    /// end, as by its removal, receives them before the `Detach`, whatever
    /// order the events came to be placed and noticed in
    /// (ext-unhosted-spaces.md, 3.6 Leaving).
    pub fn offer_space_events(&mut self, replica: &Replica) -> Vec<Action> {
        let theirs = self.theirs.clone().unwrap_or_default();
        let ids: Vec<EventId> = after(replica, &theirs)
            .into_iter()
            .filter(|id| !self.knows(id))
            .filter(|id| {
                replica
                    .event(*id)
                    .is_some_and(|event| event.kind() == kind::SPACE)
            })
            .collect();
        self.events(replica, ids, false)
    }

    /// Of these events, those the other side's `Heads` ask for: at a
    /// partial replica's, units of the streams it named only (units.md,
    /// "Sync", the exchange, step 1).
    fn narrowed(&self, replica: &Replica, ids: Vec<EventId>) -> Vec<EventId> {
        let Some(streams) = &self.their_streams else {
            return ids;
        };
        ids.into_iter()
            .filter(|id| {
                replica.event(*id).is_none_or(|event| {
                    if event.kind() != kind::UNIT {
                        return true;
                    }
                    frasil_units::Unit::from_event(event.clone()).is_ok_and(|unit| {
                        frasil_units::messages::sent_after_heads(
                            Some(&unit.body.stream),
                            streams,
                            replica.system_stream().as_ref(),
                        )
                    })
                })
            })
            .collect()
    }

    fn may_serve(&self, replica: &Replica, id: EventId) -> bool {
        match self.serving {
            Serving::Everything => true,
            Serving::Nothing => false,
            // Catch-up: space events, storage events, anchors, and the
            // units of the system stream (peers.md, "Catch-up").
            Serving::CatchUp => replica.event(id).is_some_and(|event| match event.kind() {
                kind::SPACE | kind::STORAGE | kind::ANCHOR => true,
                kind::UNIT => frasil_units::Unit::from_event(event.clone())
                    .is_ok_and(|unit| Some(unit.body.stream) == replica.system_stream()),
                _ => false,
            }),
        }
    }

    /// Whether this side may serve this event when the other asks for it
    /// by ID: what it may serve, and under catch-up also any parent of an
    /// event it served on this session (peers.md, "Catch-up").
    fn may_serve_by_id(&self, replica: &Replica, id: EventId) -> bool {
        self.may_serve(replica, id)
            || (self.serving == Serving::CatchUp && self.served_parents.contains(&id))
    }

    /// `Events` messages for these IDs, in canonical order with space
    /// events first, each within the message limits; `by_id` when the
    /// other side asked for them by ID.
    fn events(&mut self, replica: &Replica, ids: Vec<EventId>, by_id: bool) -> Vec<Action> {
        let Some(log) = replica.log() else {
            // Before the genesis, only what is staged.
            return Vec::new();
        };
        let ids: Vec<EventId> = ordered(log, ids)
            .into_iter()
            .filter(|id| {
                if by_id {
                    self.may_serve_by_id(replica, *id)
                } else {
                    self.may_serve(replica, *id)
                }
            })
            .filter(|id| !self.withheld.contains(id))
            .collect();
        let mut actions = Vec::new();
        let mut batch: Vec<Vec<u8>> = Vec::new();
        let mut size = MESSAGE_OVERHEAD;
        for id in ids {
            let Some(event) = replica.event(id) else {
                continue;
            };
            let signed = event.signed();
            let cost = signed.len() + 8;
            if !batch.is_empty()
                && (size + cost > MAX_MESSAGE_BYTES || batch.len() == MAX_MESSAGE_ITEMS)
            {
                actions.push(self.events_message(std::mem::take(&mut batch)));
                size = MESSAGE_OVERHEAD;
            }
            size += cost;
            batch.push(signed);
            self.known.insert(id);
            if self.serving == Serving::CatchUp {
                self.served_parents.extend(event.parents().iter().copied());
            }
        }
        if !batch.is_empty() {
            actions.push(self.events_message(batch));
        }
        actions
    }

    fn events_message(&self, events: Vec<Vec<u8>>) -> Action {
        Action::Send(SyncMessage {
            space: self.space,
            message: Message::Events { events },
        })
    }
}

/// The replica's `Heads`: its heads and its vector, and at a partial
/// replica its system stream and the streams it holds, so that the other
/// side sends it no other stream (units.md, "Partial replicas").
pub fn heads(replica: &Replica) -> Message {
    let heads = replica.heads();
    let vector = replica.log().map(vector);
    let streams = replica
        .held_streams()
        .map(|held| {
            let mut streams: Vec<StreamId> = held.iter().copied().collect();
            streams.extend(replica.system_stream());
            streams.sort_unstable();
            streams.dedup();
            streams.truncate(MAX_MESSAGE_ITEMS);
            streams
        })
        .unwrap_or_default();
    Message::Heads {
        heads: heads.into_iter().take(MAX_MESSAGE_ITEMS).collect(),
        vector,
        streams,
    }
}

/// Per author, the greatest `seq` held and that event's ID.
pub fn vector(log: &Log) -> Vec<VectorEntry> {
    let mut authors: BTreeSet<DeviceId> = BTreeSet::new();
    for event in log.events() {
        authors.insert(*event.author());
    }
    let mut out: Vec<VectorEntry> = authors
        .into_iter()
        .filter_map(|author| {
            let id = log.latest(&author)?;
            let seq = log.event(id)?.seq();
            Some(VectorEntry { author, seq, id })
        })
        .collect();
    out.sort();
    out.truncate(MAX_MESSAGE_ITEMS);
    out
}

/// Whether one of `heads`, all placed, or an event in their past, is
/// placed against one of `provisional`, the stubs of units the replica has
/// yet to judge (units.md, 3.9 "Placing against stubs").
fn on_unjudged_stub(log: &Log, heads: &[EventId], provisional: &BTreeSet<EventId>) -> bool {
    if provisional.is_empty() {
        return false;
    }
    let mut placed: BTreeSet<EventId> = heads.iter().copied().collect();
    for head in heads {
        placed.extend(log.past(*head));
    }
    placed.iter().any(|id| {
        log.event(*id)
            .is_some_and(|event| event.parents().iter().any(|p| provisional.contains(p)))
    })
}

/// Every event the replica holds outside the past of `heads`, which it
/// holds.
fn after(replica: &Replica, heads: &[EventId]) -> Vec<EventId> {
    let Some(log) = replica.log() else {
        return Vec::new();
    };
    let mut theirs: BTreeSet<EventId> = BTreeSet::new();
    for head in heads {
        if log.contains(*head) {
            theirs.extend(log.past(*head));
            theirs.insert(*head);
        }
    }
    log.canonical()
        .into_iter()
        .filter(|id| !theirs.contains(id))
        .collect()
}

/// What `heads` show the other side holds: the events the replica holds
/// in their past, the stubs those events and the heads name, and the
/// heads.
fn reach(log: &Log, heads: &[EventId]) -> BTreeSet<EventId> {
    let mut reached: BTreeSet<EventId> = BTreeSet::new();
    for head in heads {
        if log.contains(*head) {
            reached.extend(log.past(*head));
        }
        if log.contains(*head) || log.stub(*head).is_some() {
            reached.insert(*head);
        }
    }
    let stubbed: Vec<EventId> = reached
        .iter()
        .filter_map(|id| log.event(*id))
        .flat_map(|event| event.parents().iter().copied())
        .filter(|parent| log.stub(*parent).is_some())
        .collect();
    reached.extend(stubbed);
    reached
}

/// IDs in canonical order, space events first, each after its parents
/// among them.
fn ordered(log: &Log, ids: Vec<EventId>) -> Vec<EventId> {
    let wanted: BTreeSet<EventId> = ids.into_iter().collect();
    let canonical: Vec<EventId> = log
        .canonical()
        .into_iter()
        .filter(|id| wanted.contains(id))
        .collect();
    let (space, other): (Vec<EventId>, Vec<EventId>) = canonical
        .into_iter()
        .partition(|id| log.event(*id).is_some_and(|e| e.kind() == kind::SPACE));
    // A space event whose parents among these are not all space events
    // keeps its canonical place after them, so it can be placed on arrival.
    let space_set: BTreeSet<EventId> = space.iter().copied().collect();
    let mut first = Vec::new();
    let mut rest = Vec::new();
    let mut deferred: BTreeSet<EventId> = BTreeSet::new();
    for id in &space {
        let event = log.event(*id).expect("placed");
        let blocked = event
            .parents()
            .iter()
            .any(|p| (wanted.contains(p) && !space_set.contains(p)) || deferred.contains(p));
        if blocked {
            deferred.insert(*id);
        } else {
            first.push(*id);
        }
    }
    let mut remaining: Vec<EventId> = log
        .canonical()
        .into_iter()
        .filter(|id| other.contains(id) || deferred.contains(id))
        .collect();
    rest.append(&mut remaining);
    first.extend(rest);
    first
}
