//! Cuts: the checkpoints an event follows (events.md, 3.11 Cuts).
//!
//! A **checkpoint** is a space event whose roster part is of type 2
//! (roster.md, "Checkpoints"). Only a replica that opens a space event knows
//! whether it is one, so this module asks a [`Checkpoints`] for that and
//! knows nothing else of the roster. An event's `cuts` (envelope key 7)
//! name the checkpoints it follows, so that any party, a peer included,
//! reads from the envelope alone which checkpoints are in an event's past.
//!
//! - **Order among checkpoints.** Checkpoint `x` is **at or before**
//!   checkpoint `y` when `x = y`, or `x` is among the checkpoints `y`'s cuts
//!   reach ([`at_or_before`]). The checkpoints an event's cuts **reach** are
//!   its cuts and, for each, the checkpoints that checkpoint's cuts reach
//!   ([`reach`]).
//! - **What a parent gives.** A parent gives an event itself, when it is a
//!   checkpoint, and each cut it **hands down** ([`hands_down`]): all the
//!   cuts it declares, when each is one that one of its own parents gives
//!   it or a checkpoint that one of those reaches, and none otherwise. An
//!   event that declares an ID no parent gives hands down nothing.
//! - **What an event declares.** An event's `cuts` hold exactly the maximal
//!   checkpoints, under that order, among what its parents give; none when
//!   there is none ([`expected`]). An event whose `cuts` are anything else
//!   is void (`BadCuts`, [`check`]): one that declares an ID no parent
//!   gives is void whether or not the party holds what the ID names.
//!   The check waits until each parent's envelope is held (placed, or
//!   fetched and witnessed), each parent that is a space event is opened,
//!   and each space event a parent's own cut comes from is opened; until
//!   then the event is pending.
//! - **A parent held as a stub** (units.md, "Stubs") gives the cuts its
//!   stub carries ([`Stub::cuts`](crate::Stub::cuts)): in a snapshot
//!   unit, those the event declares, of an event that hands them all
//!   down; in a space snapshot, those it hands down. A stub stands only
//!   for a unit or an event of an ignorable kind, never for a checkpoint,
//!   so the stub alone answers for the parent. A checkpoint envelope kept
//!   beside the events hands down all it declares, and so does an event
//!   one of whose parents the party neither holds, keeps nor dropped: what
//!   backs their cuts cannot be read.
//! - **A parent the party dropped** after a checkpoint took effect
//!   ([`HeldEnvelopes::dropped`]) is in that checkpoint's past, so all it
//!   could give is a checkpoint of that past. As the party drops an event
//!   it records what that event gives an event that names it as a parent,
//!   read as above from what it holds then ([`HeldEnvelopes::dropped_gave`]):
//!   the event itself for a checkpoint, otherwise the cuts it hands down.
//!   A parent it dropped gives exactly what it recorded, whenever the
//!   event that names it arrives. One it dropped without such a record
//!   gives each cut the event declares whose envelope the party keeps
//!   alone, and nothing else. The check never waits for a dropped parent
//!   (roster.md, 3.15.6 Forgetting, and starting from a checkpoint). A
//!   newcomer counts as dropped, without a record, a parent a peer answers
//!   `Missing` for.
//! - **The wait ends.** A checkpoint a placed event is or hands down is in
//!   that event's causal past, so the party holds it, dropped it, or
//!   fetched it while placing the event. One that is none of these is in no
//!   parent's past and reaches nothing ([`HeldEnvelopes::placed`]; events.md, 3.11 Cuts,
//!   "Ordering needs envelopes"; roster.md, 3.15.6, "Envelopes it
//!   fetches"). Only what a placed event hands down settles so: what a
//!   witnessed event, a kept envelope or a stub gives still waits for what
//!   it names, but for the kept envelope of a checkpoint the party dropped
//!   with a record, which it placed before it dropped it.
//! - **What is read once.** Where each held event's cuts come from does not
//!   change as other events arrive, so a [`Log`] keeps it in memory and the
//!   check reads it once per event, not by walking the log; only whether
//!   the IDs it names are checkpoints is asked each time. A reading that an
//!   event hands down nothing, or that waits, depends on which events the
//!   reader counts as checkpoints, so the log does not keep it: a [`Pass`]
//!   keeps every reading made through it, for one judgement under one
//!   reader, so that the check reads each event once per judgement.
//! - **Following.** An event **follows** checkpoint `c` when its cuts reach
//!   `c` ([`follows`]), read from the cuts it declares. A party that
//!   holds the event only as a stub reads it from the cuts the stub
//!   carries ([`stub_follows`]): none, for an event that declares an ID no
//!   parent gives, which is void wherever it is held in full.
//! - At most [`MAX_CUTS`] cuts: a writer that would declare more first waits
//!   for one of the checkpoints it follows to take effect or be voided
//!   (roster.md, "Checkpoints").
//!
//! The check runs after placement (events.md, 3.2 Placement and order) and
//! after the replica opened the space events among the parents (events.md,
//! 3.10 Handing an event to its kind): decoding checks only the shape of
//! `cuts` (events.md, 3.1 Decoding an event, steps 11 and 12).
//!
//! # Ordering needs envelopes
//!
//! [`reach`] walks the cuts of the checkpoints it reaches through their
//! envelopes, which a [`HeldEnvelopes`] gives: the events a party holds,
//! and the envelopes of checkpoints it keeps after it forgot the events
//! around them ([`HeldEnvelopes::kept_envelope`]). A replica keeps the
//! envelope of every checkpoint its kept checkpoint's cuts reach, and of
//! every checkpoint of the forgotten past that an event it keeps declares
//! (roster.md, 3.15.6 Forgetting, and starting from a checkpoint), and a
//! space snapshot hands a newcomer those envelopes (units.md, "The space
//! snapshot", key 14). A walk that needs the envelope of a checkpoint the
//! party neither holds nor keeps is pending, never void: it names that
//! checkpoint, which the party fetches. A checkpoint a placed event
//! declares is the exception above: the party dropped it or never will
//! hold it, and the walk goes no further below it.

use crate::EventClass;
use crate::decode::Event;
use crate::envelope::EventId;
use crate::kind;
use crate::log::Log;
use frasil_base::ErrorClass;
use frasil_base::collect::CollectMap;
use std::collections::{BTreeMap, BTreeSet};

/// The most cuts an event may declare.
pub const MAX_CUTS: usize = 4;

/// The cuts an event declares, or those a stub carries (units.md,
/// "Stubs"): none, or 1 to [`MAX_CUTS`] event IDs, strictly ascending. It
/// is `Copy`, so that a stub stays one.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cuts {
    len: u8,
    ids: [EventId; MAX_CUTS],
}

impl Cuts {
    /// No cuts: an event whose past holds no checkpoint.
    pub const NONE: Self = Self {
        len: 0,
        ids: [EventId([0; 32]); MAX_CUTS],
    };

    /// The cuts these IDs give, if they are at most [`MAX_CUTS`] IDs,
    /// strictly ascending; an empty slice gives [`Cuts::NONE`].
    pub fn new(ids: &[EventId]) -> Option<Self> {
        if ids.len() > MAX_CUTS || !ids.windows(2).all(|pair| pair[0] < pair[1]) {
            return None;
        }
        let mut out = Self::NONE;
        out.ids[..ids.len()].copy_from_slice(ids);
        out.len = u8::try_from(ids.len()).ok()?;
        Some(out)
    }

    /// The cuts an event declares in its envelope.
    pub fn of(event: &Event) -> Self {
        // Decoding admits 1 to 4 IDs, strictly ascending.
        Self::new(event.cuts()).unwrap_or(Self::NONE)
    }

    /// The IDs, strictly ascending.
    pub fn as_slice(&self) -> &[EventId] {
        &self.ids[..usize::from(self.len)]
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl core::ops::Deref for Cuts {
    type Target = [EventId];

    fn deref(&self) -> &[EventId] {
        self.as_slice()
    }
}

impl core::fmt::Debug for Cuts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.as_slice()).finish()
    }
}

impl Default for Cuts {
    fn default() -> Self {
        Self::NONE
    }
}

/// What a party holds of the events [`reach`] and [`expected`] read: the
/// envelopes of the events it holds, the envelopes of the checkpoints it
/// keeps beyond them, and the stubs it holds.
///
/// A [`Log`] holds its placed and witnessed events, the checkpoint
/// envelopes it keeps ([`Log::keep_envelope`]) and its stubs. A peer, or a
/// layer that keeps envelopes of its own, implements it over what it holds.
pub trait HeldEnvelopes {
    /// The event with this ID, if its envelope is held: placed, or fetched
    /// and witnessed.
    fn held_envelope(&self, id: EventId) -> Option<&Event>;

    /// The envelope of a checkpoint the party keeps although it does not
    /// hold the event as placed or witnessed (events.md, 3.11 Cuts,
    /// "Ordering needs envelopes"). None by default.
    fn kept_envelope(&self, id: EventId) -> Option<&Event> {
        let _ = id;
        None
    }

    /// The cuts a held stub of this event carries (units.md, "Stubs"), if
    /// the party holds a stub of it that counts. None by default.
    fn stub_cuts(&self, id: EventId) -> Option<Cuts> {
        let _ = id;
        None
    }

    /// Whether the party dropped this event when it forgot the past of its
    /// kept checkpoint, and keeps only its ID (roster.md, 3.15.6
    /// Forgetting, and starting from a checkpoint), or, as a newcomer,
    /// fetched it and was answered `Missing` by a peer that truncated it.
    /// Such a parent gives what the party recorded for it
    /// ([`HeldEnvelopes::dropped_gave`]) and never holds the check pending.
    /// False by default.
    fn dropped(&self, id: EventId) -> bool {
        let _ = id;
        false
    }

    /// What a parent the party dropped gives an event that names it, as
    /// the party recorded it when it dropped it (events.md, 3.11 Cuts, "A
    /// parent the replica dropped"; at-rest.md, the `dropped` table, key
    /// 4): the parent itself, for a checkpoint, otherwise the cuts it
    /// hands down, none when it gives nothing. `None` for an event the
    /// party did not drop, and for one it dropped without that record, such
    /// as one a peer answered `Missing` for. None by default.
    fn dropped_gave(&self, id: EventId) -> Option<Cuts> {
        let _ = id;
        None
    }

    /// Whether the party placed this event (events.md, 3.2 Placement and
    /// order): its whole past is then held, dropped or stubbed, so a
    /// checkpoint it is or hands down whose envelope the party neither holds,
    /// keeps nor dropped is in no parent's past and reaches nothing,
    /// instead of holding a check pending (events.md, 3.11 Cuts, "Ordering
    /// needs envelopes"). False by default: a party that cannot tell waits.
    /// A [`Log`] answers true for an event placed on parents it placed or
    /// dropped; a layer over a log forwards to it.
    fn placed(&self, id: EventId) -> bool {
        let _ = id;
        false
    }

    /// The envelope this party reads an event's cuts from: held, or kept.
    fn envelope(&self, id: EventId) -> Option<&Event> {
        self.held_envelope(id).or_else(|| self.kept_envelope(id))
    }

    /// The log these answers are, when every answer about any event is the
    /// log's own: what each held event hands down ([`hands_down`]) is then
    /// read once and kept in the log for every later check. None by
    /// default: each call reads it afresh.
    fn log(&self) -> Option<&Log> {
        None
    }

    /// Whether the party holds nothing at all, as a layer that keeps no
    /// envelopes of its own beside a log passes. False by default.
    fn holds_none(&self) -> bool {
        false
    }
}

impl HeldEnvelopes for Log {
    fn held_envelope(&self, id: EventId) -> Option<&Event> {
        self.event(id).or_else(|| self.witnessed(id))
    }

    fn kept_envelope(&self, id: EventId) -> Option<&Event> {
        self.kept_envelope_of(id)
    }

    fn stub_cuts(&self, id: EventId) -> Option<Cuts> {
        self.stub(id).map(|stub| stub.cuts)
    }

    fn dropped(&self, id: EventId) -> bool {
        self.is_dropped(id)
    }

    fn dropped_gave(&self, id: EventId) -> Option<Cuts> {
        Log::dropped_gave(self, id)
    }

    /// A placed event whose parents are each placed or dropped: one placed
    /// on a stub or a witness rests on a past the log does not hold, and
    /// its declarations still wait for what they name.
    fn placed(&self, id: EventId) -> bool {
        self.event(id).is_some_and(|event| {
            event
                .parents()
                .iter()
                .all(|&parent| self.contains(parent) || self.is_dropped(parent))
        })
    }

    fn log(&self) -> Option<&Log> {
        Some(self)
    }
}

impl HeldEnvelopes for BTreeMap<EventId, Event> {
    fn held_envelope(&self, id: EventId) -> Option<&Event> {
        self.get(&id)
    }

    fn holds_none(&self) -> bool {
        self.is_empty()
    }
}

impl<T: HeldEnvelopes + ?Sized> HeldEnvelopes for &T {
    fn held_envelope(&self, id: EventId) -> Option<&Event> {
        (**self).held_envelope(id)
    }

    fn kept_envelope(&self, id: EventId) -> Option<&Event> {
        (**self).kept_envelope(id)
    }

    fn stub_cuts(&self, id: EventId) -> Option<Cuts> {
        (**self).stub_cuts(id)
    }

    fn dropped(&self, id: EventId) -> bool {
        (**self).dropped(id)
    }

    fn dropped_gave(&self, id: EventId) -> Option<Cuts> {
        (**self).dropped_gave(id)
    }

    fn placed(&self, id: EventId) -> bool {
        (**self).placed(id)
    }

    fn log(&self) -> Option<&Log> {
        (**self).log()
    }

    fn holds_none(&self) -> bool {
        (**self).holds_none()
    }
}

/// A [`HeldEnvelopes`] and checkpoint envelopes kept beside it: what a
/// party that keeps envelopes of its own, such as a newcomer handed a
/// snapshot's cut chain, reads through.
#[derive(Debug, Clone, Copy)]
pub struct WithKept<'a, H: ?Sized> {
    /// What the party holds.
    pub held: &'a H,
    /// The checkpoint envelopes it keeps, by ID.
    pub kept: &'a BTreeMap<EventId, Event>,
}

impl<H: HeldEnvelopes + ?Sized> HeldEnvelopes for WithKept<'_, H> {
    fn held_envelope(&self, id: EventId) -> Option<&Event> {
        self.held.held_envelope(id)
    }

    fn kept_envelope(&self, id: EventId) -> Option<&Event> {
        self.held.kept_envelope(id).or_else(|| self.kept.get(&id))
    }

    fn stub_cuts(&self, id: EventId) -> Option<Cuts> {
        self.held.stub_cuts(id)
    }

    fn dropped(&self, id: EventId) -> bool {
        self.held.dropped(id)
    }

    fn dropped_gave(&self, id: EventId) -> Option<Cuts> {
        self.held.dropped_gave(id)
    }

    fn placed(&self, id: EventId) -> bool {
        self.held.placed(id)
    }

    /// The log's, while no envelope is kept beside it.
    fn log(&self) -> Option<&Log> {
        if self.kept.is_empty() {
            self.held.log()
        } else {
            None
        }
    }
}

/// Which space events are checkpoints: what the roster layer knows once it
/// opens a space event's body (roster.md, "Checkpoints"), and the only
/// thing the cuts check needs from it.
///
/// It is asked only about an event that [`may_be_checkpoint`]: a space
/// event other than a genesis. Every other event is no checkpoint.
pub trait Checkpoints {
    /// `Some(true)` when the space event is a checkpoint (its roster part
    /// is of type 2), `Some(false)` when it is not, and `None` while the
    /// replica has not opened it: the cuts of an event that names it as a
    /// parent are then pending.
    fn is_checkpoint(&self, event: &Event) -> Option<bool>;
}

/// A closure answers for each space event.
impl<F: Fn(&Event) -> Option<bool>> Checkpoints for F {
    fn is_checkpoint(&self, event: &Event) -> Option<bool> {
        self(event)
    }
}

/// Exactly these events are checkpoints, and every other space event is
/// opened and is not one.
impl Checkpoints for BTreeSet<EventId> {
    fn is_checkpoint(&self, event: &Event) -> Option<bool> {
        Some(self.contains(&event.id()))
    }
}

/// No space event is a checkpoint: a log in which none was ever signed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoCheckpoints;

impl Checkpoints for NoCheckpoints {
    fn is_checkpoint(&self, _: &Event) -> Option<bool> {
        Some(false)
    }
}

/// Whether an event may be a checkpoint: a space event other than a
/// genesis. Only opening its body tells whether it is one.
pub fn may_be_checkpoint(event: &Event) -> bool {
    event.kind() == kind::SPACE && !event.is_genesis()
}

/// Whether what an event declares is settled: the party placed it
/// ([`HeldEnvelopes::placed`]), or dropped it and recorded what it gives
/// ([`HeldEnvelopes::dropped_gave`]), which it does only of an event it
/// placed. A cut such an event declares whose envelope the party neither
/// holds nor keeps then reaches nothing (events.md, 3.11 Cuts, "Ordering
/// needs envelopes").
fn settles(held: &(impl HeldEnvelopes + ?Sized), id: EventId) -> bool {
    held.placed(id) || held.dropped_gave(id).is_some()
}

/// A walk of the cuts from some checkpoints: what it reached, and the
/// reached checkpoints whose envelope the party neither holds nor keeps,
/// below which it could not go.
struct Walk {
    reached: BTreeSet<EventId>,
    missing: BTreeSet<EventId>,
}

/// Walks down from `cuts`. `settled` says that a placed event declares
/// them: a cut whose envelope the party neither holds nor keeps then
/// reaches nothing, as does one the party dropped; below a placed
/// checkpoint the same holds of its own cuts.
fn walk(held: &(impl HeldEnvelopes + ?Sized), cuts: &[EventId], settled: bool) -> Walk {
    let mut reached = BTreeSet::new();
    let mut missing = BTreeSet::new();
    let mut stack: Vec<(EventId, bool)> = cuts.iter().map(|&cut| (cut, settled)).collect();
    while let Some((cut, settled)) = stack.pop() {
        if !reached.insert(cut) {
            // Reached again from a placed event: no longer waited for.
            if settled {
                missing.remove(&cut);
            }
            continue;
        }
        match held.envelope(cut) {
            Some(event) => {
                let below = settles(held, cut);
                stack.extend(
                    event
                        .cuts()
                        .iter()
                        .copied()
                        .filter(|c| !reached.contains(c) || (below && missing.contains(c)))
                        .map(|c| (c, below)),
                );
            }
            None if settled || held.dropped(cut) => {}
            None => {
                missing.insert(cut);
            }
        }
    }
    Walk { reached, missing }
}

/// The checkpoints these cuts reach: the cuts and, for each, the
/// checkpoints its own cuts reach, read from the envelopes `held` gives.
///
/// # Errors
///
/// The reached checkpoints whose envelope `held` neither holds nor keeps,
/// strictly ascending: the walk is pending until they are fetched.
pub fn reach(
    held: &(impl HeldEnvelopes + ?Sized),
    cuts: &[EventId],
) -> Result<BTreeSet<EventId>, Vec<EventId>> {
    let walk = walk(held, cuts, false);
    if walk.missing.is_empty() {
        Ok(walk.reached)
    } else {
        Err(walk.missing.into_iter().collect())
    }
}

/// Whether `target` is among the checkpoints these cuts reach: yes as soon
/// as the walk finds it, no only once the walk is complete.
fn reaches(
    held: &(impl HeldEnvelopes + ?Sized),
    cuts: &[EventId],
    settled: bool,
    target: EventId,
) -> Result<bool, Vec<EventId>> {
    let walk = walk(held, cuts, settled);
    if walk.reached.contains(&target) {
        Ok(true)
    } else if walk.missing.is_empty() {
        Ok(false)
    } else {
        Err(walk.missing.into_iter().collect())
    }
}

/// Whether checkpoint `x` is at or before checkpoint `y`: `x = y`, or `y`'s
/// cuts reach `x`.
///
/// # Errors
///
/// The checkpoints whose envelopes the answer waits for: `y`'s, or those of
/// checkpoints its cuts reach, that `held` neither holds nor keeps.
pub fn at_or_before(
    held: &(impl HeldEnvelopes + ?Sized),
    x: EventId,
    y: EventId,
) -> Result<bool, Vec<EventId>> {
    if x == y {
        return Ok(true);
    }
    let Some(later) = held.envelope(y) else {
        return Err(vec![y]);
    };
    reaches(held, later.cuts(), settles(held, y), x)
}

/// Whether checkpoints `x` and `y` are concurrent: neither is at or before
/// the other.
///
/// # Errors
///
/// As [`at_or_before`], for either order.
pub fn concurrent(
    held: &(impl HeldEnvelopes + ?Sized),
    x: EventId,
    y: EventId,
) -> Result<bool, Vec<EventId>> {
    let one = at_or_before(held, x, y);
    let other = at_or_before(held, y, x);
    match (one, other) {
        (Ok(true), _) | (_, Ok(true)) => Ok(false),
        (Ok(false), Ok(false)) => Ok(true),
        (Err(a), Err(b)) => Err(a
            .into_iter()
            .chain(b)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()),
        (Err(missing), Ok(false)) | (Ok(false), Err(missing)) => Err(missing),
    }
}

/// Whether `event` follows checkpoint `c`: its cuts reach `c`. It reads the
/// event's envelope, and the envelopes of the checkpoints it reaches.
///
/// # Errors
///
/// The checkpoints whose envelopes the answer waits for, when the walk has
/// not found `c` and could not go below them.
pub fn follows(
    held: &(impl HeldEnvelopes + ?Sized),
    event: &Event,
    c: EventId,
) -> Result<bool, Vec<EventId>> {
    reaches(held, event.cuts(), held.placed(event.id()), c)
}

/// Whether an event the party holds only as a stub follows checkpoint `c`:
/// the cuts its stub carries reach `c` (roster.md, 3.15.1 What follows a
/// checkpoint), as they are what that parent contributes to the cuts check.
/// A stub that carries none follows nothing. A stub's cuts are its
/// signer's word, so they settle nothing: a cut whose envelope the party
/// neither holds, keeps nor dropped holds the answer pending.
///
/// # Errors
///
/// The checkpoints whose envelopes the answer waits for, when the walk has
/// not found `c` and could not go below them.
pub fn stub_follows(
    held: &(impl HeldEnvelopes + ?Sized),
    cuts: &Cuts,
    c: EventId,
) -> Result<bool, Vec<EventId>> {
    reaches(held, cuts, false, c)
}

/// The maximal checkpoints among `found`, under at or before, strictly
/// ascending.
///
/// A member `x` is maximal unless another member's cuts reach it. A member
/// `y` whose walk stopped short could still reach `x`, unless `x` reaches
/// `y`: event IDs are hashes, so no two checkpoints reach each other.
///
/// # Errors
///
/// The checkpoints whose envelopes the answer waits for, strictly
/// ascending: those of members, or of checkpoints below them, without
/// which some member's place is unknown.
pub fn maximal(
    held: &(impl HeldEnvelopes + ?Sized),
    found: &BTreeSet<EventId>,
) -> Result<Vec<EventId>, Vec<EventId>> {
    maximal_settled(held, found, &BTreeSet::new())
}

/// [`maximal`], where a member in `settled` is one a placed event is or
/// declares: without its envelope, it reaches nothing.
fn maximal_settled(
    held: &(impl HeldEnvelopes + ?Sized),
    found: &BTreeSet<EventId>,
    settled: &BTreeSet<EventId>,
) -> Result<Vec<EventId>, Vec<EventId>> {
    if found.len() < 2 {
        return Ok(found.iter().copied().collect());
    }
    // Each member's walk below it, or none when its envelope is not held
    // and its place is not settled.
    let walks: BTreeMap<EventId, Option<Walk>> = found
        .iter()
        .map(|&y| {
            let walk = match held.envelope(y) {
                Some(event) => Some(walk(held, event.cuts(), settles(held, y))),
                None if settled.contains(&y) || held.dropped(y) => Some(Walk {
                    reached: BTreeSet::new(),
                    missing: BTreeSet::new(),
                }),
                None => None,
            };
            (y, walk)
        })
        .collect_map();
    let mut out = Vec::new();
    let mut missing = BTreeSet::new();
    for &x in found {
        let below = walks
            .iter()
            .any(|(&y, walk)| y != x && walk.as_ref().is_some_and(|w| w.reached.contains(&x)));
        if below {
            continue;
        }
        let own = walks[&x].as_ref();
        let mut known = true;
        for (&y, walk) in &walks {
            if y == x || own.is_some_and(|w| w.reached.contains(&y)) {
                continue;
            }
            match walk {
                None => {
                    known = false;
                    missing.insert(y);
                }
                Some(w) if !w.missing.is_empty() => {
                    known = false;
                    missing.extend(w.missing.iter().copied());
                }
                Some(_) => {}
            }
        }
        if known {
            out.push(x);
        }
    }
    if missing.is_empty() {
        Ok(out)
    } else {
        Err(missing.into_iter().collect())
    }
}

/// The cuts an event with these parents declares (events.md, 3.11 Cuts):
/// the maximal checkpoints among what the parents give, strictly
/// ascending; empty when there is none. A parent gives the event itself,
/// when it is a checkpoint, and each cut it hands down ([`hands_down`]). A
/// parent held only as a stub gives the cuts its stub carries, a kept
/// checkpoint envelope all it declares, and a parent the party dropped
/// what it recorded for it, or nothing without a record. A writer sets
/// [`Envelope::cuts`](crate::Envelope::cuts) to them.
///
/// # Errors
///
/// What the answer waits for, in ascending order: the parents whose
/// envelope is not held, that have no stub and that the party did not
/// drop, and the space events among them, or among those that a parent
/// hands down, whose body `checkpoints` has not opened; once those are
/// read, the checkpoints whose envelopes ordering them needs and that the
/// party neither holds nor keeps. The answer is pending until they are.
pub fn expected(
    held: &(impl HeldEnvelopes + ?Sized),
    checkpoints: &(impl Checkpoints + ?Sized),
    parents: &[EventId],
) -> Result<Vec<EventId>, Vec<EventId>> {
    let given = given(
        &mut Store::of(held, &mut Pass::new()),
        held,
        checkpoints,
        parents,
    )?;
    maximal_settled(held, &given.found, &given.settled)
}

/// The cuts a held event **hands down** to the events that cite it
/// (events.md, 3.11 Cuts): all the cuts it declares, when one of its own
/// parents gives it each of them, as the checkpoint that parent is or as a
/// cut that parent hands down in turn, or a checkpoint so given reaches
/// it. An event that declares any other ID, whether or not that ID names
/// an event, hands down nothing: the ID stops at the event that declares
/// it, and so does all else the event declares.
///
/// What gives a cut is read from the event's parents as the party holds
/// them: a parent held as a stub gives the cuts its stub carries, a kept
/// checkpoint envelope gives itself and all it declares, and a parent the
/// party dropped gives what it recorded for it ([`HeldEnvelopes::dropped_gave`]),
/// and without a record each cut the event declares whose envelope the
/// party keeps alone. An event one of whose parents the party
/// neither holds, keeps, stubs nor dropped, as a partial replica holds a
/// witness, hands down all it declares. An event the party does not hold
/// hands down nothing.
///
/// # Errors
///
/// What the answer waits for, strictly ascending: the space events not
/// opened yet that one of the event's lineage cites and declares, and the
/// checkpoints whose envelopes a walk below a given cut needs.
pub fn hands_down(
    held: &(impl HeldEnvelopes + ?Sized),
    checkpoints: &(impl Checkpoints + ?Sized),
    id: EventId,
) -> Result<Vec<EventId>, Vec<EventId>> {
    hands_down_in(&mut Pass::new(), held, checkpoints, id)
}

/// [`hands_down`], with the readings `pass` holds and keeping those it
/// makes there.
///
/// # Errors
///
/// As [`hands_down`].
pub fn hands_down_in(
    pass: &mut Pass,
    held: &(impl HeldEnvelopes + ?Sized),
    checkpoints: &(impl Checkpoints + ?Sized),
    id: EventId,
) -> Result<Vec<EventId>, Vec<EventId>> {
    let read = Store::of(held, pass).handed(held, checkpoints, id);
    if read.waits.is_empty() {
        Ok(read.cuts)
    } else {
        Err(read.waits.into_iter().collect())
    }
}

/// What an event the party does not hold would hand down, were it held
/// beside what the party holds ([`hands_down`]): what a replica records for
/// an event of the past it forgot that reaches it again and that it drops
/// as it arrives (events.md, 3.11 Cuts, "A parent the replica dropped"),
/// read from its envelope and from what the party holds of its parents.
///
/// # Errors
///
/// As [`hands_down`].
pub fn hands_down_beside(
    held: &(impl HeldEnvelopes + ?Sized),
    checkpoints: &(impl Checkpoints + ?Sized),
    event: &Event,
) -> Result<Vec<EventId>, Vec<EventId>> {
    let beside = Beside { held, event };
    hands_down(&beside, checkpoints, event.id())
}

/// What a party holds, and one event beside it: a reading through it is
/// kept in no log.
struct Beside<'a, H: ?Sized> {
    held: &'a H,
    event: &'a Event,
}

impl<H: HeldEnvelopes + ?Sized> HeldEnvelopes for Beside<'_, H> {
    fn held_envelope(&self, id: EventId) -> Option<&Event> {
        if id == self.event.id() {
            Some(self.event)
        } else {
            self.held.held_envelope(id)
        }
    }

    fn kept_envelope(&self, id: EventId) -> Option<&Event> {
        self.held.kept_envelope(id)
    }

    fn stub_cuts(&self, id: EventId) -> Option<Cuts> {
        self.held.stub_cuts(id)
    }

    fn dropped(&self, id: EventId) -> bool {
        id != self.event.id() && self.held.dropped(id)
    }

    fn dropped_gave(&self, id: EventId) -> Option<Cuts> {
        if id == self.event.id() {
            None
        } else {
            self.held.dropped_gave(id)
        }
    }

    fn placed(&self, id: EventId) -> bool {
        id != self.event.id() && self.held.placed(id)
    }
}

/// Whether what an event's parents give it rests on a parent the party
/// does not hold whole: one of its parents is held only as a stub, kept
/// only as an envelope, dropped or not held at all, or is an event whose
/// reading of what it hands down rests on such a parent in turn
/// ([`hands_down`]). A replica that forgot reads such an event's cuts from
/// what it keeps of its past, the record of a dropped parent included, and
/// not from the parents themselves (roster.md, 3.15.6, "A rival").
pub fn given_rests_on_what_is_not_held(
    held: &(impl HeldEnvelopes + ?Sized),
    checkpoints: &(impl Checkpoints + ?Sized),
    event: &Event,
) -> bool {
    given_rests_on_what_is_not_held_in(&mut Pass::new(), held, checkpoints, event)
}

/// [`given_rests_on_what_is_not_held`], with the readings `pass` holds and
/// keeping those it makes there.
pub fn given_rests_on_what_is_not_held_in(
    pass: &mut Pass,
    held: &(impl HeldEnvelopes + ?Sized),
    checkpoints: &(impl Checkpoints + ?Sized),
    event: &Event,
) -> bool {
    let mut store = Store::of(held, pass);
    event.parents().iter().any(|&parent| {
        held.held_envelope(parent).is_none() || store.handed(held, checkpoints, parent).provisional
    })
}

/// The cuts an event declares that a parent the party dropped, and
/// recorded nothing for, gave it (roster.md, 3.15.6 Forgetting, and
/// starting from a checkpoint): what such a parent gave is a checkpoint of
/// the forgotten past, whose envelope the party keeps alone when an event
/// it keeps declares it, so each cut the event declares that is such an
/// envelope is one. An ID the party merely dropped is none: a unit's, or
/// one that names no checkpoint. None for an event each parent of which
/// the party holds, keeps, stubs, or dropped with a record
/// ([`HeldEnvelopes::dropped_gave`]), which gives what it says.
fn of_the_forgotten_past<'a>(
    held: &'a (impl HeldEnvelopes + ?Sized),
    event: &'a Event,
) -> impl Iterator<Item = EventId> + 'a {
    let lost = event.parents().iter().any(|&parent| {
        held.held_envelope(parent).is_none()
            && held.stub_cuts(parent).is_none()
            && held.kept_envelope(parent).is_none()
            && held.dropped(parent)
            && held.dropped_gave(parent).is_none()
    });
    event.cuts().iter().copied().filter(move |&cut| {
        lost && held.held_envelope(cut).is_none() && held.kept_envelope(cut).is_some()
    })
}

/// What the parents of an event give its cuts.
struct Given {
    /// The checkpoints among the parents and the cuts the parents hand
    /// down.
    found: BTreeSet<EventId>,
    /// Those of them a placed parent is or hands down.
    settled: BTreeSet<EventId>,
}

/// The checkpoints among the parents and the cuts the parents hand down
/// ([`hands_down`]), and those of them a placed parent is or hands down.
fn given(
    store: &mut Store<'_, '_>,
    held: &(impl HeldEnvelopes + ?Sized),
    checkpoints: &(impl Checkpoints + ?Sized),
    parents: &[EventId],
) -> Result<Given, Vec<EventId>> {
    let mut found = BTreeSet::new();
    let mut settled = BTreeSet::new();
    let mut wanted = BTreeSet::new();
    for &parent in parents {
        let event = match held.held_envelope(parent) {
            Some(event) => event,
            None => {
                // A stub stands for a unit or an ignorable event, never a
                // checkpoint: it gives the parent's cuts and nothing else.
                if let Some(cuts) = held.stub_cuts(parent) {
                    found.extend(cuts.iter().copied());
                    continue;
                }
                // A dropped parent is in the kept checkpoint's past and is
                // never waited for: it gives what the party recorded for it
                // as it dropped it, whether or not the party keeps its
                // envelope.
                if let Some(gave) = held.dropped_gave(parent) {
                    found.extend(gave.iter().copied());
                    continue;
                }
                match held.kept_envelope(parent) {
                    // A replica that forgot keeps the envelope of a
                    // checkpoint and of nothing else, and no longer holds
                    // the body that would tell: the parent is a
                    // checkpoint, and nobody is asked. A newcomer counts
                    // those it keeps of the envelopes its space snapshot
                    // handed it the same way. A kept checkpoint envelope
                    // hands down all it declares: the party keeps it
                    // because a correct cut names it.
                    Some(event) => {
                        found.insert(parent);
                        found.extend(event.cuts().iter().copied());
                        continue;
                    }
                    // A parent dropped without a record is never waited
                    // for either, and gives nothing here
                    // ([`of_the_forgotten_past`]).
                    None if held.dropped(parent) => continue,
                    None => {
                        wanted.insert(parent);
                        continue;
                    }
                }
            }
        };
        if may_be_checkpoint(event) {
            match checkpoints.is_checkpoint(event) {
                Some(true) => {
                    found.insert(parent);
                }
                Some(false) => {}
                None => {
                    wanted.insert(parent);
                }
            }
        }
        let read = store.handed(held, checkpoints, parent);
        if !read.waits.is_empty() {
            wanted.extend(read.waits);
            continue;
        }
        if held.placed(parent) {
            settled.extend(read.cuts.iter().copied());
        }
        found.extend(read.cuts);
    }
    if wanted.is_empty() {
        Ok(Given { found, settled })
    } else {
        Err(wanted.into_iter().collect())
    }
}

/// What a held event hands down, as one call reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Handed {
    /// The cuts it hands down, strictly ascending: all it declares, or
    /// none.
    cuts: Vec<EventId>,
    /// Whether the reading rests on a parent the party does not hold: a
    /// stub, a kept checkpoint envelope, a dropped parent or one it
    /// neither holds, keeps nor dropped. It holds only until the log
    /// changes.
    provisional: bool,
    /// What the reading waits for; `cuts` is then empty.
    waits: BTreeSet<EventId>,
}

/// What a [`Log`] keeps of what its held events hand down, in memory
/// only: the events that hand down all they declare, each cut given by a
/// parent. That is a fact of an event's own past, so a reading that rests
/// on held events alone lasts until the log takes back a placed event; one
/// that rests on a stub, a kept envelope, a dropped event or a parent not
/// held lasts until the log changes at all. An event that hands down
/// nothing, or whose reading waits, is not kept here: a [`Pass`] keeps it
/// for one judgement. A log read back from rest starts with none; a clone
/// takes a copy.
#[derive(Default)]
pub(crate) struct Lineage(std::sync::Mutex<Readings>);

/// The readings, and the state of the log they were made in.
#[derive(Debug, Clone, Default)]
struct Readings {
    /// [`Log::taken_back`] when `lasting` was read.
    taken_back: u64,
    /// [`Log::revision`], [`Log::taken_back`] and [`Log::placed_count`]
    /// when `provisional` was read.
    stamp: (u64, u64, usize),
    lasting: BTreeSet<EventId>,
    provisional: BTreeSet<EventId>,
}

impl Lineage {
    fn lock(&self) -> std::sync::MutexGuard<'_, Readings> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The readings that still hold in `log` as it is now.
    fn current(&self, log: &Log) -> std::sync::MutexGuard<'_, Readings> {
        let mut readings = self.lock();
        if readings.taken_back != log.taken_back() {
            readings.lasting.clear();
            readings.taken_back = log.taken_back();
        }
        let stamp = (log.revision(), log.taken_back(), log.placed_count());
        if readings.stamp != stamp {
            readings.provisional.clear();
            readings.stamp = stamp;
        }
        readings
    }
}

impl Clone for Lineage {
    fn clone(&self) -> Self {
        Self(std::sync::Mutex::new(self.lock().clone()))
    }
}

/// Shows nothing of what is read: a log that read more is the same log.
impl core::fmt::Debug for Lineage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Lineage").finish_non_exhaustive()
    }
}

/// The readings of what events hand down that one judgement makes
/// (events.md, 3.11 Cuts): every reading made through it, those that an
/// event hands down nothing or that wait included, which the log does not
/// keep since they depend on which events the reader counts as
/// checkpoints. A pass holds while what the party holds and the reader's
/// answers do not change: a judgement keeps one for its length, under one
/// reader of one log, and a new judgement starts a new one. Over a log, a
/// pass lets go of what it holds when the log changes. Nothing tells a
/// pass that a party that is not a log holds something else, nor that
/// another reader asks: the caller starts a new pass then.
#[derive(Debug, Default)]
pub struct Pass {
    readings: BTreeMap<EventId, Handed>,
    /// [`Log::revision`], [`Log::taken_back`] and [`Log::placed_count`]
    /// when `readings` were made, over a log.
    stamp: Option<(u64, u64, usize)>,
    made: usize,
}

impl Pass {
    /// A pass that holds no reading yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many readings of what an event hands down were made through
    /// this pass: each event read once, unless the log changed meanwhile.
    #[must_use]
    pub fn readings_made(&self) -> usize {
        self.made
    }

    /// Lets go of the readings made over another state of `log`.
    fn over(&mut self, log: Option<&Log>) {
        let Some(log) = log else {
            return;
        };
        let stamp = Some((log.revision(), log.taken_back(), log.placed_count()));
        if self.stamp != stamp {
            self.readings.clear();
            self.stamp = stamp;
        }
    }
}

/// Where readings of what events hand down go: the log's own, when the
/// party's answers are the log's ([`HeldEnvelopes::log`]), and the pass,
/// which holds what the log does not keep.
struct Store<'a, 'p> {
    log: Option<std::sync::MutexGuard<'a, Readings>>,
    pass: &'p mut Pass,
}

impl<'a, 'p> Store<'a, 'p> {
    fn of(held: &'a (impl HeldEnvelopes + ?Sized), pass: &'p mut Pass) -> Self {
        let log = held.log();
        pass.over(log);
        Self {
            log: log.map(|log| log.lineage.current(log)),
            pass,
        }
    }

    /// Keeps a reading in the pass.
    fn keep(&mut self, id: EventId, read: Handed) {
        self.pass.made += 1;
        self.pass.readings.insert(id, read);
    }

    fn get(&self, held: &(impl HeldEnvelopes + ?Sized), id: EventId) -> Option<Handed> {
        if let Some(read) = self.pass.readings.get(&id) {
            return Some(read.clone());
        }
        let readings = self.log.as_ref()?;
        let provisional = if readings.lasting.contains(&id) {
            false
        } else if readings.provisional.contains(&id) {
            true
        } else {
            return None;
        };
        Some(Handed {
            cuts: held.held_envelope(id)?.cuts().to_vec(),
            provisional,
            waits: BTreeSet::new(),
        })
    }

    /// What a held event hands down, read depth first with a stack of its
    /// own, since the events that declare one checkpoint form a chain as
    /// long as the log after it. Each event is read once in a call, from
    /// the readings of those of its parents that declare one of its cuts.
    fn handed(
        &mut self,
        held: &(impl HeldEnvelopes + ?Sized),
        checkpoints: &(impl Checkpoints + ?Sized),
        id: EventId,
    ) -> Handed {
        let mut stack = vec![id];
        while let Some(&current) = stack.last() {
            if self.get(held, current).is_some() {
                stack.pop();
                continue;
            }
            let Some(event) = held.held_envelope(current) else {
                stack.pop();
                self.keep(
                    current,
                    Handed {
                        provisional: true,
                        ..Handed::default()
                    },
                );
                continue;
            };
            let cuts = event.cuts();
            if cuts.is_empty() {
                stack.pop();
                self.keep(current, Handed::default());
                continue;
            }
            let shares = |parent: &Event| parent.cuts().iter().any(|cut| cuts.contains(cut));
            let before = stack.len();
            for &parent in event.parents() {
                if let Some(envelope) = held.held_envelope(parent)
                    && shares(envelope)
                    && self.get(held, parent).is_none()
                {
                    stack.push(parent);
                }
            }
            if stack.len() != before {
                continue;
            }
            // The cuts a parent gives, and what that reading waits for.
            let mut given: BTreeSet<EventId> = BTreeSet::new();
            let mut waits: BTreeSet<EventId> = BTreeSet::new();
            let mut provisional = false;
            let mut unread = false;
            for &parent in event.parents() {
                if let Some(envelope) = held.held_envelope(parent) {
                    if cuts.contains(&parent) && may_be_checkpoint(envelope) {
                        match checkpoints.is_checkpoint(envelope) {
                            Some(true) => {
                                given.insert(parent);
                            }
                            Some(false) => {}
                            None => {
                                waits.insert(parent);
                            }
                        }
                    }
                    if shares(envelope)
                        && let Some(read) = self.get(held, parent)
                    {
                        provisional |= read.provisional;
                        waits.extend(read.waits);
                        given.extend(read.cuts.into_iter().filter(|cut| cuts.contains(cut)));
                    }
                    continue;
                }
                provisional = true;
                if let Some(stub) = held.stub_cuts(parent) {
                    given.extend(stub.iter().copied().filter(|cut| cuts.contains(cut)));
                } else if let Some(gave) = held.dropped_gave(parent) {
                    given.extend(gave.iter().copied().filter(|cut| cuts.contains(cut)));
                } else if let Some(kept) = held.kept_envelope(parent) {
                    given.extend(
                        kept.cuts()
                            .iter()
                            .chain([&parent])
                            .copied()
                            .filter(|cut| cuts.contains(cut)),
                    );
                } else if !held.dropped(parent) {
                    unread = true;
                }
            }
            given.extend(of_the_forgotten_past(held, event));
            let all = unread || cuts.iter().all(|cut| given.contains(cut));
            if all {
                stack.pop();
                // Each cut is given: the reading is a fact of the event's
                // past, and the log keeps it.
                match self.log.as_mut() {
                    Some(readings) if provisional => {
                        self.pass.made += 1;
                        readings.provisional.insert(current);
                    }
                    Some(readings) => {
                        self.pass.made += 1;
                        readings.lasting.insert(current);
                    }
                    None => {
                        self.keep(
                            current,
                            Handed {
                                cuts: cuts.to_vec(),
                                provisional,
                                waits: BTreeSet::new(),
                            },
                        );
                    }
                }
                continue;
            }
            // An ID no parent gives: the event hands down nothing, unless
            // each such ID is a checkpoint that one a parent gives reaches,
            // which is of the event's past as well. Everything the parents
            // give, the cuts the event does not declare included, is read
            // for that alone.
            let before = stack.len();
            for &parent in event.parents() {
                if let Some(envelope) = held.held_envelope(parent)
                    && !envelope.cuts().is_empty()
                    && self.get(held, parent).is_none()
                {
                    stack.push(parent);
                }
            }
            if stack.len() != before {
                continue;
            }
            stack.pop();
            let mut from = given.clone();
            for &parent in event.parents() {
                if let Some(envelope) = held.held_envelope(parent) {
                    if !cuts.contains(&parent) && may_be_checkpoint(envelope) {
                        match checkpoints.is_checkpoint(envelope) {
                            Some(true) => {
                                from.insert(parent);
                            }
                            Some(false) => {}
                            None => {
                                waits.insert(parent);
                            }
                        }
                    }
                    if let Some(read) = self.get(held, parent) {
                        provisional |= read.provisional;
                        waits.extend(read.waits);
                        from.extend(read.cuts);
                    }
                } else if let Some(stub) = held.stub_cuts(parent) {
                    from.extend(stub.iter().copied());
                } else if let Some(gave) = held.dropped_gave(parent) {
                    from.extend(gave.iter().copied());
                } else if let Some(kept) = held.kept_envelope(parent) {
                    from.extend(kept.cuts().iter().copied().chain([parent]));
                }
            }
            let mut read = Handed {
                cuts: Vec::new(),
                provisional,
                waits,
            };
            if read.waits.is_empty() {
                let from: Vec<EventId> = from.into_iter().collect();
                let below = walk(held, &from, held.placed(current));
                if cuts
                    .iter()
                    .all(|cut| given.contains(cut) || below.reached.contains(cut))
                {
                    read.cuts = cuts.to_vec();
                } else {
                    read.waits = below.missing;
                }
            }
            self.keep(current, read);
        }
        self.get(held, id).unwrap_or_default()
    }
}

/// What [`check`] found of an event's cuts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CutsCheck {
    /// The cuts are the ones the parents give.
    Correct,
    /// The cuts differ from the ones the parents give: the event is void
    /// (`BadCuts`, final).
    Bad,
    /// The check waits for these, strictly ascending (`Pending`): parents
    /// whose envelopes are not held and that have no stub, space events
    /// among them not yet opened, or checkpoints whose envelopes ordering
    /// needs and that the party neither holds nor keeps. The party fetches
    /// them.
    Pending(Vec<EventId>),
}

impl CutsCheck {
    /// The check as a verdict: `BadCuts` or `Pending`, or none.
    ///
    /// # Errors
    ///
    /// [`EventClass::BadCuts`] for [`CutsCheck::Bad`]; the shared
    /// `Pending` for [`CutsCheck::Pending`].
    pub fn verdict(&self) -> Result<(), EventClass> {
        match self {
            Self::Correct => Ok(()),
            Self::Bad => Err(EventClass::BadCuts),
            Self::Pending(_) => Err(ErrorClass::Pending.into()),
        }
    }
}

/// Checks an event's cuts against its parents (events.md, 3.11 Cuts):
/// they must be exactly [`expected`], the maximal checkpoints among what
/// the parents give. An ID no parent gives makes the event void, whether
/// or not the party holds what it names. A genesis has none, which
/// decoding enforces, and passes.
pub fn check(
    held: &(impl HeldEnvelopes + ?Sized),
    checkpoints: &(impl Checkpoints + ?Sized),
    event: &Event,
) -> CutsCheck {
    check_in(&mut Pass::new(), held, checkpoints, event)
}

/// [`check`], with the readings `pass` holds and keeping those it makes
/// there: a judgement that checks many events reads each event once.
pub fn check_in(
    pass: &mut Pass,
    held: &(impl HeldEnvelopes + ?Sized),
    checkpoints: &(impl Checkpoints + ?Sized),
    event: &Event,
) -> CutsCheck {
    if event.is_genesis() {
        return CutsCheck::Correct;
    }
    let mut given = match given(
        &mut Store::of(held, pass),
        held,
        checkpoints,
        event.parents(),
    ) {
        Ok(given) => given,
        Err(wanted) => return CutsCheck::Pending(wanted),
    };
    given.found.extend(of_the_forgotten_past(held, event));
    // The maximal checkpoints are among what the parents give, whatever
    // ordering them finds: an event that declares an ID they do not give,
    // or none of what they give, is void at once.
    if event.cuts().iter().any(|cut| !given.found.contains(cut))
        || (event.cuts().is_empty() && !given.found.is_empty())
    {
        return CutsCheck::Bad;
    }
    match maximal_settled(held, &given.found, &given.settled) {
        Ok(cuts) if cuts == event.cuts() => CutsCheck::Correct,
        Ok(_) => CutsCheck::Bad,
        Err(wanted) => CutsCheck::Pending(wanted),
    }
}

impl Log {
    /// The checkpoints a held event's cuts reach ([`reach`]); empty for an
    /// event not held.
    ///
    /// # Errors
    ///
    /// As [`reach`]: the checkpoint envelopes the walk waits for.
    pub fn cuts_reach(&self, id: EventId) -> Result<BTreeSet<EventId>, Vec<EventId>> {
        match self.held_envelope(id) {
            Some(event) => {
                let walk = walk(self, event.cuts(), HeldEnvelopes::placed(self, id));
                if walk.missing.is_empty() {
                    Ok(walk.reached)
                } else {
                    Err(walk.missing.into_iter().collect())
                }
            }
            None => Ok(BTreeSet::new()),
        }
    }

    /// Whether the held event `id` follows checkpoint `c` ([`follows`]); an
    /// event not held follows none.
    ///
    /// # Errors
    ///
    /// As [`follows`]: the checkpoint envelopes the answer waits for.
    pub fn follows(&self, id: EventId, c: EventId) -> Result<bool, Vec<EventId>> {
        match self.held_envelope(id) {
            Some(event) => follows(self, event, c),
            None => Ok(false),
        }
    }

    /// The cuts an event with these parents declares, from this log's
    /// placed and witnessed events, its stubs and the checkpoint envelopes
    /// it keeps ([`expected`]).
    ///
    /// # Errors
    ///
    /// As [`expected`]: what the answer waits for.
    pub fn cuts_for(
        &self,
        checkpoints: &(impl Checkpoints + ?Sized),
        parents: &[EventId],
    ) -> Result<Vec<EventId>, Vec<EventId>> {
        expected(self, checkpoints, parents)
    }

    /// Checks a placed, witnessed or arriving event's cuts against its
    /// parents in this log ([`check`]).
    pub fn check_cuts(
        &self,
        checkpoints: &(impl Checkpoints + ?Sized),
        event: &Event,
    ) -> CutsCheck {
        check(self, checkpoints, event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::Envelope;
    use crate::log::Placement;
    use frasil_crypto::schemes::{Scheme, Signer};

    fn signer() -> Signer {
        Signer::from_seeds(&[1; 32], &[101; 32], None)
    }

    struct Builder {
        signer: Signer,
        log: Log,
        seq: u64,
        prev: Option<EventId>,
    }

    impl Builder {
        fn new() -> Self {
            let signer = signer();
            let genesis = Envelope {
                kind: kind::SPACE,
                log: None,
                ed: *signer.identity_key(),
                kc: *signer.kc(),
                seq: 1,
                prev: None,
                parents: vec![],
                cuts: Vec::new(),
                body: b"genesis".to_vec(),
                scheme: Scheme::Hybrid,
            };
            let genesis = crate::decode(&genesis.sign(&signer)).unwrap();
            let id = genesis.id();
            Self {
                signer,
                log: Log::new(genesis).unwrap(),
                seq: 1,
                prev: Some(id),
            }
        }

        /// An event of `kind` with these parents and cuts, placed. Each
        /// one takes the next `seq` of the one author and cites its `prev`.
        fn add(&mut self, kind: u8, parents: &[EventId], cuts: &[EventId]) -> Event {
            self.seq += 1;
            let mut parents = parents.to_vec();
            parents.extend(self.prev);
            let envelope = Envelope {
                kind,
                log: Some(self.log.id()),
                ed: *self.signer.identity_key(),
                kc: *self.signer.kc(),
                seq: self.seq,
                prev: self.prev,
                parents,
                cuts: cuts.to_vec(),
                body: if kind == kind::ANCHOR {
                    vec![]
                } else {
                    self.seq.to_be_bytes().to_vec()
                },
                // A space event is scheme 2 (crypto.md, "Kind policy").
                scheme: if kind == kind::UNIT {
                    Scheme::Ed25519
                } else {
                    Scheme::Hybrid
                },
            };
            let event = crate::decode(&envelope.sign(&self.signer)).unwrap();
            assert!(matches!(
                self.log.place(event.clone()).unwrap(),
                Placement::Placed(_)
            ));
            self.prev = Some(event.id());
            event
        }
    }

    #[test]
    fn a_log_without_checkpoints_declares_none() {
        let mut b = Builder::new();
        let g = b.log.id();
        let unit = b.add(kind::UNIT, &[g], &[]);
        let space = b.add(kind::SPACE, &[], &[]);
        assert_eq!(b.log.check_cuts(&NoCheckpoints, &unit), CutsCheck::Correct);
        assert_eq!(b.log.check_cuts(&NoCheckpoints, &space), CutsCheck::Correct);
        assert_eq!(b.log.cuts_for(&NoCheckpoints, &[space.id()]), Ok(vec![]));
        let genesis = b.log.genesis().clone();
        assert_eq!(
            b.log.check_cuts(&NoCheckpoints, &genesis),
            CutsCheck::Correct
        );
    }

    #[test]
    fn an_event_after_a_checkpoint_names_it() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let checkpoints: BTreeSet<EventId> = [c1.id()].into();
        // A checkpoint among the parents is declared.
        assert_eq!(b.log.cuts_for(&checkpoints, &[c1.id()]), Ok(vec![c1.id()]));
        let after = b.add(kind::UNIT, &[], &[c1.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &after), CutsCheck::Correct);
        assert_eq!(b.log.follows(after.id(), c1.id()), Ok(true));
        assert_eq!(b.log.follows(c1.id(), c1.id()), Ok(false));
        // A child of an event after it inherits its cut.
        let next = b.add(kind::UNIT, &[], &[c1.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &next), CutsCheck::Correct);
        // Leaving it out, or naming another in its place, is BadCuts.
        let g = b.log.id();
        let wrong = b.add(kind::UNIT, &[next.id()], &[g]);
        assert_eq!(b.log.check_cuts(&checkpoints, &wrong), CutsCheck::Bad);
        let none = b.add(kind::UNIT, &[next.id()], &[]);
        assert_eq!(b.log.check_cuts(&checkpoints, &none), CutsCheck::Bad);
        assert_eq!(
            b.log.check_cuts(&checkpoints, &none).verdict(),
            Err(EventClass::BadCuts)
        );
        // `none` and `wrong` hand down nothing: an event on them alone is
        // given no checkpoint, and declares none.
        let on_void = b.add(kind::UNIT, &[wrong.id()], &[]);
        assert_eq!(on_void.parents(), {
            let mut both = vec![wrong.id(), none.id()];
            both.sort();
            both
        });
        assert_eq!(b.log.cuts_for(&checkpoints, on_void.parents()), Ok(vec![]));
        assert_eq!(b.log.check_cuts(&checkpoints, &on_void), CutsCheck::Correct);
        // Before it is opened, the check waits for it.
        let unopened = |event: &Event| (event.id() != c1.id()).then_some(false);
        assert_eq!(
            b.log.check_cuts(&unopened, &after),
            CutsCheck::Pending(vec![c1.id()])
        );
        assert_eq!(
            b.log.check_cuts(&unopened, &after).verdict(),
            Err(ErrorClass::Pending.into())
        );
        // What `after` hands down is what its own parents give it: at a
        // log that has not read it yet, the grandchild waits for c1 too,
        // until it is opened. Once read, it is a fact of the event's past.
        let unread = Log::decode_state(&b.log.encode_state()).unwrap();
        assert_eq!(
            unread.check_cuts(&unopened, &next),
            CutsCheck::Pending(vec![c1.id()])
        );
        assert_eq!(
            hands_down(&unread, &unopened, after.id()),
            Err(vec![c1.id()])
        );
        assert_eq!(b.log.check_cuts(&unopened, &next), CutsCheck::Correct);
        assert_eq!(
            hands_down(&b.log, &checkpoints, after.id()),
            Ok(vec![c1.id()])
        );
    }

    #[test]
    fn only_the_maximal_checkpoints_are_declared() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let c2 = b.add(kind::SPACE, &[], &[c1.id()]);
        let checkpoints: BTreeSet<EventId> = [c1.id(), c2.id()].into();
        assert_eq!(b.log.check_cuts(&checkpoints, &c2), CutsCheck::Correct);
        assert_eq!(at_or_before(&b.log, c1.id(), c2.id()), Ok(true));
        assert_eq!(at_or_before(&b.log, c2.id(), c1.id()), Ok(false));
        assert_eq!(at_or_before(&b.log, c2.id(), c2.id()), Ok(true));
        assert_eq!(concurrent(&b.log, c1.id(), c2.id()), Ok(false));
        // c2 is a parent and a checkpoint; c1, which its cuts reach, is not
        // maximal.
        assert_eq!(b.log.cuts_for(&checkpoints, &[c2.id()]), Ok(vec![c2.id()]));
        let both = b.add(kind::UNIT, &[], &[c1.id(), c2.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &both), CutsCheck::Bad);
        // Its child reads the cuts `both` declares, wrong as they are, and
        // keeps the maximal one.
        let after = b.add(kind::UNIT, &[], &[c2.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &after), CutsCheck::Correct);
        assert_eq!(
            b.log.cuts_reach(after.id()),
            Ok([c1.id(), c2.id()].into_iter().collect())
        );
        assert_eq!(b.log.follows(after.id(), c1.id()), Ok(true));
    }

    #[test]
    fn concurrent_checkpoints_are_both_declared() {
        let mut b = Builder::new();
        let g = b.log.id();
        let c1 = b.add(kind::SPACE, &[], &[]);
        // A second chain from the genesis: another author's view would be
        // the same. The builder cites its own prev, so start the second
        // checkpoint from the genesis by hand.
        let other = Signer::from_seeds(&[2; 32], &[102; 32], None);
        let c2 = Envelope {
            kind: kind::SPACE,
            log: Some(g),
            ed: *other.identity_key(),
            kc: *other.kc(),
            seq: 1,
            prev: None,
            parents: vec![g],
            cuts: Vec::new(),
            body: b"c2".to_vec(),
            scheme: Scheme::Hybrid,
        };
        let c2 = crate::decode(&c2.sign(&other)).unwrap();
        b.log.place(c2.clone()).unwrap();
        let checkpoints: BTreeSet<EventId> = [c1.id(), c2.id()].into();
        assert_eq!(concurrent(&b.log, c1.id(), c2.id()), Ok(true));
        let mut expected = vec![c1.id(), c2.id()];
        expected.sort();
        assert_eq!(
            b.log.cuts_for(&checkpoints, &[c1.id(), c2.id()]),
            Ok(expected.clone())
        );
        let merge = b.add(kind::UNIT, &[c2.id()], &expected);
        assert_eq!(b.log.check_cuts(&checkpoints, &merge), CutsCheck::Correct);
    }

    #[test]
    fn a_parent_not_held_keeps_the_check_pending() {
        let b = Builder::new();
        let missing = EventId([0xee; 32]);
        assert_eq!(
            b.log.cuts_for(&NoCheckpoints, &[b.log.id(), missing]),
            Err(vec![missing])
        );
    }

    #[test]
    fn reach_waits_for_a_checkpoint_not_held() {
        let mut held = BTreeMap::new();
        let b = Builder::new();
        let genesis = b.log.genesis().clone();
        held.insert(genesis.id(), genesis.clone());
        let far = EventId([0xaa; 32]);
        // Its envelope is neither held nor kept: pending, never void.
        assert_eq!(reach(&held, &[far]), Err(vec![far]));
        assert_eq!(at_or_before(&held, genesis.id(), far), Err(vec![far]));
        assert_eq!(at_or_before(&held, far, far), Ok(true));
        assert_eq!(concurrent(&held, far, far), Ok(false));
    }

    /// A replica that forgot the events around two checkpoints keeps their
    /// envelopes, and orders them through those alone.
    #[test]
    fn kept_envelopes_order_checkpoints() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let c2 = b.add(kind::SPACE, &[], &[c1.id()]);
        let checkpoints: BTreeSet<EventId> = [c1.id(), c2.id()].into();
        let after = b.add(kind::UNIT, &[], &[c2.id()]);
        // Another log that holds only `after` and c2, then c1 kept.
        let mut forgot = Log::new(b.log.genesis().clone()).unwrap();
        forgot.witness(after.clone()).unwrap();
        assert_eq!(forgot.cuts_reach(after.id()), Err(vec![c2.id()]));
        assert_eq!(forgot.follows(after.id(), c2.id()), Ok(true));
        assert_eq!(forgot.follows(after.id(), c1.id()), Err(vec![c2.id()]));
        assert!(forgot.keep_envelope(c2.clone()).unwrap());
        assert_eq!(forgot.cuts_reach(after.id()), Err(vec![c1.id()]));
        assert_eq!(forgot.follows(after.id(), c1.id()), Ok(true));
        assert!(forgot.keep_envelope(c1.clone()).unwrap());
        assert_eq!(
            forgot.cuts_reach(after.id()),
            Ok([c1.id(), c2.id()].into_iter().collect())
        );
        assert_eq!(at_or_before(&forgot, c1.id(), c2.id()), Ok(true));
        assert_eq!(at_or_before(&forgot, c2.id(), c1.id()), Ok(false));
        // A kept envelope is no placed event.
        assert!(!forgot.contains(c2.id()));
        assert_eq!(forgot.kept_envelopes().count(), 2);
        // An event citing `after` declares c2: its order with c1 is read
        // from the kept envelope of c2.
        let next = {
            let mut envelope = after.fields().clone();
            envelope.seq += 1;
            envelope.prev = Some(after.id());
            envelope.parents = vec![after.id()];
            crate::decode(&envelope.sign(&b.signer)).unwrap()
        };
        assert_eq!(forgot.check_cuts(&checkpoints, &next), CutsCheck::Correct);
        assert_eq!(forgot.drop_kept_envelope(c1.id()), Some(c1.clone()));
        assert_eq!(forgot.check_cuts(&checkpoints, &next), CutsCheck::Correct);
        // Through a lone kept envelope beside a map of held events.
        let kept = BTreeMap::from([(c2.id(), c2.clone())]);
        let held = BTreeMap::from([(after.id(), after.clone())]);
        let with = WithKept {
            held: &held,
            kept: &kept,
        };
        assert_eq!(follows(&with, &after, c2.id()), Ok(true));
        // c2's cuts name c1, so the walk reaches it without its envelope.
        assert_eq!(follows(&with, &after, c1.id()), Ok(true));
        assert_eq!(reach(&with, after.cuts()), Err(vec![c1.id()]));
        assert_eq!(check(&with, &checkpoints, &next), CutsCheck::Correct);
    }

    /// Two parents that each declare a checkpoint: which is maximal is
    /// read from their envelopes, and pending while one is neither held
    /// nor kept.
    #[test]
    fn ordering_two_cuts_waits_for_the_later_envelope() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let u1 = b.add(kind::UNIT, &[], &[c1.id()]);
        let c2 = b.add(kind::SPACE, &[], &[c1.id()]);
        let u2 = b.add(kind::UNIT, &[], &[c2.id()]);
        let checkpoints: BTreeSet<EventId> = [c1.id(), c2.id()].into();
        let merge = b.add(kind::UNIT, &[u1.id()], &[c2.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &merge), CutsCheck::Correct);
        // A party that holds the two units only.
        let held = BTreeMap::from([(u1.id(), u1.clone()), (u2.id(), u2.clone())]);
        // Neither envelope: neither checkpoint's place is known.
        let mut both = vec![c1.id(), c2.id()];
        both.sort();
        assert_eq!(
            check(&held, &checkpoints, &merge),
            CutsCheck::Pending(both.clone())
        );
        assert_eq!(
            expected(&held, &checkpoints, &[u1.id(), u2.id()]),
            Err(both)
        );
        // With c2's envelope kept, c1 is below it, and c1, which c2
        // reaches, cannot reach c2: c1's own envelope is not needed.
        let kept = BTreeMap::from([(c2.id(), c2.clone())]);
        let with = WithKept {
            held: &held,
            kept: &kept,
        };
        assert_eq!(check(&with, &checkpoints, &merge), CutsCheck::Correct);
        // A cut that no parent gives is void without any envelope.
        let wrong = {
            let mut envelope = merge.fields().clone();
            envelope.cuts = vec![EventId([0x01; 32])];
            crate::decode(&envelope.sign(&b.signer)).unwrap()
        };
        assert_eq!(check(&held, &checkpoints, &wrong), CutsCheck::Bad);
    }

    /// A replica that forgot the past of its kept checkpoint keeps the IDs
    /// of what it dropped: such a parent contributes no cuts and never
    /// holds the check pending.
    #[test]
    fn a_dropped_parent_contributes_nothing_and_is_not_waited_for() {
        let mut b = Builder::new();
        let before = b.add(kind::UNIT, &[], &[]);
        let c1 = b.add(kind::SPACE, &[], &[]);
        let checkpoints: BTreeSet<EventId> = [c1.id()].into();
        let after = b.add(kind::UNIT, &[before.id()], &[c1.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &after), CutsCheck::Correct);
        let mut forgot = Log::new(b.log.genesis().clone()).unwrap();
        assert!(forgot.keep_envelope(c1.clone()).unwrap());
        assert_eq!(
            forgot.check_cuts(&checkpoints, &after),
            CutsCheck::Pending(vec![before.id()])
        );
        assert!(forgot.mark_dropped(before.id()));
        assert!(!forgot.mark_dropped(before.id()));
        assert!(forgot.is_dropped(before.id()));
        assert_eq!(forgot.check_cuts(&checkpoints, &after), CutsCheck::Correct);
        assert_eq!(
            forgot.cuts_for(&checkpoints, &[before.id()]),
            Ok(Vec::new())
        );
        // Through a reference and beside kept envelopes, alike.
        let kept = BTreeMap::new();
        let with = WithKept {
            held: &forgot,
            kept: &kept,
        };
        assert_eq!(check(&with, &checkpoints, &after), CutsCheck::Correct);
        // A checkpoint whose envelope is kept is dropped beside it: the
        // check still reads what its envelope declares, and the state
        // keeps both.
        assert!(forgot.mark_dropped_at(c1.id(), 1));
        assert!(forgot.is_dropped(c1.id()));
        assert_eq!(forgot.kept_envelope_of(c1.id()), Some(&c1));
        assert_eq!(forgot.check_cuts(&checkpoints, &after), CutsCheck::Correct);
        assert_eq!(forgot.cuts_for(&checkpoints, &[c1.id()]), Ok(vec![c1.id()]));
        let back = Log::decode_state(&forgot.encode_state()).unwrap();
        assert!(back.is_dropped(before.id()));
        assert!(back.is_dropped(c1.id()));
        assert_eq!(back.dropped_height(c1.id()), Some(1));
        assert_eq!(back.kept_envelope_of(c1.id()), Some(&c1));
        assert_eq!(back.encode_state(), forgot.encode_state());
        // Once the event is held again, it is no longer dropped.
        forgot.witness(before.clone()).unwrap();
        assert!(!forgot.is_dropped(before.id()));
        let back = Log::decode_state(&forgot.encode_state()).unwrap();
        assert_eq!(back.dropped_ids().collect::<Vec<_>>(), [c1.id()]);
    }

    /// A parent the party dropped gives what the party recorded for it as
    /// it dropped it (events.md, 3.11 Cuts, "A parent the replica
    /// dropped"): a checkpoint it gave counts for the event that names it,
    /// whether or not the party keeps that checkpoint's envelope, and an ID
    /// it did not give is void there, whether or not the party keeps that
    /// checkpoint's envelope for another reason. The log's state keeps the
    /// record, and an event held again is no longer recorded.
    #[test]
    fn a_dropped_parent_gives_what_was_recorded_for_it() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let giver = b.add(kind::UNIT, &[], &[c1.id()]);
        let checkpoints: BTreeSet<EventId> = [c1.id()].into();
        assert_eq!(
            hands_down(&b.log, &checkpoints, giver.id()),
            Ok(vec![c1.id()])
        );
        // Other authors' first events: a checkpoint beside them, and
        // events on `giver`.
        let sign = |n: u8, parents: &[EventId], cuts: &[EventId], kind: u8| {
            let other = Signer::from_seeds(&[n; 32], &[n.wrapping_add(100); 32], None);
            let envelope = Envelope {
                kind,
                log: Some(b.log.id()),
                ed: *other.identity_key(),
                kc: *other.kc(),
                seq: 1,
                prev: None,
                parents: parents.to_vec(),
                cuts: cuts.to_vec(),
                body: vec![n],
                scheme: if kind == kind::UNIT {
                    Scheme::Ed25519
                } else {
                    Scheme::Hybrid
                },
            };
            crate::decode(&envelope.sign(&other)).unwrap()
        };
        let c2 = sign(1, &[b.log.id()], &[], kind::SPACE);
        let on_giver = sign(2, &[giver.id()], &[c1.id()], kind::UNIT);
        let claims = sign(3, &[giver.id()], &[c2.id()], kind::UNIT);
        let both: BTreeSet<EventId> = [c1.id(), c2.id()].into();
        // A replica that forgot: it dropped `giver` and `c1`, keeps no
        // envelope of `c1` and keeps that of `c2`.
        let mut forgot = Log::new(b.log.genesis().clone()).unwrap();
        assert!(forgot.keep_envelope(c2.clone()).unwrap());
        assert!(!forgot.record_dropped_gave(giver.id(), Cuts::of(&giver)));
        assert!(forgot.mark_dropped(giver.id()));
        assert!(forgot.mark_dropped(c1.id()));
        assert!(forgot.record_dropped_gave(giver.id(), Cuts::of(&giver)));
        assert!(!forgot.record_dropped_gave(giver.id(), Cuts::of(&giver)));
        assert!(forgot.record_dropped_gave(c1.id(), Cuts::new(&[c1.id()]).unwrap()));
        assert_eq!(forgot.dropped_gave(giver.id()), Some(Cuts::of(&giver)));
        assert_eq!(forgot.dropped_gave(b.log.id()), None);
        for event in [&on_giver, &claims] {
            assert!(matches!(
                forgot.place(event.clone()).unwrap(),
                Placement::Placed(_)
            ));
        }
        assert_eq!(forgot.check_cuts(&both, &on_giver), CutsCheck::Correct);
        assert_eq!(forgot.check_cuts(&both, &claims), CutsCheck::Bad);
        assert_eq!(hands_down(&forgot, &both, on_giver.id()), Ok(vec![c1.id()]));
        assert_eq!(hands_down(&forgot, &both, claims.id()), Ok(Vec::new()));
        // A writer on `giver`, and on the dropped checkpoint itself.
        assert_eq!(forgot.cuts_for(&both, &[giver.id()]), Ok(vec![c1.id()]));
        assert_eq!(forgot.cuts_for(&both, &[c1.id()]), Ok(vec![c1.id()]));
        // As a full replica reads them.
        let mut full = b.log.clone();
        for event in [&c2, &on_giver, &claims] {
            full.place(event.clone()).unwrap();
        }
        assert_eq!(full.check_cuts(&both, &on_giver), CutsCheck::Correct);
        assert_eq!(full.check_cuts(&both, &claims), CutsCheck::Bad);
        // An event that hands down nothing is recorded to give nothing.
        let none = Cuts::NONE;
        let mut quiet = Log::new(b.log.genesis().clone()).unwrap();
        assert!(quiet.keep_envelope(c2.clone()).unwrap());
        assert!(quiet.mark_dropped(giver.id()));
        assert!(quiet.record_dropped_gave(giver.id(), none));
        let silent = sign(4, &[giver.id()], &[], kind::UNIT);
        let named = sign(5, &[giver.id()], &[c2.id()], kind::UNIT);
        for event in [&silent, &named] {
            quiet.place(event.clone()).unwrap();
        }
        assert_eq!(quiet.check_cuts(&both, &silent), CutsCheck::Correct);
        assert_eq!(quiet.check_cuts(&both, &named), CutsCheck::Bad);
        // The state keeps each record.
        let back = Log::decode_state(&forgot.encode_state()).unwrap();
        assert_eq!(back.dropped_gave(giver.id()), Some(Cuts::of(&giver)));
        assert_eq!(back.dropped_gave(c1.id()), Cuts::new(&[c1.id()]));
        assert_eq!(back.encode_state(), forgot.encode_state());
        assert_eq!(back.check_cuts(&both, &on_giver), CutsCheck::Correct);
        let back = Log::decode_state(&quiet.encode_state()).unwrap();
        assert_eq!(back.dropped_gave(giver.id()), Some(none));
        // Held again, it is no longer dropped, nor recorded.
        forgot.witness(giver.clone()).unwrap();
        assert_eq!(forgot.dropped_gave(giver.id()), None);
        let back = Log::decode_state(&forgot.encode_state()).unwrap();
        assert_eq!(back.dropped_gave(giver.id()), None);
        assert_eq!(back.dropped_gave(c1.id()), Cuts::new(&[c1.id()]));
    }

    /// The envelope a replica keeps of a checkpoint it dropped and recorded
    /// settles what it declares, as the checkpoint did while it was placed
    /// (events.md, 3.11 Cuts, "Ordering needs envelopes"): an ID it
    /// declares that the replica neither holds, keeps nor dropped reaches
    /// nothing, so that an event given that checkpoint is checked at once,
    /// as where the checkpoint is held.
    #[test]
    fn a_dropped_checkpoint_the_replica_recorded_settles_what_it_declares() {
        let b = Builder::new();
        let genesis = b.log.id();
        let sign = |n: u8, parents: &[EventId], cuts: &[EventId], kind: u8| {
            let other = Signer::from_seeds(&[n; 32], &[n.wrapping_add(100); 32], None);
            let envelope = Envelope {
                kind,
                log: Some(genesis),
                ed: *other.identity_key(),
                kc: *other.kc(),
                seq: 1,
                prev: None,
                parents: parents.to_vec(),
                cuts: cuts.to_vec(),
                body: vec![n],
                scheme: if kind == kind::UNIT {
                    Scheme::Ed25519
                } else {
                    Scheme::Hybrid
                },
            };
            crate::decode(&envelope.sign(&other)).unwrap()
        };
        // `m` declares an ID that names no event; `u` hides it from `c`;
        // `e` is given both checkpoints, and `f` is written on `e`.
        let unknown = EventId([0x5a; 32]);
        let m = sign(1, &[genesis], &[unknown], kind::SPACE);
        let u = sign(2, &[m.id()], &[], kind::UNIT);
        let c = sign(3, &[u.id()], &[], kind::SPACE);
        let mut both = vec![c.id(), m.id()];
        both.sort_unstable();
        let e = sign(4, &[m.id(), c.id()], &both, kind::UNIT);
        let f = sign(5, &[e.id()], &both, kind::UNIT);
        let checkpoints: BTreeSet<EventId> = [m.id(), c.id()].into();
        let mut full = b.log.clone();
        for event in [&m, &u, &c, &e, &f] {
            full.place(event.clone()).unwrap();
        }
        // Forgot under `c`: it dropped `m` and `u` with their records, and
        // keeps the envelope of `m`, which a record names.
        let mut forgot = Log::new(b.log.genesis().clone()).unwrap();
        assert!(forgot.mark_dropped(m.id()));
        assert!(forgot.record_dropped_gave(m.id(), Cuts::new(&[m.id()]).unwrap()));
        assert!(forgot.keep_envelope(m.clone()).unwrap());
        assert!(forgot.mark_dropped(u.id()));
        assert!(forgot.record_dropped_gave(u.id(), Cuts::NONE));
        for event in [&c, &e, &f] {
            forgot.place(event.clone()).unwrap();
        }
        for event in [&c, &e, &f] {
            assert_eq!(full.check_cuts(&checkpoints, event), CutsCheck::Correct);
            assert_eq!(forgot.check_cuts(&checkpoints, event), CutsCheck::Correct);
        }
        assert_eq!(at_or_before(&forgot, unknown, m.id()), Ok(true));
        assert_eq!(at_or_before(&forgot, c.id(), m.id()), Ok(false));
        // Kept without a record, as a store written before the record, its
        // declarations wait for what they name.
        let mut unrecorded = Log::new(b.log.genesis().clone()).unwrap();
        assert!(unrecorded.mark_dropped(m.id()));
        assert!(unrecorded.keep_envelope(m.clone()).unwrap());
        assert_eq!(
            at_or_before(&unrecorded, c.id(), m.id()),
            Err(vec![unknown])
        );
    }

    /// An event of the forgotten past that reaches a replica again is
    /// recorded as it is dropped from its envelope and what the replica
    /// holds of its parents ([`hands_down_beside`]).
    #[test]
    fn an_event_dropped_as_it_arrives_is_read_beside_what_is_held() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let giver = b.add(kind::UNIT, &[], &[c1.id()]);
        let unit = b.add(kind::UNIT, &[], &[c1.id()]);
        let checkpoints: BTreeSet<EventId> = [c1.id()].into();
        let mut forgot = Log::new(b.log.genesis().clone()).unwrap();
        assert!(forgot.mark_dropped(giver.id()));
        assert!(forgot.mark_dropped(c1.id()));
        assert!(forgot.record_dropped_gave(giver.id(), Cuts::of(&giver)));
        assert_eq!(
            hands_down_beside(&forgot, &checkpoints, &unit),
            Ok(vec![c1.id()])
        );
        assert!(!forgot.contains(unit.id()));
        assert_eq!(
            hands_down(&b.log, &checkpoints, unit.id()),
            Ok(vec![c1.id()])
        );
    }

    /// A replica that forgot no longer holds the body of a checkpoint it
    /// keeps the envelope of, so what tells it which space events are
    /// checkpoints cannot open it. An event whose `prev` is that checkpoint
    /// is checked all the same: a kept envelope is a checkpoint's, and the
    /// check does not ask.
    #[test]
    fn a_parent_kept_as_an_envelope_is_a_checkpoint_without_being_opened() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        // Another author's checkpoint, which reaches c1.
        let c2 = {
            let other = Signer::from_seeds(&[2; 32], &[102; 32], None);
            let envelope = Envelope {
                kind: kind::SPACE,
                log: Some(b.log.id()),
                ed: *other.identity_key(),
                kc: *other.kc(),
                seq: 1,
                prev: None,
                parents: vec![c1.id()],
                cuts: vec![c1.id()],
                body: b"c2".to_vec(),
                scheme: Scheme::Hybrid,
            };
            let event = crate::decode(&envelope.sign(&other)).unwrap();
            assert!(matches!(
                b.log.place(event.clone()).unwrap(),
                Placement::Placed(_)
            ));
            event
        };
        // The first author's next event follows c1, its `prev`, and c2.
        let vote = b.add(kind::ANCHOR, &[c2.id()], &[c2.id()]);
        let opened = |held: &Log| {
            let held = held.clone();
            move |event: &Event| held.event(event.id()).map(|_| event.id() != held.id())
        };
        assert_eq!(b.log.check_cuts(&opened(&b.log), &vote), CutsCheck::Correct);
        // A replica that forgot under c2: c1 is dropped, its envelope kept.
        let mut forgot = Log::new(b.log.genesis().clone()).unwrap();
        assert!(forgot.keep_envelope(c1.clone()).unwrap());
        assert!(forgot.mark_dropped_at(c1.id(), 1));
        assert!(matches!(
            forgot.place(c2.clone()).unwrap(),
            Placement::Placed(_)
        ));
        assert!(matches!(
            forgot.place(vote.clone()).unwrap(),
            Placement::Placed(_)
        ));
        let checkpoints = opened(&forgot);
        assert_eq!(checkpoints(&c1), None, "c1 is not held, so not opened");
        assert_eq!(forgot.check_cuts(&checkpoints, &vote), CutsCheck::Correct);
        assert_eq!(
            forgot.cuts_for(&checkpoints, &[c1.id(), c2.id()]),
            Ok(vec![c2.id()])
        );
        // The kept checkpoint is declared where nothing above it is cited,
        // as at a replica that holds it.
        assert_eq!(forgot.cuts_for(&checkpoints, &[c1.id()]), Ok(vec![c1.id()]));
        assert_eq!(
            b.log.cuts_for(&opened(&b.log), &[c1.id()]),
            Ok(vec![c1.id()])
        );
        // Cuts that leave c2 out are void there too, not held.
        let wrong = {
            let mut envelope = vote.fields().clone();
            envelope.cuts = vec![c1.id()];
            crate::decode(&envelope.sign(&b.signer)).unwrap()
        };
        assert_eq!(forgot.check_cuts(&checkpoints, &wrong), CutsCheck::Bad);
    }

    /// A newcomer keeps the envelope a space snapshot hands it of a
    /// checkpoint before the one it starts from (units.md, "The space
    /// snapshot", key 14). A peer that truncated that checkpoint answers
    /// `Missing` for it (roster.md, 3.15.6, "Starting from a checkpoint"):
    /// it is dropped beside its envelope, what cites it is placed, and the
    /// check reads the envelope. Served in full after all, it is held and
    /// no longer dropped, and its envelope stays kept.
    #[test]
    fn a_kept_envelope_answered_missing_is_a_dropped_parent() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let checkpoints: BTreeSet<EventId> = [c1.id()].into();
        let after = b.add(kind::UNIT, &[], &[c1.id()]);
        let mut newcomer = Log::new(b.log.genesis().clone()).unwrap();
        assert!(newcomer.keep_envelope(c1.clone()).unwrap());
        assert!(matches!(
            newcomer.place(after.clone()),
            Ok(Placement::Pending(wanted)) if wanted == [c1.id()]
        ));
        assert_eq!(newcomer.drop_parent(c1.id()), [after.id()]);
        assert!(newcomer.is_dropped(c1.id()));
        assert_eq!(newcomer.dropped_height(c1.id()), None);
        assert_eq!(newcomer.kept_envelope_of(c1.id()), Some(&c1));
        assert_eq!(
            newcomer.check_cuts(&checkpoints, &after),
            CutsCheck::Correct
        );
        assert!(matches!(
            newcomer.place(c1.clone()),
            Ok(Placement::Placed(placed)) if placed == [c1.id()]
        ));
        assert!(newcomer.contains(c1.id()) && !newcomer.is_dropped(c1.id()));
        assert_eq!(newcomer.kept_envelope_of(c1.id()), Some(&c1));
        assert_eq!(
            newcomer.check_cuts(&checkpoints, &after),
            CutsCheck::Correct
        );
        assert_eq!(newcomer.height(after.id()), b.log.height(after.id()));
    }

    /// An event held only as a stub follows what the cuts its stub carries
    /// reach (roster.md, 3.15.1): through the checkpoints below them, not
    /// at all when it carries none, not through a cut the party dropped,
    /// and pending on a cut whose envelope the party lacks, since a stub's
    /// word settles nothing.
    #[test]
    fn a_stub_follows_what_the_cuts_it_carries_reach() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let c2 = b.add(kind::SPACE, &[], &[c1.id()]);
        let cuts = |ids: &[EventId]| Cuts::new(ids).unwrap();
        assert_eq!(stub_follows(&b.log, &cuts(&[c2.id()]), c1.id()), Ok(true));
        assert_eq!(stub_follows(&b.log, &cuts(&[c2.id()]), c2.id()), Ok(true));
        assert_eq!(stub_follows(&b.log, &cuts(&[c1.id()]), c2.id()), Ok(false));
        assert_eq!(stub_follows(&b.log, &Cuts::NONE, c1.id()), Ok(false));

        let mut newcomer = Log::new(b.log.genesis().clone()).unwrap();
        assert_eq!(
            stub_follows(&newcomer, &cuts(&[c2.id()]), c1.id()),
            Err(vec![c2.id()])
        );
        assert!(newcomer.keep_envelope(c2.clone()).unwrap());
        assert_eq!(
            stub_follows(&newcomer, &cuts(&[c2.id()]), c1.id()),
            Ok(true)
        );

        let mut forgot = Log::new(b.log.genesis().clone()).unwrap();
        assert!(forgot.mark_dropped(c1.id()));
        assert_eq!(stub_follows(&forgot, &cuts(&[c1.id()]), c2.id()), Ok(false));
    }

    /// An ID a placed parent declares that none of that parent's own
    /// parents gives is handed to nothing: the parent's cuts are wrong,
    /// its child does not declare the ID, and what the envelope alone says
    /// of it is unchanged.
    #[test]
    fn a_cut_no_parent_gives_is_handed_to_nothing() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let checkpoints: BTreeSet<EventId> = [c1.id()].into();
        let nowhere = EventId([0x5a; 32]);
        // Placement does not check cuts: `declaring` is placed with an ID no
        // parent gives, and its own check finds it.
        let declaring = b.add(kind::UNIT, &[], &[nowhere]);
        assert_eq!(b.log.check_cuts(&checkpoints, &declaring), CutsCheck::Bad);
        assert_eq!(hands_down(&b.log, &checkpoints, declaring.id()), Ok(vec![]));
        assert_eq!(b.log.cuts_for(&checkpoints, &[declaring.id()]), Ok(vec![]));
        assert_eq!(
            b.log.cuts_for(&checkpoints, &[declaring.id(), c1.id()]),
            Ok(vec![c1.id()])
        );
        assert_eq!(b.log.cuts_reach(declaring.id()), Ok([nowhere].into()));
        assert_eq!(b.log.follows(declaring.id(), c1.id()), Ok(false));
        // A party that holds `declaring` without its parent cannot read what
        // backs its cuts: `declaring` hands down what it declares.
        let held = BTreeMap::from([(declaring.id(), declaring.clone())]);
        assert_eq!(
            expected(&held, &checkpoints, &[declaring.id()]),
            Ok(vec![nowhere])
        );
        // One that holds its parent too reads it as the log does.
        assert_eq!(declaring.parents(), [c1.id()]);
        let held = BTreeMap::from([(declaring.id(), declaring.clone()), (c1.id(), c1.clone())]);
        assert_eq!(
            expected(&held, &checkpoints, &[declaring.id(), c1.id()]),
            Ok(vec![c1.id()])
        );
    }

    /// The cuts of an event with these parents as versions before 0.3.0
    /// find them (overview.md, 5.6): the maximal of the parents that are
    /// checkpoints and of all the parents declare. The rule of events.md,
    /// 3.11 agrees with it on every history in which each event declares
    /// only what its parents give.
    fn every_declared_id_passed_on(
        held: &Log,
        checkpoints: &BTreeSet<EventId>,
        parents: &[EventId],
    ) -> Result<Vec<EventId>, Vec<EventId>> {
        let mut found = BTreeSet::new();
        let mut settled = BTreeSet::new();
        for &parent in parents {
            let event = held.held_envelope(parent).expect("held");
            if may_be_checkpoint(event) && checkpoints.contains(&parent) {
                found.insert(parent);
            }
            found.extend(event.cuts().iter().copied());
            if HeldEnvelopes::placed(held, parent) {
                settled.extend(event.cuts().iter().copied());
            }
        }
        maximal_settled(held, &found, &settled)
    }

    /// An event declares the checkpoint in effect and an ID that is no
    /// checkpoint: its cuts are wrong, it hands down nothing, the
    /// checkpoint included, and an event on it takes the checkpoint from
    /// another parent or declares none. Repeating the ID is wrong after it
    /// as anywhere, and so is leaving out a checkpoint a parent gives.
    #[test]
    fn an_id_no_parent_gives_stops_at_the_event_that_declares_it() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let checkpoints: BTreeSet<EventId> = [c1.id()].into();
        let nowhere = EventId([0xee; 32]);
        let mut both = vec![c1.id(), nowhere];
        both.sort();
        let declaring = b.add(kind::UNIT, &[], &both);
        assert_eq!(b.log.check_cuts(&checkpoints, &declaring), CutsCheck::Bad);
        // Its envelope still says it follows the checkpoint.
        assert_eq!(b.log.follows(declaring.id(), c1.id()), Ok(true));
        assert_eq!(hands_down(&b.log, &checkpoints, declaring.id()), Ok(vec![]));
        assert_eq!(b.log.cuts_for(&checkpoints, &[declaring.id()]), Ok(vec![]));
        assert_eq!(
            b.log.cuts_for(&checkpoints, &[declaring.id(), c1.id()]),
            Ok(vec![c1.id()])
        );
        // An event on it alone that repeats both, or the checkpoint, is
        // given neither.
        let carrier = b.add(kind::UNIT, &[], &both);
        assert_eq!(b.log.check_cuts(&checkpoints, &carrier), CutsCheck::Bad);
        let alone = b.add(kind::UNIT, &[], &[c1.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &alone), CutsCheck::Bad);
        // One that also cites the checkpoint declares it, and hands it
        // down.
        let clean = b.add(kind::UNIT, &[c1.id()], &[c1.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &clean), CutsCheck::Correct);
        assert_eq!(
            hands_down(&b.log, &checkpoints, clean.id()),
            Ok(vec![c1.id()])
        );
        let after = b.add(kind::UNIT, &[], &[c1.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &after), CutsCheck::Correct);
        // After an event that does not declare it, the ID is as wrong.
        let again = b.add(kind::UNIT, &[], &both);
        assert_eq!(b.log.check_cuts(&checkpoints, &again), CutsCheck::Bad);
        // Leaving the checkpoint out is wrong.
        let none = b.add(kind::UNIT, &[after.id()], &[]);
        assert_eq!(b.log.check_cuts(&checkpoints, &none), CutsCheck::Bad);
    }

    /// A checkpoint that a declared checkpoint reaches is declared by no
    /// event after it: a party that holds the later checkpoint's parents
    /// finds it among what they give, below the later one, and a party
    /// that dropped them, and so cannot read that they gave it, finds that
    /// the later one's cuts reach it. Both void the event.
    #[test]
    fn a_checkpoint_a_declared_one_reaches_is_not_declared_again() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let unit = b.add(kind::UNIT, &[], &[c1.id()]);
        let c2 = b.add(kind::SPACE, &[], &[c1.id()]);
        let checkpoints: BTreeSet<EventId> = [c1.id(), c2.id()].into();
        let mut both = vec![c1.id(), c2.id()];
        both.sort();
        let again = b.add(kind::UNIT, &[], &both);
        let after = b.add(kind::UNIT, &[], &[c2.id()]);
        // One that cites the unit before c2 and declares its ID.
        let mut named = vec![unit.id(), c2.id()];
        named.sort();
        let named = b.add(kind::UNIT, &[unit.id()], &named);
        assert_eq!(b.log.check_cuts(&checkpoints, &again), CutsCheck::Bad);
        assert_eq!(b.log.check_cuts(&checkpoints, &after), CutsCheck::Correct);
        assert_eq!(b.log.check_cuts(&checkpoints, &named), CutsCheck::Bad);
        // A party that forgot the past of c2: it dropped c2's parents, and
        // keeps the envelope of c1.
        let mut forgot = Log::new(b.log.genesis().clone()).unwrap();
        forgot.mark_dropped(c1.id());
        forgot.mark_dropped(unit.id());
        forgot.keep_envelope(c1.clone()).unwrap();
        for event in [&c2, &again, &after, &named] {
            assert!(matches!(
                forgot.place(event.clone()).unwrap(),
                Placement::Placed(_)
            ));
        }
        // What c2 declares is of the past the party forgot: its dropped
        // parents gave it, as the party that holds them reads.
        assert_eq!(
            hands_down(&forgot, &checkpoints, c2.id()),
            hands_down(&b.log, &checkpoints, c2.id())
        );
        assert_eq!(
            hands_down(&forgot, &checkpoints, c2.id()),
            Ok(vec![c1.id()])
        );
        assert_eq!(forgot.check_cuts(&checkpoints, &again), CutsCheck::Bad);
        assert_eq!(forgot.check_cuts(&checkpoints, &after), CutsCheck::Correct);
        // An ID the party dropped that is no checkpoint it keeps the
        // envelope of is given by no dropped parent.
        assert_eq!(forgot.check_cuts(&checkpoints, &named), CutsCheck::Bad);
        assert_eq!(hands_down(&forgot, &checkpoints, named.id()), Ok(vec![]));
    }

    /// An event declares an ID no parent gives, and an event on it and
    /// on an earlier one declares the checkpoint alone. A log that holds
    /// the declaring event, one that dropped it when it forgot the past of
    /// the next checkpoint, and one that holds it as a stub, which carries
    /// no cuts, judge every event they hold alike.
    #[test]
    fn an_event_on_one_that_declares_such_an_id_is_judged_alike_without_it() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let nowhere = EventId([0x5a; 32]);
        let mut with_c1 = vec![c1.id(), nowhere];
        with_c1.sort();
        let before = b.add(kind::UNIT, &[], &[c1.id()]);
        let declares_more = b.add(kind::UNIT, &[], &with_c1);
        let first = b.add(kind::UNIT, &[before.id()], &[c1.id()]);
        let c2 = b.add(kind::SPACE, &[], &[c1.id()]);
        let checkpoints: BTreeSet<EventId> = [c1.id(), c2.id()].into();
        let second = b.add(kind::UNIT, &[first.id()], &[c2.id()]);
        assert_eq!(
            b.log.check_cuts(&checkpoints, &declares_more),
            CutsCheck::Bad
        );
        for event in [&before, &first, &c2, &second] {
            assert_eq!(
                b.log.check_cuts(&checkpoints, event),
                CutsCheck::Correct,
                "at the full log"
            );
        }
        assert_eq!(
            hands_down(&b.log, &checkpoints, declares_more.id()),
            Ok(vec![])
        );

        // Forgot the past of c2: keeps c1's envelope, the IDs of what it
        // dropped, and c2 with everything after it.
        let mut forgot = Log::new(b.log.genesis().clone()).unwrap();
        assert!(forgot.keep_envelope(c1.clone()).unwrap());
        for event in [&before, &declares_more, &first] {
            assert!(forgot.mark_dropped(event.id()));
        }
        for event in [&c2, &second] {
            assert!(matches!(
                forgot.place(event.clone()).unwrap(),
                Placement::Placed(_)
            ));
        }
        // Holds `declares_more` as the stub a maker that holds its past writes.
        let mut stubbed = Log::new(b.log.genesis().clone()).unwrap();
        for event in [&c1, &before] {
            assert!(matches!(
                stubbed.place(event.clone()).unwrap(),
                Placement::Placed(_)
            ));
        }
        stubbed.add_stub(crate::Stub {
            id: declares_more.id(),
            author: *declares_more.author(),
            seq: declares_more.seq(),
            height: b.log.height(declares_more.id()).unwrap(),
            kind: kind::UNIT,
            cuts: Cuts::NONE,
        });
        for event in [&first, &c2, &second] {
            assert!(matches!(
                stubbed.place(event.clone()).unwrap(),
                Placement::Placed(_)
            ));
            assert_eq!(
                stubbed.check_cuts(&checkpoints, event),
                CutsCheck::Correct,
                "stub"
            );
        }
        for (name, log) in [("forgot", &forgot), ("stub", &stubbed)] {
            assert_eq!(
                log.check_cuts(&checkpoints, &second),
                CutsCheck::Correct,
                "{name}"
            );
            assert_eq!(
                log.cuts_for(&checkpoints, &[second.id()]),
                Ok(vec![c2.id()]),
                "{name}"
            );
        }
    }

    /// An event hands down all it declares, or none when it declares an ID
    /// no parent gives ([`hands_down`]).
    #[test]
    fn an_event_hands_down_all_it_declares_or_none() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let nowhere = EventId([0x5a; 32]);
        let mut with_c1 = vec![c1.id(), nowhere];
        with_c1.sort();
        let first = b.add(kind::UNIT, &[], &with_c1);
        let next = b.add(kind::UNIT, &[c1.id()], &[c1.id()]);
        let on = b.add(kind::UNIT, &[], &[c1.id()]);
        let c2 = b.add(kind::SPACE, &[], &[c1.id()]);
        let checkpoints: BTreeSet<EventId> = [c1.id(), c2.id()].into();
        assert_eq!(hands_down(&b.log, &checkpoints, first.id()), Ok(vec![]));
        for event in [&next, &on] {
            assert_eq!(
                hands_down(&b.log, &checkpoints, event.id()),
                Ok(vec![c1.id()])
            );
        }
    }

    /// Two events declare five IDs that no parent gives: an event citing
    /// both declares none of them.
    #[test]
    fn ids_no_parent_gives_are_declared_by_no_event_after_them() {
        let mut b = Builder::new();
        let g = b.log.id();
        let ids: Vec<EventId> = (1..=5u8).map(|i| EventId([i; 32])).collect();
        let one = b.add(kind::UNIT, &[g], &ids[..3]);
        let two = b.add(kind::UNIT, &[g], &ids[3..]);
        assert_eq!(
            b.log.cuts_for(&NoCheckpoints, &[one.id(), two.id()]),
            Ok(vec![])
        );
        let after = b.add(kind::UNIT, &[one.id()], &[]);
        assert_eq!(b.log.check_cuts(&NoCheckpoints, &after), CutsCheck::Correct);
    }

    /// The ID of an event that is no checkpoint, held or not, and of a
    /// checkpoint outside the declaring event's past, are handed to
    /// nothing either: what an event hands down reads its own parents
    /// alone, so it does not change when another event arrives.
    #[test]
    fn what_is_handed_down_does_not_depend_on_what_else_is_held() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let unit = b.add(kind::UNIT, &[], &[c1.id()]);
        let checkpoints: BTreeSet<EventId> = [c1.id()].into();
        // A unit's ID as a cut.
        let declaring = b.add(kind::UNIT, &[], &[unit.id()]);
        assert_eq!(b.log.cuts_for(&checkpoints, &[declaring.id()]), Ok(vec![]));
        assert_eq!(
            b.log.cuts_for(&checkpoints, &[declaring.id(), unit.id()]),
            Ok(vec![c1.id()])
        );

        // A checkpoint outside the declaring event's past: two logs hold
        // the same events but for it.
        let mut with = Builder::new();
        let c = with.add(kind::SPACE, &[], &[]);
        let g = with.log.id();
        let mut without = Log::new(with.log.genesis().clone()).unwrap();
        without.place(c.clone()).unwrap();
        let after = with.add(kind::UNIT, &[], &[c.id()]);
        without.place(after.clone()).unwrap();
        let other = Signer::from_seeds(&[2; 32], &[102; 32], None);
        let beside = Envelope {
            kind: kind::SPACE,
            log: Some(g),
            ed: *other.identity_key(),
            kc: *other.kc(),
            seq: 1,
            prev: None,
            parents: vec![c.id()],
            cuts: vec![c.id()],
            body: b"beside".to_vec(),
            scheme: Scheme::Hybrid,
        };
        let beside = crate::decode(&beside.sign(&other)).unwrap();
        let mut named = vec![c.id(), beside.id()];
        named.sort();
        let declaring = with.add(kind::UNIT, &[], &named);
        without.place(declaring.clone()).unwrap();
        with.log.place(beside.clone()).unwrap();
        let checkpoints: BTreeSet<EventId> = [c.id(), beside.id()].into();
        // In both logs it hands down nothing, and its cuts are wrong.
        assert_eq!(
            with.log.cuts_for(&checkpoints, &[declaring.id()]),
            Ok(vec![])
        );
        assert_eq!(
            without.cuts_for(&checkpoints, &[declaring.id()]),
            Ok(vec![])
        );
        assert_eq!(
            with.log.check_cuts(&checkpoints, &declaring),
            CutsCheck::Bad
        );
        assert_eq!(without.check_cuts(&checkpoints, &declaring), CutsCheck::Bad);
    }

    /// An ID no parent gives counts for nothing, also where it names an
    /// event whose envelope reaches the checkpoint the parents do give: an
    /// event that declares that ID in the checkpoint's place leaves the
    /// checkpoint out (`BadCuts`).
    #[test]
    fn an_id_no_parent_gives_takes_no_checkpoints_place() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let unit = b.add(kind::UNIT, &[], &[c1.id()]);
        let checkpoints: BTreeSet<EventId> = [c1.id()].into();
        let declaring = b.add(kind::UNIT, &[], &[unit.id()]);
        let in_its_place = b.add(kind::UNIT, &[unit.id()], &[unit.id()]);
        assert_eq!(
            b.log.check_cuts(&checkpoints, &in_its_place),
            CutsCheck::Bad
        );
        let beside = b.add(kind::UNIT, &[declaring.id(), unit.id()], &[c1.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &beside), CutsCheck::Correct);
    }

    /// Histories in which every event declares what its parents give, by
    /// four authors with concurrent checkpoints: each event's cuts are
    /// those of [`every_declared_id_passed_on`], and each is correct, also
    /// at a log read back from rest. Then one event declares an ID that is
    /// no checkpoint, and its cuts are wrong: every event written after it
    /// declares checkpoints only, and is correct.
    #[test]
    fn events_that_declare_what_their_parents_give_are_judged_alike() {
        for seed in 1..=40u64 {
            let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut next = move |bound: u64| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state % bound
            };
            let signers: Vec<Signer> = (1..=4u8)
                .map(|i| Signer::from_seeds(&[i; 32], &[100 + i; 32], None))
                .collect();
            let genesis = Envelope {
                kind: kind::SPACE,
                log: None,
                ed: *signers[0].identity_key(),
                kc: *signers[0].kc(),
                seq: 1,
                prev: None,
                parents: vec![],
                cuts: Vec::new(),
                body: b"genesis".to_vec(),
                scheme: Scheme::Hybrid,
            };
            let genesis = crate::decode(&genesis.sign(&signers[0])).unwrap();
            let g = genesis.id();
            let mut log = Log::new(genesis).unwrap();
            let mut chains: Vec<(u64, Option<EventId>)> =
                vec![(1, Some(g)), (0, None), (0, None), (0, None)];
            let mut checkpoints = BTreeSet::new();
            let mut all = vec![g];
            let mut events = Vec::new();
            let declares_at = (seed % 2 == 0).then_some(60u64);
            for step in 0..120u64 {
                let author = usize::try_from(next(4)).unwrap();
                // The author's `prev` and up to two earlier events, so
                // that branches stay concurrent for a while.
                let mut parents = BTreeSet::new();
                parents.extend(chains[author].1);
                for _ in 0..=next(2) {
                    let back = usize::try_from(next(6)).unwrap();
                    parents.insert(all[all.len().saturating_sub(1 + back)]);
                }
                let parents: Vec<EventId> = parents.into_iter().collect();
                let is_checkpoint = next(9) == 0;
                let declaring = declares_at == Some(step);
                let now = log.cuts_for(&checkpoints, &parents).unwrap();
                let passed_on = every_declared_id_passed_on(&log, &checkpoints, &parents).unwrap();
                if declares_at.is_none_or(|at| step <= at) {
                    assert_eq!(now, passed_on, "seed {seed} step {step}");
                } else {
                    assert!(now.iter().all(|cut| checkpoints.contains(cut)));
                    assert!(now.len() <= MAX_CUTS);
                }
                let mut cuts = now.clone();
                if declaring {
                    cuts.push(EventId([0xee; 32]));
                    cuts.sort();
                    cuts.truncate(MAX_CUTS);
                }
                chains[author].0 += 1;
                let envelope = Envelope {
                    kind: if is_checkpoint {
                        kind::SPACE
                    } else {
                        kind::UNIT
                    },
                    log: Some(g),
                    ed: *signers[author].identity_key(),
                    kc: *signers[author].kc(),
                    seq: chains[author].0,
                    prev: chains[author].1,
                    parents,
                    cuts,
                    body: step.to_be_bytes().to_vec(),
                    scheme: if is_checkpoint {
                        Scheme::Hybrid
                    } else {
                        Scheme::Ed25519
                    },
                };
                let event = crate::decode(&envelope.sign(&signers[author])).unwrap();
                assert!(matches!(
                    log.place(event.clone()).unwrap(),
                    Placement::Placed(_)
                ));
                if is_checkpoint {
                    checkpoints.insert(event.id());
                }
                let verdict = log.check_cuts(&checkpoints, &event);
                if declaring {
                    assert_eq!(verdict, CutsCheck::Bad);
                } else {
                    assert_eq!(verdict, CutsCheck::Correct, "seed {seed} step {step}");
                }
                chains[author].1 = Some(event.id());
                all.push(event.id());
                events.push(event);
            }
            // Read back from rest, the log reads every event as before.
            let back = Log::decode_state(&log.encode_state()).unwrap();
            for event in events.iter().rev() {
                assert_eq!(
                    back.check_cuts(&checkpoints, event),
                    log.check_cuts(&checkpoints, event),
                    "seed {seed}"
                );
                assert_eq!(
                    hands_down(&back, &checkpoints, event.id()),
                    hands_down(&log, &checkpoints, event.id())
                );
            }
        }
    }

    /// What an event hands down through a stub is read again once the
    /// event the stub stands for is placed: the stub's cuts back the cut
    /// as they stand, the event's own parents only as they are.
    #[test]
    fn a_reading_through_a_stub_is_made_again_once_its_event_is_placed() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let u1 = b.add(kind::UNIT, &[], &[c1.id()]);
        let u2 = b.add(kind::UNIT, &[], &[c1.id()]);
        let mut newcomer = Log::new(b.log.genesis().clone()).unwrap();
        newcomer.place(c1.clone()).unwrap();
        newcomer.add_stub(crate::Stub {
            id: u1.id(),
            author: *u1.author(),
            seq: u1.seq(),
            height: b.log.height(u1.id()).unwrap(),
            kind: kind::UNIT,
            cuts: Cuts::of(&u1),
        });
        assert!(matches!(
            newcomer.place(u2.clone()).unwrap(),
            Placement::Placed(_)
        ));
        // Whether c1 is a checkpoint is not read: the stub carries it.
        assert_eq!(
            hands_down(&newcomer, &NoCheckpoints, u2.id()),
            Ok(vec![c1.id()])
        );
        newcomer.place(u1.clone()).unwrap();
        assert_eq!(hands_down(&newcomer, &NoCheckpoints, u2.id()), Ok(vec![]));
        let checkpoints: BTreeSet<EventId> = [c1.id()].into();
        assert_eq!(
            hands_down(&newcomer, &checkpoints, u2.id()),
            Ok(vec![c1.id()])
        );
    }

    /// A parent the replica dropped counts as present for placement: an
    /// event resting on it is placed, adds nothing to its height from it,
    /// and may be cited.
    #[test]
    fn an_event_is_placed_on_a_dropped_parent() {
        let mut b = Builder::new();
        let before = b.add(kind::UNIT, &[], &[]);
        let c1 = b.add(kind::SPACE, &[], &[]);
        let after = b.add(kind::UNIT, &[before.id()], &[c1.id()]);
        let mut forgot = Log::new(b.log.genesis().clone()).unwrap();
        assert_eq!(
            forgot.place(c1.clone()).unwrap(),
            Placement::Pending(vec![before.id()])
        );
        assert_eq!(forgot.wanted(), vec![before.id()]);
        assert_eq!(forgot.drop_parent(before.id()), vec![c1.id()]);
        assert!(forgot.is_dropped(before.id()));
        assert!(forgot.wanted().is_empty());
        assert_eq!(forgot.height(c1.id()), Some(1));
        assert!(forgot.heights_wanted([c1.id()]).is_empty());
        assert_eq!(
            forgot.place(after.clone()).unwrap(),
            Placement::Placed(vec![after.id()])
        );
        let checkpoints: BTreeSet<EventId> = [c1.id()].into();
        assert_eq!(forgot.check_cuts(&checkpoints, &after), CutsCheck::Correct);
        let citable = forgot.citable(|_| true);
        assert!(citable.contains(&c1.id()) && citable.contains(&after.id()));
        assert!(forgot.is_closed(&citable));
        // Dropping an ID marked already releases nothing more.
        assert!(forgot.drop_parent(before.id()).is_empty());
    }

    /// A dropped parent whose height the replica kept places what rests on
    /// it at the height it had before forgetting (events.md, "Placement and
    /// order"); one without adds nothing. The state keeps the heights.
    #[test]
    fn an_event_keeps_its_height_on_a_dropped_parent_with_a_height() {
        let mut b = Builder::new();
        let first = b.add(kind::SPACE, &[], &[]);
        let second = b.add(kind::SPACE, &[], &[]);
        let kept = b.add(kind::UNIT, &[], &[]);
        let later = b.add(kind::UNIT, &[], &[]);
        assert_eq!(b.log.height(second.id()), Some(2));
        assert_eq!(b.log.height(kept.id()), Some(3));
        assert_eq!(b.log.height(later.id()), Some(4));
        let mut forgot = Log::new(b.log.genesis().clone()).unwrap();
        assert_eq!(
            forgot.place(kept.clone()).unwrap(),
            Placement::Pending(vec![second.id()])
        );
        assert_eq!(forgot.drop_parent_at(second.id(), 2), vec![kept.id()]);
        assert_eq!(forgot.height(kept.id()), Some(3));
        assert_eq!(forgot.dropped_height(second.id()), Some(2));
        assert_eq!(forgot.height(second.id()), None);
        forgot.place(later.clone()).unwrap();
        assert_eq!(forgot.height(later.id()), Some(4));
        assert_eq!(forgot.canonical(), vec![forgot.id(), kept.id(), later.id()]);
        // A height of 0, or one of a placed event, changes nothing.
        assert!(!forgot.mark_dropped_at(first.id(), 0));
        assert!(!forgot.mark_dropped_at(kept.id(), 7));
        assert!(!forgot.mark_dropped_at(second.id(), 2));
        // The state keeps the heights, and reads back to the same heights.
        let back = Log::decode_state(&forgot.encode_state()).unwrap();
        assert_eq!(back.encode_state(), forgot.encode_state());
        assert_eq!(back.dropped_height(second.id()), Some(2));
        assert_eq!(back.height(kept.id()), Some(3));
        // Without a height the parent adds nothing; a height kept later
        // lifts what rests on it.
        let mut bare = Log::new(b.log.genesis().clone()).unwrap();
        bare.place(kept.clone()).unwrap();
        assert_eq!(bare.drop_parent(second.id()), vec![kept.id()]);
        bare.place(later.clone()).unwrap();
        assert_eq!(bare.height(kept.id()), Some(1));
        assert_eq!(bare.height(later.id()), Some(2));
        assert!(bare.mark_dropped_at(second.id(), 2));
        assert_eq!(bare.height(kept.id()), Some(3));
        assert_eq!(bare.height(later.id()), Some(4));
        // Once the event is held again, its kept height goes with it.
        bare.witness(second.clone()).unwrap();
        assert!(!bare.is_dropped(second.id()));
        assert_eq!(bare.dropped_height(second.id()), None);
        let state = bare.encode_state();
        assert_eq!(Log::decode_state(&state).unwrap().encode_state(), state);
    }

    /// An event hands down all it declares when each cut is one a parent
    /// gives it, or a checkpoint that one of those reaches, whether or not
    /// the event declares the one that reaches it (events.md, 3.11 Cuts,
    /// "What a parent gives"). Here a parent gives c2, which reaches c1,
    /// and the event declares c1 alone: void, since c1 is not maximal, and
    /// it hands down c1, so an event on it alone that declares c1 is
    /// correct, as it is where the event cites c2 itself.
    #[test]
    fn a_declared_checkpoint_that_a_given_one_reaches_is_handed_down() {
        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let c2 = b.add(kind::SPACE, &[], &[c1.id()]);
        let checkpoints: BTreeSet<EventId> = [c1.id(), c2.id()].into();
        let unit = b.add(kind::UNIT, &[], &[c2.id()]);
        assert_eq!(
            hands_down(&b.log, &checkpoints, unit.id()),
            Ok(vec![c2.id()])
        );
        let lower = b.add(kind::UNIT, &[], &[c1.id()]);
        assert_eq!(lower.parents(), [unit.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &lower), CutsCheck::Bad);
        assert_eq!(
            hands_down(&b.log, &checkpoints, lower.id()),
            Ok(vec![c1.id()])
        );
        let next = b.add(kind::UNIT, &[], &[c1.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &next), CutsCheck::Correct);

        let mut b = Builder::new();
        let c1 = b.add(kind::SPACE, &[], &[]);
        let c2 = b.add(kind::SPACE, &[], &[c1.id()]);
        let checkpoints: BTreeSet<EventId> = [c1.id(), c2.id()].into();
        let lower = b.add(kind::UNIT, &[], &[c1.id()]);
        assert_eq!(lower.parents(), [c2.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &lower), CutsCheck::Bad);
        assert_eq!(
            hands_down(&b.log, &checkpoints, lower.id()),
            Ok(vec![c1.id()])
        );
    }

    /// A parent hands down a cut the event declares and another it does
    /// not; that other one reaching an ID the event declares and no parent
    /// gives counts as well, so the event hands down all it declares.
    #[test]
    fn a_checkpoint_a_parent_hands_down_beside_a_shared_cut_reaches_a_declared_one() {
        let mut b = Builder::new();
        let k = b.add(kind::SPACE, &[], &[]);
        let c2 = b.add(kind::SPACE, &[], &[k.id()]);
        // d: a checkpoint beside c2, by another author.
        let other = Signer::from_seeds(&[2; 32], &[102; 32], None);
        let d = crate::decode(
            &Envelope {
                kind: kind::SPACE,
                log: Some(b.log.id()),
                ed: *other.identity_key(),
                kc: *other.kc(),
                seq: 1,
                prev: None,
                parents: vec![b.log.id()],
                cuts: Vec::new(),
                body: b"d".to_vec(),
                scheme: Scheme::Hybrid,
            }
            .sign(&other),
        )
        .unwrap();
        assert!(matches!(
            b.log.place(d.clone()).unwrap(),
            Placement::Placed(_)
        ));
        let checkpoints: BTreeSet<EventId> = [k.id(), c2.id(), d.id()].into();
        let mut given = vec![c2.id(), d.id()];
        given.sort();
        let unit = b.add(kind::UNIT, &[d.id()], &given);
        assert_eq!(hands_down(&b.log, &checkpoints, unit.id()), Ok(given));
        // Declares d, which the unit hands down, and k, which no parent
        // gives and c2 reaches: void, and it hands down both.
        let mut declared = vec![k.id(), d.id()];
        declared.sort();
        let wider = b.add(kind::UNIT, &[], &declared);
        assert_eq!(wider.parents(), [unit.id()]);
        assert_eq!(b.log.check_cuts(&checkpoints, &wider), CutsCheck::Bad);
        assert_eq!(hands_down(&b.log, &checkpoints, wider.id()), Ok(declared));
    }

    #[test]
    fn cuts_hold_up_to_four_ids_ascending() {
        let ids = [EventId([1; 32]), EventId([2; 32]), EventId([3; 32])];
        let cuts = Cuts::new(&ids).unwrap();
        assert_eq!(cuts.as_slice(), &ids);
        assert_eq!(&*cuts, &ids);
        assert_eq!(Cuts::new(&[]), Some(Cuts::NONE));
        assert!(Cuts::default().is_empty());
        assert_eq!(Cuts::new(&[ids[1], ids[0]]), None);
        assert_eq!(Cuts::new(&[ids[0], ids[0]]), None);
        let five = [1u8, 2, 3, 4, 5].map(|n| EventId([n; 32]));
        assert_eq!(Cuts::new(&five), None);
        assert_eq!(Cuts::new(&five[..4]).unwrap().len(), 4);
        assert_eq!(format!("{:?}", Cuts::NONE), "[]");
    }
}
