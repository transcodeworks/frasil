//! Checkpoints at a replica (roster.md, 3.15 Checkpoints, and 3.15.7
//! Clients; identity.md, 3.16 List checkpoints).
//!
//! A replica judges its view with `frasil-space`'s [`Checkpointed`] as soon
//! as the view holds a checkpoint, an event declares cuts, or the replica
//! keeps a checkpoint after forgetting what came before it. That judgement
//! gives:
//!
//! - **the chain in effect** and, with it, every event's verdict: events in
//!   the first checkpoint's past as that past alone judges them, events
//!   after the last one in its world, and every other one `Late`;
//! - **the world** of the last checkpoint in effect ([`KeyWorld`]), which
//!   the replica reads instead of the whole view for its roster, its keys
//!   and its units;
//! - **the pending checkpoints**: valid checkpoints waiting for votes whose
//!   predecessor is the last one in effect, each with the administrators it
//!   waits for (roster.md, 3.15.4, "Waiting for");
//! - **the checkpoint this device follows** (roster.md, 3.15.7,
//!   "Following"): the one in effect, or a pending one, the one its own
//!   events already follow first, else the smallest ID. The device cites
//!   nothing concurrent with it, so that its events follow it and none is
//!   `MixedCut`, and no event that follows a checkpoint concurrent with
//!   it and changes nothing in the space (one that is not valid, an
//!   anchor or one of an ignorable kind), so that such an event hands no
//!   such checkpoint down to its own ([`Facts::concurrent`]);
//! - **reports**: `BadCheckpoint`, `Late` and `MixedCut` verdicts, and how
//!   much roster history has grown since the last checkpoint in effect,
//!   which decides when an administrator proposes the next one;
//! - **what the device does not build on**: a pending checkpoint whose
//!   record differs from the one the device derives from its past, space
//!   members' keys 18 to 20 included, or that it cannot derive yet
//!   (roster.md, 3.15.7, "Voting"), and a contested one, which hears the
//!   device or whose author or kept administrator the device's view lowers
//!   by a concurrent event of a member that outranks it
//!   (`Checkpointed::contest`);
//!   the device follows none of them, cites nothing after them, and
//!   commits no event that reaches one;
//! - **rivals** (roster.md, 3.15.6): at a replica that forgot, a held
//!   checkpoint that could replace its kept one. While one is held every
//!   event is pending, the device fetches the rival's past, forgets
//!   nothing more, and once it holds that past judges the view in full;
//! - **backdated checkpoints** (roster.md, section 4): a held removal of a
//!   checkpoint's author concurrent with it, reported to administrators.
//!
//! A checkpoint's record travels as an object (roster.md, "The record
//! object"): the replica reads it with the checkpoint's own content key, or
//! the record's object key a space snapshot handed over
//! ([`frasil_units::record::HeldRecords`]); until then the checkpoint is
//! held `Sealed`, and the device fetches the object by the locator the
//! checkpoint names.

use frasil_adapter::Locator;
use frasil_crypto::device::DeviceId;
use frasil_events::{Event, EventId, Log, kind};
use frasil_space::{
    Change, CheckpointInputs, CheckpointPart, Checkpointed, Kept, KeyWorld, Options, Policy,
    Record, Roster, RosterClass, Space, SpaceClass, Status, Waiting,
};
use frasil_units::record::HeldRecords;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use zeroize::Zeroizing;

/// The valid roster events since the last checkpoint in effect at which an
/// administrator's client proposes the next one (roster.md, 3.15.7
/// Clients, "Proposing").
pub const PROPOSE_AT_ROSTER_EVENTS: u64 = 1_024;

/// The bytes of frame events since the last checkpoint in effect at which
/// an administrator's client proposes the next one: 4 MiB (roster.md,
/// 3.15.7 Clients, "Proposing").
pub const PROPOSE_AT_FRAME_BYTES: u64 = 4 << 20;

/// What a device does about checkpoints by itself (roster.md, 3.15.7
/// Clients). The default, [`Self::KEEPING`], proposes at the thresholds the
/// text gives and keeps the whole history: forgetting is the application's
/// choice, made with [`Self::forgetting`] or [`Self::AUTOMATIC`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CheckpointPolicy {
    /// Whether an administrator's client proposes a checkpoint by itself
    /// once the space has [`Self::roster_events`] valid roster events or
    /// [`Self::frame_bytes`] of frame events since the last one in effect,
    /// and whether a device proposes a checkpoint of its person's device
    /// list once the list holds [`Self::roster_events`] events since the
    /// last one. With it off the application proposes, if ever, by itself.
    pub propose: bool,
    /// Whether the device forgets what came before a checkpoint once it is
    /// in effect (roster.md, 3.15.6), in a space and in its person's device
    /// list. Off by default: the device keeps the whole history unless the
    /// application turns forgetting on.
    pub forget: bool,
    /// The valid roster events (or list events) since the last checkpoint
    /// in effect at which the device proposes the next one:
    /// [`PROPOSE_AT_ROSTER_EVENTS`] by default. At least 1.
    pub roster_events: u64,
    /// The bytes of frame events since the last checkpoint in effect at
    /// which the device proposes the next one: [`PROPOSE_AT_FRAME_BYTES`]
    /// by default. At least 1.
    pub frame_bytes: u64,
}

impl Default for CheckpointPolicy {
    fn default() -> Self {
        Self::KEEPING
    }
}

impl CheckpointPolicy {
    /// The default policy: the device proposes by itself, at the thresholds
    /// the text gives, and keeps the whole history, forgetting nothing
    /// before a checkpoint in effect.
    pub const KEEPING: Self = Self {
        propose: true,
        forget: false,
        roster_events: PROPOSE_AT_ROSTER_EVENTS,
        frame_bytes: PROPOSE_AT_FRAME_BYTES,
    };

    /// A policy that proposes and forgets by itself, at the thresholds the
    /// text gives: [`Self::KEEPING`] with forgetting on. An application
    /// that wants its devices to forget what came before a checkpoint in
    /// effect chooses it.
    pub const AUTOMATIC: Self = Self::KEEPING.forgetting(true);

    /// A policy under which the application proposes checkpoints itself;
    /// the device still forgets.
    pub const MANUAL: Self = Self {
        propose: false,
        ..Self::AUTOMATIC
    };

    /// This policy, with automatic proposal on or off.
    #[must_use]
    pub const fn proposing(self, propose: bool) -> Self {
        Self { propose, ..self }
    }

    /// This policy, with forgetting on or off.
    #[must_use]
    pub const fn forgetting(self, forget: bool) -> Self {
        Self { forget, ..self }
    }

    /// This policy, proposing at other thresholds: `roster_events` valid
    /// roster events (or list events), or `frame_bytes` bytes of frame
    /// events, since the last checkpoint in effect. Each is at least 1.
    #[must_use]
    pub const fn proposing_at(self, roster_events: u64, frame_bytes: u64) -> Self {
        Self {
            roster_events: if roster_events == 0 { 1 } else { roster_events },
            frame_bytes: if frame_bytes == 0 { 1 } else { frame_bytes },
            ..self
        }
    }
}

/// A valid checkpoint that waits for votes, whose predecessor is the last
/// checkpoint in effect (roster.md, 3.15.4 Votes and effect).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingCheckpoint {
    /// The checkpoint.
    pub checkpoint: EventId,
    /// Its epoch.
    pub epoch: u64,
    /// Its author.
    pub author: DeviceId,
    /// The administrators of its electorate that have not voted, with the
    /// last event of each the replica holds.
    pub waiting: Vec<Waiting>,
}

/// How much roster history the view holds since the last checkpoint in
/// effect, or since the genesis without one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Growth {
    /// Valid roster events.
    pub roster_events: u64,
    /// Bytes of signed frame events: every event but units.
    pub frame_bytes: u64,
}

impl Growth {
    /// Whether the growth calls for a checkpoint under `policy`'s
    /// thresholds (roster.md, 3.15.7 Clients, "Proposing").
    pub fn calls_for_checkpoint(&self, policy: &CheckpointPolicy) -> bool {
        self.roster_events >= policy.roster_events || self.frame_bytes >= policy.frame_bytes
    }
}

/// The growth of a view that holds no checkpoint, from the genesis on:
/// what [`judge`] counts when it judges the view with its checkpoints.
pub(crate) fn plain_growth(log: &Log, plain: &Space<'_>) -> Growth {
    let mut growth = Growth::default();
    for &id in plain.view() {
        if id == log.id() {
            continue;
        }
        let Some(event) = log.event(id) else {
            continue;
        };
        if event.kind() == kind::UNIT {
            continue;
        }
        growth.frame_bytes = growth.frame_bytes.saturating_add(event.signed_len() as u64);
        if plain.is_roster(id) && plain.status(id).is_some_and(Status::is_valid) {
            growth.roster_events += 1;
        }
    }
    growth
}

/// A roster event the checkpoint in effect made late (roster.md, 3.15.1),
/// with the changes it made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LateRoster {
    /// The late event.
    pub event: EventId,
    /// Its author.
    pub author: DeviceId,
    /// Its changes.
    pub changes: Vec<Change>,
}

/// The record a checkpoint over a past would carry, as a proposal reads it:
/// the parents it cites, and the record of their past (roster.md, 3.15.3).
#[derive(Debug, Clone)]
pub(crate) struct Proposal {
    /// The parents.
    pub parents: Vec<EventId>,
    /// The record.
    pub record: Record,
    /// The standing entries the record gives its cut (peers.md, "Storage
    /// events"), which step 9 of its validity checks.
    pub standing: Vec<frasil_peers::body::StandingEntry>,
}

/// Validity verdicts taken as known by a judgement made with the same kept
/// checkpoint and the same inputs besides the log. A checkpoint's past is
/// fixed, and what a replica reads of it is not: while a record object, a
/// key or another log is missing, the checkpoint before it is held, or
/// events of its past are, and a verdict of a final class reached then may
/// change once that arrives.
#[derive(Debug, Clone, Default)]
pub(crate) struct ValiditySeed {
    kept: Option<EventId>,
    inputs: Vec<u8>,
    verdicts: BTreeMap<EventId, Status>,
}

/// What the last judgement of a replica's view says of its checkpoints.
#[derive(Debug, Clone, Default)]
pub(crate) struct Facts {
    /// Whether the view was judged with its checkpoints at all.
    pub active: bool,
    /// What the judgement froze of each unit of the past of the checkpoint
    /// [`Held::freeze`] named, with that checkpoint.
    pub frozen_units: Option<(EventId, BTreeMap<EventId, frasil_space::FrozenUnit>)>,
    /// Every checkpoint the replica opened, whatever its verdict, with its
    /// roster part.
    pub parts: BTreeMap<EventId, CheckpointPart>,
    /// The checkpoints held apart from the view, which rest on the own stubs
    /// of a snapshot unit not yet judged (units.md, 3.9 "Where stubs come
    /// from"), with their roster parts: the replica reads their records to
    /// judge that unit.
    pub apart: BTreeMap<EventId, CheckpointPart>,
    /// The checkpoints whose record the replica reads.
    pub records: BTreeSet<EventId>,
    /// The chain in effect, oldest first.
    pub chain: Vec<EventId>,
    /// The valid checkpoints waiting for votes.
    pub pending: Vec<PendingCheckpoint>,
    /// The checkpoint this device follows.
    pub following: Option<EventId>,
    /// Checkpoints void as `BadCheckpoint`.
    pub bad: BTreeSet<EventId>,
    /// Events void as `Late`.
    pub late: BTreeSet<EventId>,
    /// Events void as `MixedCut`.
    pub mixed: BTreeSet<EventId>,
    /// The late roster events this replica opened.
    pub late_roster: Vec<LateRoster>,
    /// This device's own removals and demotions concurrent with the
    /// checkpoint it follows, which still waits for votes, that the view
    /// counts and that checkpoint's record does not: signed again after the
    /// checkpoint before it takes effect, they are not late (roster.md,
    /// 3.15.7, "Work concurrent with a checkpoint").
    pub beside: Vec<Change>,
    /// The members a valid roster event after the checkpoint in effect
    /// granted again, or raised above the level they held at its place,
    /// whoever signed it: this device signs no late removal or demotion of
    /// theirs again, which would undo what was decided since, and lists it
    /// for its administrator instead (roster.md, 3.15.7, "Work concurrent
    /// with a checkpoint"). A lowering or any other change leaves the late
    /// one to sign again.
    pub settled: BTreeSet<frasil_space::MemberRef>,
    /// The members of those removals that propagate by that record.
    pub beside_propagates: BTreeSet<frasil_space::MemberRef>,
    /// The roster history since the last checkpoint in effect.
    pub growth: Growth,
    /// The record a proposal asked for, over the parents it named.
    pub proposal: Option<Proposal>,
    /// Whether each pending checkpoint that waits for this device carries
    /// the record this device derives from its past, space members' keys
    /// 18 to 20 included (roster.md, 3.15.7, "Voting"), once known.
    pub agreement: BTreeMap<EventId, bool>,
    /// Pending checkpoints that wait for this device whose record it cannot
    /// derive yet: it waits for other logs before it votes.
    pub unsure: BTreeSet<EventId>,
    /// Each pending checkpoint whose record leaves out an administrator's
    /// slot ([`slots_left_out`]), with those administrators, read from its
    /// record and its cut (roster.md, 3.15.7, "A record that leaves out an
    /// administrator's slot"): the device judges and votes for it as for
    /// any other, and tells the application.
    pub left_out: BTreeMap<EventId, BTreeSet<DeviceId>>,
    /// Checkpoints this device never builds on, contested for it (roster.md,
    /// 3.15.7, "Contested checkpoints"; `Checkpointed::contest`): none that
    /// its own events already follow.
    pub withheld: BTreeSet<EventId>,
    /// Each contested checkpoint's lowering events (roster.md, 3.15.7,
    /// "Contested checkpoints"): those of its past, then those of this
    /// device's view concurrent with it. One the device's own events
    /// already follow is listed here and is not among `withheld`.
    pub contests: BTreeMap<EventId, (Vec<EventId>, Vec<EventId>)>,
    /// The checkpoints this judgement found stable, each with the events
    /// it found it stable over, and those it was given as known: what the
    /// next judgement takes as known (`Checkpointed::seed_stable`).
    pub stable_seed: BTreeMap<EventId, BTreeSet<EventId>>,
    /// The final validity verdicts of checkpoints, with the kept checkpoint
    /// and the inputs ([`Held::inputs`]) they were reached under
    /// (`Checkpointed::seed_validity`).
    pub validity_seed: ValiditySeed,
    /// Rivals of the kept checkpoint (roster.md, 3.15.6): while one is held,
    /// every event is pending until the device holds the rival's past.
    pub rivals: Vec<EventId>,
    /// The events the device fetches to judge a rival: the parents in its
    /// past the replica does not hold.
    pub rival_wanted: Vec<EventId>,
    /// The events the device fetches to judge a checkpoint whose past holds
    /// events it collected (units.md, 3.7 Collecting, "A checkpoint's
    /// past"; `Checkpointed::set_collected`).
    pub past_wanted: Vec<EventId>,
    /// The events the records of the chain place in its checkpoints' pasts
    /// where the replica collected units of them, so that their parents no
    /// longer lead there (units.md, 3.7 Collecting, "A checkpoint's past";
    /// `Checkpointed::past_by_record`): forgetting reads them as of the
    /// past it forgets.
    pub past_by_record: BTreeSet<EventId>,
    /// Checkpoints with a held removal of their author concurrent with them
    /// (roster.md, section 4, "A backdated checkpoint"), with the removal.
    pub backdated: Vec<(EventId, EventId)>,
    /// Whether a valid checkpoint concurrent with the last one in effect,
    /// with a smaller ID, is held and not in the chain: the chain may still
    /// move to it, so the device does not forget yet.
    pub contested: bool,
    /// Pending checkpoints whose record has the device at `administer`, or
    /// of whose electorate it is, and whose cut an always-on peer it reaches
    /// does not hold yet: the device votes for them by no event until each
    /// does (peers.md, "The administrator's duties"), and so builds on none
    /// of them but the one it follows, which its own events already follow
    /// or which it signed.
    pub unacknowledged: BTreeSet<EventId>,
    /// The checkpoints the replica opened that are concurrent with the one
    /// this device follows: neither at or before it nor after it
    /// (events.md, 3.11 Cuts, "Order among checkpoints"). An event that
    /// follows one hands it down to every event that cites it (events.md,
    /// 3.11 Cuts). The device cites no event that follows one of them and
    /// that is not valid, or is an anchor or of an ignorable kind
    /// (roster.md, 3.15.7, "Following").
    pub concurrent: BTreeSet<EventId>,
}

/// The checkpoint among `avoid` that an event citing `parents` would
/// reach, if any: the device builds on none of them (roster.md, 3.15.7
/// "Voting", section 4 "A backdated checkpoint"). A parent held as a stub
/// reaches what its stub's cuts reach, as it contributes them to the
/// event's cuts (events.md, 3.11 Cuts).
pub(crate) fn reaches_avoided(
    log: &Log,
    avoid: &BTreeSet<EventId>,
    parents: &[EventId],
) -> Option<EventId> {
    avoid
        .iter()
        .copied()
        .find(|&c| parents.iter().any(|&p| reaches(log, p, c)))
}

/// Whether `id` is `c` or its cuts reach `c`: a placed or witnessed
/// event's from its envelope, a stub's from the cuts it carries.
fn reaches(log: &Log, id: EventId, c: EventId) -> bool {
    if id == c || log.follows(id, c) == Ok(true) {
        return true;
    }
    if log.contains(id) || log.witnessed(id).is_some() {
        return false;
    }
    log.stub(id).is_some_and(|stub| {
        stub.cuts
            .iter()
            .any(|&cut| cut == c || log.follows(cut, c) == Ok(true))
    })
}

/// The space events of `space_events` that `clear` admits and that are
/// maximal among those it admits: every one a device that builds on no
/// event of some checkpoints cites, which units.md, 3.4 "What a writer
/// does", item 3, asks of the view it builds on. `clear` admits an event
/// that reaches none of those checkpoints ([`reaches_avoided`]) and that
/// the device does not leave uncited for another reason.
pub(crate) fn clear_space(
    log: &Log,
    clear: impl Fn(EventId) -> bool,
    space_events: &[EventId],
) -> BTreeSet<EventId> {
    let space: Vec<EventId> = space_events
        .iter()
        .copied()
        .filter(|&id| clear(id))
        .collect();
    let space: BTreeSet<EventId> = space
        .iter()
        .copied()
        .filter(|&id| !space.iter().any(|&o| o != id && log.precedes(id, o)))
        .collect();
    space
}

/// The events that a walk down from `heads` meets first that `clear`
/// admits ([`clear_space`]): each head it admits, and in the place of one
/// it does not, the latest placed events of its past that it admits, so
/// that the device's own grant and the rotations before a checkpoint it
/// avoids stay in what it cites. The walk stops at the events of `space`
/// ([`clear_space`]), which are cited anyway. An ID the log does not hold
/// as a placed event, a stub's among them, is no event a device cites, and
/// the walk ends there.
pub(crate) fn clear_below(
    log: &Log,
    clear: impl Fn(EventId) -> bool,
    heads: impl IntoIterator<Item = EventId>,
    space: &BTreeSet<EventId>,
) -> BTreeSet<EventId> {
    let mut kept = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut todo: Vec<EventId> = heads.into_iter().collect();
    while let Some(id) = todo.pop() {
        if !seen.insert(id) || space.contains(&id) {
            continue;
        }
        let Some(event) = log.event(id) else {
            continue;
        };
        if clear(id) {
            kept.insert(id);
        } else {
            todo.extend(event.parents().iter().copied());
        }
    }
    kept
}

/// The number of events a walk kept past which [`avoiding`] walks the past
/// of each event cited anyway once.
const MANY_KEPT: usize = 32;

/// What a device cites when it builds on no event of the checkpoints a
/// walk avoided (roster.md, 3.15.7 "Following" and "Voting"): `prev`, the
/// space events of `space` ([`clear_space`]), and the events of `kept`
/// ([`clear_below`]) in the past of none of those nor of another of `kept`.
/// A space event stays even in the past of another event cited, since a
/// partial replica reads a unit's place from the space events it cites
/// (units.md, 3.15 "Proven order").
pub(crate) fn avoiding(
    log: &Log,
    kept: &BTreeSet<EventId>,
    space: &BTreeSet<EventId>,
    prev: Option<EventId>,
) -> Vec<EventId> {
    // With many events kept, one walk of the past of each event cited
    // anyway leaves out what lies before it; `precedes` walks once for
    // each pair.
    let left: Cow<'_, BTreeSet<EventId>> = if kept.len() > MANY_KEPT {
        let cited: Vec<(EventId, frasil_events::Ancestry<'_>)> = space
            .iter()
            .chain(&prev)
            .map(|&id| (id, log.ancestry(id)))
            .collect();
        Cow::Owned(
            kept.iter()
                .copied()
                .filter(|&id| {
                    !cited
                        .iter()
                        .any(|(other, past)| *other != id && past.includes(id))
                })
                .collect(),
        )
    } else {
        Cow::Borrowed(kept)
    };
    let mut out: BTreeSet<EventId> = left
        .iter()
        .copied()
        .filter(|&id| {
            !left
                .iter()
                .chain(space)
                .chain(&prev)
                .any(|&other| other != id && log.precedes(id, other))
        })
        .collect();
    out.extend(space);
    out.extend(prev);
    out.into_iter().collect()
}

/// A walk [`clear_below`] made from the heads of the events a device may
/// cite, kept beside them: what [`Replica::parents`](crate::replica::Replica::parents)
/// reads while they, the checkpoints avoided, those concurrent with the
/// one followed and the space events clear of those stay as they were.
#[derive(Clone, Debug)]
pub(crate) struct Walked {
    /// The checkpoints the walk avoided.
    pub avoid: BTreeSet<EventId>,
    /// The checkpoints concurrent with the one followed
    /// ([`Facts::concurrent`]), beside which the walk passed over events
    /// ([`Replica::passes_over`](crate::replica::Replica::passes_over)).
    pub concurrent: BTreeSet<EventId>,
    /// The space events clear of them ([`clear_space`]).
    pub space: BTreeSet<EventId>,
    /// What the walk met first that reaches none of them.
    pub kept: BTreeSet<EventId>,
}

/// The administrators of a checkpoint's record that it gives no `slot`
/// entry (roster.md, 2.8, key 13) although the skeleton its `slot` entries
/// read holds a slot for them (roster.md, 3.15.5, Skeleton): a slot of its
/// cut, with `slots`, that no entry names and that `slot_device` maps to
/// such an administrator. A client proposes no checkpoint for which this is
/// not empty, and votes for none (roster.md, 3.15.7, "A record that leaves
/// out an administrator's slot").
pub(crate) fn slots_left_out(
    record: &Record,
    slots: &[frasil_peers::body::SlotEntry],
    slot_device: impl Fn(frasil_peers::body::SlotId) -> Option<DeviceId>,
) -> BTreeSet<DeviceId> {
    let without = without_slot(record);
    if without.is_empty() {
        return BTreeSet::new();
    }
    let named: BTreeSet<frasil_peers::body::SlotId> =
        frasil_space::checkpoint::record_slots(record)
            .into_iter()
            .flatten()
            .map(|named| named.slot)
            .collect();
    slots
        .iter()
        .map(|entry| entry.slot)
        .filter(|slot| !named.contains(slot))
        .filter_map(slot_device)
        .filter(|device| without.contains(device))
        .collect()
}

/// The administrators a record gives no `slot` entry (roster.md, 2.8,
/// key 13).
pub(crate) fn without_slot(record: &Record) -> BTreeSet<DeviceId> {
    record
        .members
        .iter()
        .filter(|entry| {
            entry.member.kind == frasil_space::MemberType::Device
                && entry.level == frasil_space::Level::Administer
                && entry.slot.is_none()
        })
        .map(|entry| DeviceId(entry.member.id))
        .collect()
}

/// [`slots_left_out`] for the checkpoint `c` the log holds with its cut and
/// its record: a slot of the cut maps to the device whose entry in the
/// record of `c`'s predecessor names it, else to the device the roster
/// event whose twin made it grants `administer` at the slot's index, as
/// `space` reads that event ([`crate::skeleton::grantee`]). It reads the
/// checkpoint's own record and cut, never the current roster.
fn left_out_of(
    log: &Log,
    space: &Space<'_>,
    c: EventId,
    record: &Record,
    previous: Option<&Record>,
) -> BTreeSet<DeviceId> {
    if without_slot(record).is_empty() {
        return BTreeSet::new();
    }
    let Some(cut) = log
        .event(c)
        .and_then(frasil_peers::skeleton::named_twin)
        .and_then(|cut| log.event(cut))
        .and_then(frasil_peers::cut::read_cut)
    else {
        return BTreeSet::new();
    };
    let before: BTreeMap<frasil_peers::body::SlotId, DeviceId> = previous
        .into_iter()
        .flat_map(|record| &record.members)
        .filter_map(|entry| {
            let slot = entry.slot.as_ref()?;
            let index = u8::try_from(slot.index).ok()?;
            Some((
                frasil_peers::body::SlotId::new(slot.commitment, index, slot.maker),
                DeviceId(entry.member.id),
            ))
        })
        .collect();
    slots_left_out(record, &cut.slots, |slot| {
        before
            .get(&slot)
            .copied()
            .or_else(|| crate::skeleton::grantee(space, log, slot))
    })
}

impl Facts {
    /// The checkpoints this device builds on no event of: those it
    /// withholds itself from, those whose record differs from its own
    /// derivation, those whose record it cannot derive yet, and those it
    /// waits to vote for until a peer it reaches holds their cut, other
    /// than the one it follows.
    pub fn avoided(&self) -> BTreeSet<EventId> {
        let mut out = self.withheld.clone();
        out.extend(self.unsure.iter().copied());
        out.extend(self.refused());
        out.extend(
            self.unacknowledged
                .iter()
                .copied()
                .filter(|&c| Some(c) != self.following),
        );
        out
    }

    /// Pending checkpoints whose record differs from this device's own
    /// derivation: it never votes for them.
    pub fn refused(&self) -> BTreeSet<EventId> {
        self.agreement
            .iter()
            .filter(|(_, agrees)| !**agrees)
            .map(|(c, _)| *c)
            .collect()
    }

    /// The last checkpoint in effect.
    pub fn last(&self) -> Option<EventId> {
        self.chain.last().copied()
    }

    /// The checkpoints known, as the cuts check reads them: every opened
    /// checkpoint, whatever its verdict.
    pub fn ids(&self) -> BTreeSet<EventId> {
        self.parts.keys().copied().collect()
    }

    /// Every checkpoint whose record the replica reads: those of the view,
    /// and those held apart from it ([`Facts::apart`]).
    pub fn every_part(&self) -> impl Iterator<Item = (&EventId, &CheckpointPart)> {
        self.parts.iter().chain(&self.apart)
    }

    /// The locators of record objects the replica cannot read yet.
    pub fn records_wanted(&self) -> Vec<Locator> {
        self.every_part()
            .filter(|(id, _)| !self.records.contains(id))
            .map(|(_, part)| part.locator)
            .collect()
    }
}

/// The devices whose next checkpoint records carry record key 9, a key a
/// later document defines (roster.md, 2.8 The checkpoint record, step 3):
/// what a device of a later version would sign, for tests.
#[cfg(test)]
pub(crate) static LATER_RECORD_KEY: std::sync::Mutex<BTreeSet<DeviceId>> =
    std::sync::Mutex::new(BTreeSet::new());

/// The devices whose next checkpoint records leave out their last member:
/// a record other than the one its past gives, so that the checkpoint is
/// void (`BadCheckpoint`, roster.md, 3.15.2), for tests.
#[cfg(test)]
pub(crate) static SHORT_RECORD: std::sync::Mutex<BTreeSet<DeviceId>> =
    std::sync::Mutex::new(BTreeSet::new());

/// The devices whose removals beside a waiting checkpoint cannot be signed
/// again (`Engine::resign_beside_waiting`), as when signing fails, for
/// tests.
#[cfg(test)]
pub(crate) static BESIDE_FAILS: std::sync::Mutex<BTreeSet<DeviceId>> =
    std::sync::Mutex::new(BTreeSet::new());

/// For each device, the members whose roster events it signs are too large
/// in bytes when they hold more than one change or name one of them, for
/// tests.
#[cfg(test)]
pub(crate) static TOO_LARGE: std::sync::Mutex<
    BTreeMap<DeviceId, BTreeSet<frasil_space::MemberRef>>,
> = std::sync::Mutex::new(BTreeMap::new());

/// What a replica keeps of its checkpoints between refreshes, beside the
/// facts its last judgement gave.
#[derive(Debug, Clone, Default)]
pub(crate) struct Held {
    /// The facts of the last judgement.
    pub facts: Facts,
    /// The checkpoint the replica keeps after forgetting what came before
    /// it, with its record (roster.md, 3.15.6).
    pub kept: Option<Kept>,
    /// Record object keys a space snapshot handed over, by checkpoint
    /// (units.md, "The space snapshot", key 13).
    pub object_keys: BTreeMap<EventId, Zeroizing<[u8; 32]>>,
    /// Validated record reads, by checkpoint, made outside judgement.
    pub record_reads: BTreeMap<EventId, frasil_units::record::RecordRead>,
    /// The parents of a checkpoint this device is about to propose: the
    /// next judgement derives the record of their past.
    pub propose: Option<Vec<EventId>>,
    /// The pseudonym that signs that checkpoint's cut, for "An author with
    /// no slot" (roster.md, 2.8, "Slot entries"), and whether the record is
    /// written in the first form whatever "The form of a proposal" says
    /// (roster.md, 3.15.7), as a client without that rule writes it.
    /// `None`: the form that rule chooses, for no claim.
    pub propose_as: Option<(DeviceId, bool)>,
    /// The records the last judgement read, by checkpoint.
    pub records: BTreeMap<EventId, Arc<Record>>,
    /// The verdicts of the events of the kept checkpoint's past that a
    /// replica that forgot keeps (its units, roots, enrolments, releases and
    /// restores): it decided them on the whole past before it forgot, and
    /// holds them, never judging them again (roster.md, 3.15.6).
    pub frozen: BTreeMap<EventId, Status>,
    /// The kept checkpoint named at load, until its record reads.
    pub kept_id: Option<EventId>,
    /// The verdicts the event records kept, read at load: those of events
    /// that do not follow the kept checkpoint are held as `frozen` are.
    pub recorded: BTreeMap<EventId, Status>,
    /// The events whose record kept a valid verdict at load, reached by
    /// this device under keys it derived (no `0x02` flag, at-rest.md): a
    /// checkpoint among them stays valid while units of its past that the
    /// replica collected are gone (units.md, 3.7 Collecting, "A
    /// checkpoint's past"; [`Checkpointed::set_judged_whole`]).
    pub judged_whole: BTreeSet<EventId>,
    /// The events the replica holds as stubs that its base does not give:
    /// those it, or the member whose stubs it placed on, collected
    /// ([`Checkpointed::set_collected`]). Set before each judgement.
    pub collected: BTreeSet<EventId>,
    /// The events the replica holds only as stubs of the base it started
    /// from ([`Checkpointed::set_based`]). Set before each judgement.
    pub based: BTreeSet<EventId>,
    /// Checkpoint envelopes a snapshot handed over before the genesis is
    /// placed.
    pub envelopes: Vec<Event>,
    /// The envelopes a space snapshot handed over (units.md, "The space
    /// snapshot", key 14), or the store kept of one, held uncounted until
    /// the replica can tell which it keeps: those its kept checkpoint's
    /// cuts reach, and those of that checkpoint's past that an event, stub
    /// or envelope it keeps declares (roster.md, 3.15.6, "Starting from a
    /// checkpoint"; [`crate::replica::Replica::take_handed`]).
    pub handed: BTreeMap<EventId, Event>,
    /// Envelopes the replica neither keeps nor holds aside any more: those
    /// an earlier snapshot handed it when it starts from another
    /// checkpoint, those it lets go of, and those it held aside or kept
    /// and does not keep when it forgets. Their `event` records in state 6
    /// are deleted, so that the store holds what the replica keeps
    /// (at-rest.md, "Starting from a checkpoint").
    pub released: BTreeSet<EventId>,
    /// The IDs of dropped events read at load, taken once the log's events
    /// are placed ([`crate::replica::Replica::take_restored_dropped`]).
    pub restored_dropped: Vec<EventId>,
    /// Whether the genesis's descriptor is a later document's (roster.md,
    /// "The space descriptor"): the replica holds every event after it and
    /// signs nothing in the space, even while it holds no other event.
    pub later_descriptor: bool,
    /// Why each event the replica forgot is dropped, with its kind and,
    /// for a parent of a kept event, its height: what its `dropped` record
    /// keeps (at-rest.md, the `dropped` table).
    pub dropped_origins: BTreeMap<EventId, frasil_store::tables::DroppedOrigin>,
    /// What the next judgement reads besides the log's events: the
    /// replica's keys, other logs, record objects and envelopes, as one
    /// fingerprint the replica sets before it judges.
    pub inputs: Vec<u8>,
    /// The judgement of the past of the first checkpoint of the chain, with
    /// the inputs it was made under: taken as known by the next judgement
    /// under the same ([`Checkpointed::seed_judged`]).
    pub before: Option<(Vec<u8>, BTreeSet<EventId>, frasil_space::Judged)>,
    /// The units of the past of the last checkpoint of the chain, each as
    /// the view that judged it reads it, with what they were read under:
    /// taken as known by the next judgement under the same
    /// ([`Judgement::past_units`]).
    pub past_units: Option<PastUnits>,
    /// What each always-on peer the device reaches is known to hold: an
    /// administrator votes for a pending checkpoint only once each holds its
    /// cut (peers.md, "The administrator's duties"), and meanwhile builds on
    /// it only if it signed it or its own events already follow it
    /// ([`Facts::unacknowledged`]).
    pub peer_holdings: Vec<BTreeSet<EventId>>,
    /// The event that voids each event `recorded` names, from key 8 of its
    /// `event` record.
    pub recorded_by: BTreeMap<EventId, EventId>,
    /// The checkpoint whose past the device is about to forget: the next
    /// judgement freezes each unit of that past
    /// ([`Checkpointed::frozen_units`]).
    pub freeze: Option<EventId>,
    /// What the stretches of the chain before its last checkpoint that the
    /// replica read for other spaces were judged under ([`earlier_key`]):
    /// a judgement under the same does not judge them again. Empty when it
    /// holds none.
    pub earlier_key: Vec<u8>,
    /// What those stretches read besides the log's events: the inputs of a
    /// judgement, of the other spaces only those they may read. Read at each
    /// pass, as [`Self::inputs`] is.
    pub earlier_inputs: Vec<u8>,
    /// The members of this device's own removals and demotions beside a
    /// checkpoint, or late, that it found it can never sign again, their
    /// event too large even alone: it signs nothing else before them no
    /// longer, and lists them once late (roster.md, 3.15.7, "Work
    /// concurrent with a checkpoint"). Kept in memory only: after a
    /// restart, the device finds them again.
    pub unsignable: BTreeSet<frasil_space::MemberRef>,
}

/// What the stretches before the last checkpoint of `chain` are judged
/// under: the chain, the kept checkpoint and what they read (`inputs`,
/// [`Held::earlier_inputs`]). Empty for a chain with no stretch before its
/// last checkpoint.
pub(crate) fn earlier_key(chain: &[EventId], kept: Option<EventId>, inputs: &[u8]) -> Vec<u8> {
    if chain.is_empty() || (chain.len() < 2 && kept.is_some()) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for c in chain {
        out.extend_from_slice(&c.0);
    }
    out.push(0xff);
    if let Some(kept) = kept {
        out.extend_from_slice(&kept.0);
    }
    out.push(0xff);
    out.extend_from_slice(inputs);
    out
}

/// Whether a storage event of a checkpoint's past is one a replica that
/// forgot keeps: a root or an enrolment, which a cut's slots name, or a
/// release or a restore (roster.md, 3.15.6, "What must be kept").
pub(crate) fn kept_storage(event: &Event) -> bool {
    use frasil_peers::body::StorageBody;
    event.kind() == kind::STORAGE
        && matches!(
            StorageBody::read(event.unverified_body()),
            Ok(StorageBody::Root { .. }
                | StorageBody::Enrol { .. }
                | StorageBody::Release { .. }
                | StorageBody::Restore(_))
        )
}

/// What a replica that started from checkpoint `c`, a snapshot handing
/// over its record key, still fetches of the frame before `c`'s world
/// (units.md, 3.10 The space snapshot, "The checkpoint";
/// [`frasil_units::snapshot::SnapshotCheckpoint::fetches_through`]): the
/// checkpoint, the checkpoints its cuts reach that it keeps no envelope
/// of, its skeleton cut, then the roots and enrolments the cut names. Empty
/// where it holds them all, and for a replica that never started from a
/// snapshot's checkpoint.
pub(crate) fn start_fetches(log: &Log, held: &Held) -> Vec<EventId> {
    let Some(c) = held.kept_id else {
        return Vec::new();
    };
    let Some(record_key) = held.object_keys.get(&c) else {
        return Vec::new();
    };
    let section = frasil_units::snapshot::SnapshotCheckpoint {
        checkpoint: c,
        record_key: **record_key,
        cut_chain: log
            .kept_envelopes()
            .chain(held.handed.values())
            .map(Event::signed)
            .collect(),
    };
    let checkpoint = log.event(c);
    let cut = checkpoint
        .and_then(frasil_units::snapshot::twin_of)
        .and_then(|twin| log.event(twin));
    section
        .fetches_through(&log.id(), checkpoint, cut, |id| {
            log.contains(*id)
                || log.kept_envelope_of(*id).is_some()
                || held.handed.contains_key(id)
                || log.is_dropped(*id)
        })
        .unwrap_or_default()
}

/// The units of the past of a checkpoint `c`, each read in the view that
/// judged it ([`Checkpointed::frozen_units`]), with what that reading is a
/// function of: the judgement's inputs besides the log, the chain up to
/// `c`, the kept checkpoint of a replica that forgot, and the events of
/// `c`'s past it holds. A reading under the same, whose units still have
/// the verdicts it read them with, is the reading again.
#[derive(Debug, Clone)]
pub(crate) struct PastUnits {
    inputs: Vec<u8>,
    chain: Vec<EventId>,
    kept: Option<EventId>,
    past: BTreeSet<EventId>,
    /// Each unit, read.
    pub units: Arc<BTreeMap<EventId, frasil_space::FrozenUnit>>,
}

impl PastUnits {
    /// The events of `c`'s past among `held`.
    fn past_of(log: &Log, c: EventId, held: &BTreeSet<EventId>) -> BTreeSet<EventId> {
        log.past(c)
            .into_iter()
            .filter(|id| held.contains(id))
            .collect()
    }

    /// Whether this reading was made under `inputs`, `chain`, `kept` and
    /// `past`: then only the units' verdicts can make it stale.
    fn under(
        &self,
        inputs: &[u8],
        chain: &[EventId],
        kept: Option<EventId>,
        past: &BTreeSet<EventId>,
    ) -> bool {
        self.inputs == inputs && self.chain == chain && self.kept == kept && self.past == *past
    }

    /// The units of the past of `chain`'s last checkpoint among `held`,
    /// read in the view that judged each, or `known` when it was read
    /// under the same and each unit's verdict in `statuses` is the one it
    /// was read with.
    #[allow(clippy::too_many_arguments)]
    fn read(
        known: Option<&PastUnits>,
        log: &Log,
        checkpointed: &Checkpointed<'_>,
        inputs: &[u8],
        chain: &[EventId],
        kept: Option<EventId>,
        held: &BTreeSet<EventId>,
        statuses: &BTreeMap<EventId, Status>,
    ) -> Option<PastUnits> {
        let &c = chain.last()?;
        let past = Self::past_of(log, c, held);
        if let Some(known) = known
            && known.under(inputs, chain, kept, &past)
            && known
                .units
                .iter()
                .all(|(id, unit)| statuses.get(id) == Some(&unit.status))
        {
            return Some(known.clone());
        }
        let units = Arc::new(checkpointed.frozen_units(held, c));
        Some(PastUnits {
            inputs: inputs.to_vec(),
            chain: chain.to_vec(),
            kept,
            past,
            units,
        })
    }
}

/// A judgement of a view with its checkpoints.
pub(crate) struct Judgement {
    /// The units of the past of the last checkpoint of the chain, each with
    /// what the view that judged it reads at its place: its author's
    /// reach, its attribution and the events that void it (roster.md,
    /// 3.15.5, "Verdicts"; units.md, 3.17 "The past of a kept checkpoint").
    /// What a replica that forgets freezes of them, so that one that keeps
    /// everything shows what it shows.
    pub past_units: Option<PastUnits>,
    /// The facts.
    pub facts: Facts,
    /// Every event's verdict.
    pub statuses: BTreeMap<EventId, Status>,
    /// The roster of the view: that of the last world.
    pub roster: Roster,
    /// The policy of the view.
    pub policy: Policy,
    /// The world of the last checkpoint in effect, if one is.
    pub world: Option<KeyWorld>,
    /// The stretches of the chain in effect before that checkpoint, for
    /// what other spaces read of this one; `None` while the replica holds
    /// what they give under [`Self::earlier_key`] already.
    pub earlier: Option<Vec<frasil_space::Earlier>>,
    /// What those stretches are judged under: the chain in effect, the kept
    /// checkpoint and what they read ([`Held::earlier_key`]).
    pub earlier_key: Vec<u8>,
    /// With no checkpoint in effect and one in the view, the view resolved
    /// with each checkpoint's own verdict: what the device's levels, keys
    /// and the facts other logs read come from, whether it follows a
    /// waiting checkpoint, avoids one or holds only void ones.
    pub waiting: Option<WaitingView>,
    /// The world of the checkpoint the device follows, when that one still
    /// waits for votes: the device seals under its current state.
    pub following_world: Option<FollowingWorld>,
    /// The records read, by checkpoint.
    pub records: BTreeMap<EventId, Arc<Record>>,
    /// The kept checkpoint, once its record reads.
    pub kept: Option<Kept>,
    /// The resolution of the last world in effect, as the judgement made
    /// it, when the world was the one the last judgement had in effect: a
    /// replica resumes it as units after the checkpoint arrive.
    pub world_resolved: Option<frasil_space::Resolved>,
    /// The checkpoints of that world whose record the replica cannot read.
    pub world_unreadable: Vec<EventId>,
    /// The judgement of the past of the first checkpoint of the chain, for
    /// the next one ([`Held::before`]).
    pub before: Option<(Vec<u8>, BTreeSet<EventId>, frasil_space::Judged)>,
}

/// The view of a replica that holds a checkpoint and none in effect, as
/// its judgement read it (roster.md, 3.15.5, "Verdicts": without a chain
/// in effect, the view is resolved with each checkpoint's own verdict).
/// The events after a waiting or void checkpoint count there: a member
/// removed after it is out at once, for the levels, the key graph and what
/// other logs read of this one, as it is out of the roster, whether the
/// device follows that checkpoint or not. A view resolved without those
/// verdicts holds the checkpoint, and with it everything after it.
pub(crate) struct WaitingView {
    /// The resolution the judgement made, at a full replica.
    resolved: Option<frasil_space::Resolved>,
    /// The verdicts it decided before the procedure, to resolve the view
    /// again where it made none to hand over: at a partial replica, which
    /// judges in proven order, or when it read the view without the
    /// events after a checkpoint whose record it cannot read.
    presets: BTreeMap<EventId, Status>,
}

/// The world of a checkpoint the device follows while it waits for votes
/// (roster.md, 3.15.7 Clients, "Following"), and its resolution as the
/// judgement made it, when it kept it.
pub(crate) struct FollowingWorld {
    world: KeyWorld,
    resolved: Option<frasil_space::Resolved>,
}

impl FollowingWorld {
    /// The world, and its resolution when the judgement kept it.
    pub(crate) fn into_parts(self) -> (KeyWorld, Option<frasil_space::Resolved>) {
        (self.world, self.resolved)
    }
}

/// The view a replica that follows a checkpoint waiting for votes, with
/// none in effect, derives what it reads from ([`WaitingView`]), for the
/// view `plain` resolved without the checkpoints' verdicts. `None` when it
/// does not resolve, where the replica keeps `plain`.
pub(crate) fn resolve_waiting<'a>(
    waiting: WaitingView,
    plain: &Space<'a>,
    log: &'a Log,
    options: Options<'a>,
) -> Option<Space<'a>> {
    match waiting.resolved {
        Some(resolved) => Some(Space::resolve_appended_world(
            log,
            log,
            options,
            resolved,
            &[],
            &BTreeMap::new(),
        )),
        None => Space::resolve_checkpointed_as(
            log,
            Some(plain.view()),
            options,
            plain.replica(),
            frasil_space::Checkpointing {
                presets: waiting.presets,
                world: None,
            },
        )
        .ok(),
    }
}

/// The world of the checkpoint the device follows while it waits for
/// votes, resolved: the key graph rooted there gives the state the device
/// seals under (roster.md, 3.15.7 Clients, "Following"). `None` when the
/// device follows none that waits, or its world does not resolve.
/// `world` is that checkpoint's world, `resolved` its resolution as the
/// judgement kept it ([`FollowingWorld::into_parts`]), and `statuses` the
/// judgement's verdicts.
pub(crate) fn resolve_following<'a>(
    world: &'a KeyWorld,
    resolved: Option<frasil_space::Resolved>,
    log: &'a Log,
    options: Options<'a>,
) -> Option<Space<'a>> {
    match resolved {
        Some(resolved) => Some(Space::resolve_appended_world(
            world.log().log(),
            log,
            options,
            resolved,
            &[],
            &BTreeMap::new(),
        )),
        None => resolve_key_world(world, world.presets(), log, options),
    }
}

/// Opens the key world with the same cut-based skeleton the judgement
/// used. The world's own log omits the cut's retained roots and
/// enrolments, which the skeleton must read from the replica's log.
pub(crate) fn resolve_world<'a>(
    judgement: &'a Judgement,
    log: &'a Log,
    options: Options<'a>,
) -> Option<frasil_space::Space<'a>> {
    resolve_key_world(judgement.world.as_ref()?, &judgement.statuses, log, options)
}

/// What other spaces read of a space with a checkpoint in effect
/// ([`crate::granted`]): `world`, its last world resolved, with each earlier
/// stretch of its chain in effect as the view that judges its events gives
/// it, and the events outside all of them held and void (roster.md,
/// 3.15.5, "Verdicts"). `earlier` is what the stretches gave under
/// `judgement.earlier_key`, made again when the judgement judged them
/// ([`refresh_earlier`]). `graph` is the key graph of `world`'s view and
/// valid set. `unit_state` reads a unit's key reference, for the content
/// states of each stretch ([`crate::healing::stretch_states`]). With
/// `carried`, which names for each event the body-keys units that carry its
/// key, the stretches also give the top-ups they leave owed
/// ([`crate::granted::Stretches::top_ups`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn granted_facts(
    judgement: &Judgement,
    world: &Space<'_>,
    graph: &frasil_space::keygraph::graph::KeyGraph<
        '_,
        frasil_space::keygraph::space::SpaceHistory<'_, '_>,
    >,
    plain: &Space<'_>,
    log: &Log,
    options: Options<'_>,
    earlier: &mut Option<Arc<crate::granted::Stretches>>,
    unit_state: &dyn Fn(&frasil_events::Event) -> Option<frasil_keys::RotationSet>,
    carried: Option<&BTreeMap<EventId, Vec<EventId>>>,
) -> crate::granted::GrantedFacts {
    refresh_earlier(judgement, plain, log, options, earlier, unit_state, carried);
    joined_facts(world, graph, plain, log, earlier.as_deref())
}

/// What the stretches of the chain in effect before its last checkpoint
/// give under `judgement.earlier_key` ([`crate::granted::Stretches`]):
/// made again into `earlier` when the judgement judged them, none when the
/// chain has no earlier stretch, and kept otherwise. `unit_state` reads a
/// unit's key reference; with `carried`, the stretches also give the
/// top-ups they leave owed.
pub(crate) fn refresh_earlier(
    judgement: &Judgement,
    plain: &Space<'_>,
    log: &Log,
    options: Options<'_>,
    earlier: &mut Option<Arc<crate::granted::Stretches>>,
    unit_state: &dyn Fn(&frasil_events::Event) -> Option<frasil_keys::RotationSet>,
    carried: Option<&BTreeMap<EventId, Vec<EventId>>>,
) {
    if judgement.earlier_key.is_empty() {
        *earlier = None;
    } else if let Some(stretches) = &judgement.earlier {
        *earlier = Some(Arc::new(stretches_facts(
            stretches,
            &judgement.statuses,
            plain,
            log,
            options,
            unit_state,
            carried,
        )));
    }
}

/// [`granted_facts`] once `earlier` is made: `world` with the stretches
/// joined and the events outside all of them held and void.
pub(crate) fn joined_facts(
    world: &Space<'_>,
    graph: &frasil_space::keygraph::graph::KeyGraph<
        '_,
        frasil_space::keygraph::space::SpaceHistory<'_, '_>,
    >,
    plain: &Space<'_>,
    log: &Log,
    earlier: Option<&crate::granted::Stretches>,
) -> crate::granted::GrantedFacts {
    let mut facts = crate::granted::GrantedFacts::of(world, log, Some(graph));
    if let Some(stretches) = earlier {
        facts.join_earlier(stretches, world);
    }
    facts.hold_rest(plain.view());
    facts
}

/// What the stretches give, each resolved in the view that judges its
/// events, the last first.
///
/// With `carried`, the top-ups each stretch leaves owed: those of a break
/// in it whose key no body-keys unit after the break there carries
/// ([`crate::top_ups::owed`]), less those a body-keys unit valid in a later
/// stretch carries ([`crate::top_ups::handed`]).
fn stretches_facts(
    stretches: &[frasil_space::Earlier],
    statuses: &BTreeMap<EventId, Status>,
    plain: &Space<'_>,
    log: &Log,
    options: Options<'_>,
    unit_state: &dyn Fn(&frasil_events::Event) -> Option<frasil_keys::RotationSet>,
    carried: Option<&BTreeMap<EventId, Vec<EventId>>>,
) -> crate::granted::Stretches {
    let mut out = crate::granted::Stretches::default();
    // The top-ups of each stretch, the last first, and the events whose
    // key a body-keys unit of a later stretch hands.
    let mut top_ups: Vec<Vec<EventId>> = Vec::new();
    let mut handed: BTreeSet<EventId> = BTreeSet::new();
    let mut resolved = Vec::new();
    for stretch in stretches.iter().rev() {
        let space = match stretch {
            frasil_space::Earlier::Past { view, presets } => Space::resolve_checkpointed_as(
                log,
                Some(view),
                options,
                plain.replica(),
                frasil_space::Checkpointing {
                    presets: presets.clone(),
                    world: None,
                },
            )
            .ok(),
            frasil_space::Earlier::World(world) => resolve_key_world(world, statuses, log, options),
        };
        if let Some(space) = space {
            out.add_earlier(&space, log.id());
            if let Some(carried) = carried {
                let owed = crate::top_ups::owed(&space, log, carried, |event| {
                    unit_state(event).map(|state| state.ids().to_vec())
                });
                top_ups.push(
                    owed.ids
                        .into_iter()
                        .filter(|id| !handed.contains(id))
                        .collect(),
                );
                handed.extend(crate::top_ups::handed(&space, carried));
            }
            resolved.push(space);
        }
    }
    out.set_top_ups(top_ups.into_iter().rev().flatten().collect());
    // The content states, from the first stretch on: each stretch counts
    // its own deliveries of earlier states by what the stretches before it
    // tell.
    let mut told = frasil_space::keygraph::SpacePast::default();
    let mut states = Vec::new();
    for space in resolved.iter().rev() {
        let (found, tells) = crate::healing::stretch_states(space, log, unit_state, &told);
        states.push(found);
        told.push(tells);
    }
    states.reverse();
    out.set_states(states, told);
    out
}

/// [`resolve_world`], for `world` with the verdicts `statuses` of the
/// judgement that built it.
fn resolve_key_world<'a>(
    world: &'a KeyWorld,
    statuses: &BTreeMap<EventId, Status>,
    log: &'a Log,
    options: Options<'a>,
) -> Option<frasil_space::Space<'a>> {
    let checkpoint = world.checkpoint();
    let cut = log
        .event(checkpoint)
        .and_then(frasil_peers::skeleton::named_twin)?;
    let body = log.event(cut).and_then(frasil_peers::cut::read_cut)?;
    let members: BTreeSet<EventId> = world
        .log()
        .view()
        .iter()
        .copied()
        .filter(|&id| id != checkpoint && id != log.id())
        .collect();
    let held = members.iter().copied().chain([cut]).collect();
    let peer = frasil_peers::cut::PeerCuts::truncated(log, log, held, cut);
    let cuts = peer
        .cuts()
        .map(|(id, _)| id)
        .filter(|&id| id != cut && members.contains(&id))
        .map(|id| (id, peer.validity(id)))
        .collect();
    let skeleton = frasil_peers::skeleton::Skeleton::after_cut(log, cut, &body, members, cuts);
    // Ordinary valid roster events must be resolved, rather than preset:
    // only the checkpoint procedure decides checkpoint verdicts in advance.
    let presets = statuses
        .iter()
        .filter(|(_, status)| {
            !status.is_valid() || matches!(status, Status::Valid(frasil_space::Valid::Checkpoint))
        })
        .map(|(&id, &status)| (id, status))
        .collect();
    world
        .log()
        .resolve_with_skeleton(options, world.record(), presets, Some(skeleton))
        .ok()
}

/// [`Facts::beside`] for checkpoint `c`, with `record` its record: each
/// removal, and each demotion, of a member the record keeps (above the
/// level set) that `me` signed beside `c`, whose effect the judged view
/// still shows, unless `me` signed it again after `c`.
fn beside_waiting(
    checkpointed: &Checkpointed<'_>,
    plain: &Space<'_>,
    judged: &frasil_space::Judged,
    c: EventId,
    record: &Record,
    log: &Log,
    me: &DeviceId,
) -> Vec<Change> {
    let mut after: Vec<Change> = Vec::new();
    let mut own: Vec<Change> = Vec::new();
    for &id in plain.view() {
        if log.event(id).is_none_or(|event| event.author() != me) {
            continue;
        }
        let Some(opened) = plain.opened(id).filter(|o| o.checkpoint().is_none()) else {
            continue;
        };
        if checkpointed.follows(id, c) == Ok(true) {
            after.extend(opened.changes().iter().cloned());
        } else if checkpointed.concurrent(id, c) == Ok(true)
            && judged.statuses.get(&id).is_some_and(Status::is_valid)
        {
            own.extend(opened.changes().iter().cloned());
        }
    }
    let mut out: Vec<Change> = Vec::new();
    for change in own {
        let Some(member) = change.member else {
            continue;
        };
        // Lowering an administrator takes a twin, which the skeleton allows
        // once: that change is signed again when it is late.
        let Some(kept) = record
            .members
            .iter()
            .find(|entry| entry.member == member && entry.level != frasil_space::Level::Administer)
        else {
            continue;
        };
        let stands = match change.op {
            frasil_space::Op::Remove => !judged.roster.is_in(&member),
            frasil_space::Op::Change => change.level.is_some_and(|level| {
                kept.level > level
                    && judged
                        .roster
                        .state(&member)
                        .is_some_and(|state| state.level <= level)
            }),
            _ => false,
        };
        let again = after.iter().any(|done| {
            done.member == Some(member)
                && (done.op == frasil_space::Op::Remove
                    || (done.op == change.op && done.level <= change.level))
        });
        if stands && !again && !out.iter().any(|o| o.member == Some(member)) {
            out.push(change);
        }
    }
    out
}

/// Leaves out of `beside`, `me`'s own removals and demotions beside the
/// checkpoint it follows ([`Facts::beside`]), each change that
/// checkpoint's world, resolved as `world`, refuses, so that each event
/// that signs them again is valid there (roster.md, 3.15.7, "Work
/// concurrent with a checkpoint"): a change of a member the world holds out
/// already or at `administer`, a demotion to a level the member holds
/// already or above, and every change when `me` does not administer there.
/// Those stay concurrent with the checkpoint, and become late once it takes
/// effect.
pub(crate) fn accepted_in_world(beside: &mut Vec<Change>, world: &Space<'_>, me: &DeviceId) {
    use frasil_space::{Level, Op};
    let roster = world.roster();
    let own = frasil_space::MemberRef::device(*me);
    if roster
        .state(&own)
        .is_none_or(|state| state.level != Level::Administer)
    {
        beside.clear();
        return;
    }
    beside.retain(|change| {
        let Some(state) = change.member.and_then(|member| roster.state(&member)) else {
            return false;
        };
        if state.level == Level::Administer {
            return false;
        }
        match change.op {
            Op::Remove => true,
            Op::Change => change.level.is_some_and(|level| state.level > level),
            _ => false,
        }
    });
}

/// [`Facts::settled`] after checkpoint `c` in effect, with `record` its
/// record: each member that a valid roster event after `c` grants, or
/// raises to a level above the one it holds at that event's place.
fn let_in_after(
    plain: &Space<'_>,
    judged: &frasil_space::Judged,
    log: &Log,
    c: EventId,
    record: &Record,
) -> BTreeSet<frasil_space::MemberRef> {
    use frasil_space::Op;
    let changes: Vec<(EventId, Change)> = plain
        .view()
        .iter()
        .copied()
        .filter(|&id| log.follows(id, c) == Ok(true))
        .filter(|id| judged.statuses.get(id).is_some_and(Status::is_valid))
        .filter_map(|id| Some((id, plain.opened(id)?)))
        .filter(|(_, opened)| opened.checkpoint().is_none())
        .flat_map(|(id, opened)| {
            opened
                .changes()
                .iter()
                .filter(|change| change.member.is_some())
                .map(move |change| (id, change.clone()))
        })
        .collect();
    let mut read = BTreeMap::new();
    changes
        .iter()
        .filter(|(id, change)| match change.op {
            Op::Grant => true,
            Op::Change => change.level.is_some_and(|level| {
                level_at(&changes, log, record, change.member, *id, &mut read)
                    .is_none_or(|held| level > held)
            }),
            _ => false,
        })
        .filter_map(|(_, change)| change.member)
        .collect()
}

/// The levels [`level_at`] has worked out, by member and place.
type LevelsRead = BTreeMap<(Option<frasil_space::MemberRef>, EventId), Option<frasil_space::Level>>;

#[cfg(test)]
std::thread_local! {
    /// How many levels [`level_at`] has worked out on this thread rather
    /// than read from what it kept, and the most it may before it panics,
    /// for tests that count its work.
    pub(crate) static LEVELS_WORKED: core::cell::Cell<(u64, u64)> =
        const { core::cell::Cell::new((0, u64::MAX)) };
}

/// The level `member` holds at the place of event `at` in the world of a
/// checkpoint with `record`, as roster.md, 3.4, reads it, from `changes`,
/// the valid changes after the checkpoint: out when one of the maximal
/// changes of it in `at`'s past removes it; otherwise the lowest of the
/// levels they give, a change that sets none giving the one at its own
/// place; with none, the record's. `None` when it is not in. `read` keeps
/// each level worked out, so that each member's level at each place is
/// worked out once, however the changes that set none cross.
fn level_at(
    changes: &[(EventId, Change)],
    log: &Log,
    record: &Record,
    member: Option<frasil_space::MemberRef>,
    at: EventId,
    read: &mut LevelsRead,
) -> Option<frasil_space::Level> {
    if let Some(level) = read.get(&(member, at)) {
        return *level;
    }
    #[cfg(test)]
    LEVELS_WORKED.with(|worked| {
        let (done, most) = worked.get();
        assert!(done < most, "level_at worked out more than {most} levels");
        worked.set((done + 1, most));
    });
    let level = level_at_unread(changes, log, record, member, at, read);
    read.insert((member, at), level);
    level
}

/// [`level_at`], for a level not kept in `read`.
fn level_at_unread(
    changes: &[(EventId, Change)],
    log: &Log,
    record: &Record,
    member: Option<frasil_space::MemberRef>,
    at: EventId,
    read: &mut LevelsRead,
) -> Option<frasil_space::Level> {
    use frasil_space::Op;
    let of: Vec<&(EventId, Change)> = changes
        .iter()
        .filter(|(id, change)| {
            change.member == member
                && matches!(change.op, Op::Grant | Op::Change | Op::Remove)
                && log.precedes(*id, at)
        })
        .collect();
    let maximal: Vec<&(EventId, Change)> = of
        .iter()
        .copied()
        .filter(|(id, _)| !of.iter().any(|(other, _)| log.precedes(*id, *other)))
        .collect();
    if maximal.is_empty() {
        return record
            .members
            .iter()
            .find(|entry| Some(entry.member) == member)
            .map(|entry| entry.level);
    }
    let mut lowest = None;
    for (id, change) in maximal {
        let level = match change.op {
            Op::Remove => return None,
            Op::Change if change.level.is_none() => {
                level_at(changes, log, record, member, *id, read)?
            }
            _ => change.level?,
        };
        lowest = Some(lowest.map_or(level, |low: frasil_space::Level| low.min(level)));
    }
    lowest
}

impl core::fmt::Debug for Judgement {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Judgement")
            .field("facts", &self.facts)
            .finish_non_exhaustive()
    }
}

/// Whether a view must be judged with its checkpoints: it holds one, an
/// event declares cuts, or the replica keeps a checkpoint.
pub(crate) fn applies(log: &Log, plain: &Space<'_>, kept: Option<&Kept>) -> bool {
    kept.is_some()
        || log.kept_envelopes().next().is_some()
        || plain.view().iter().any(|&id| plain.is_checkpoint(id))
        || log.events().any(|event| !event.cuts().is_empty())
}

fn class_is(status: &Status, class: SpaceClass) -> bool {
    status.class() == Some(RosterClass::from(class))
}

/// Judges a view with its checkpoints (roster.md, 3.15.5, "Verdicts").
/// `plain` is the view resolved without them, from which the replica reads
/// which events are checkpoints. `None` when nothing calls for it
/// ([`applies`]) and no proposal asks for a record.
pub(crate) fn judge(
    log: &Log,
    options: Options<'_>,
    plain: &Space<'_>,
    held: &Held,
    me: &DeviceId,
) -> Option<Judgement> {
    if !applies(log, plain, held.kept.as_ref()) && held.propose.is_none() && held.kept_id.is_none()
    {
        return None;
    }
    let mut parts = BTreeMap::new();
    for &id in plain.view() {
        if let Some(part) = plain.opened(id).and_then(|opened| opened.checkpoint()) {
            parts.insert(id, part.clone());
        }
    }
    let records = HeldRecords {
        reads: &held.record_reads,
    };
    let none: BTreeMap<EventId, Event> = BTreeMap::new();
    let inputs = CheckpointInputs {
        log,
        options,
        objects: &records,
        envelopes: &none,
        slots: None,
    };
    // The kept checkpoint named at load is kept once its record reads.
    let kept = match (&held.kept, held.kept_id) {
        (Some(kept), _) => Some(kept.clone()),
        (None, Some(c)) => Checkpointed::new(inputs, None)
            .record(c)
            .map(|record| Kept {
                checkpoint: c,
                record,
            }),
        (None, None) => None,
    };
    // The verdicts a replica that forgot holds for what it kept of the
    // kept checkpoint's past.
    let mut frozen = held.frozen.clone();
    if let Some(kept) = &kept {
        let c = kept.checkpoint;
        // A late event is kept whole and judged as one that kept everything
        // judges it (`Late`, by the checkpoint in effect); its record keeps
        // the class alone.
        let late = SpaceClass::Late;
        frozen.extend(held.recorded.iter().filter_map(|(&id, &status)| {
            let judged_late = class_is(&status, late) && !log.precedes(id, c);
            let status = match (status, held.recorded_by.get(&id)) {
                (Status::Void { class, by: None }, Some(&by)) => Status::Void {
                    class,
                    by: Some(by),
                },
                (status, _) => status,
            };
            (id != c
                && id != log.id()
                && log.contains(id)
                && log.follows(id, c) != Ok(true)
                && !judged_late)
                .then_some((id, status))
        }));
    }
    let mut checkpointed = Checkpointed::new(inputs, kept.clone());
    // What a replica that forgot kept of its kept checkpoint's past, which
    // its log no longer orders against what follows the checkpoint: placed
    // in that past, never late.
    checkpointed.set_kept_past(frozen.keys().copied());
    let view: BTreeSet<EventId> = plain
        .view()
        .iter()
        .copied()
        .filter(|id| !frozen.contains_key(id))
        .collect();
    // The checkpoints the last judgement found in effect were stable over
    // its view, and stay so over any view that holds it: their votes are
    // not counted again.
    if !held.facts.stable_seed.is_empty() {
        checkpointed.seed_stable(held.facts.stable_seed.clone());
    }
    // The records read before, and the final validity verdicts reached
    // with the same kept checkpoint under the same inputs, are not read and
    // judged again.
    checkpointed.seed_records(held.records.clone());
    checkpointed.set_judged_whole(&held.judged_whole);
    checkpointed.set_collected(&held.collected);
    checkpointed.set_based(&held.based);
    let kept_now = kept.as_ref().map(|kept| kept.checkpoint);
    let known = &held.facts.validity_seed;
    if known.kept == kept_now && known.inputs == held.inputs {
        checkpointed.seed_validity(known.verdicts.clone());
    }
    // The past of the first checkpoint of the chain, judged before under
    // the same inputs, is not judged again.
    if let Some((inputs, past, before)) = &held.before
        && *inputs == held.inputs
        && kept.is_none()
    {
        checkpointed.seed_judged(past.clone(), before.clone());
    }
    // The units of the past of the last checkpoint of the chain are read
    // in the views that judged them, which judging resolves: they are
    // frozen as it resolves each. When the last reading is likely taken
    // again, only in the world of the last checkpoint, which reads the
    // past of a checkpoint that takes effect after it.
    let again = match (&held.past_units, held.facts.chain.last()) {
        (Some(known), Some(&c)) => known.under(
            &held.inputs,
            &held.facts.chain,
            kept_now,
            &PastUnits::past_of(log, c, &view),
        ),
        _ => false,
    };
    match held.facts.chain.last() {
        Some(&c) if again => checkpointed.freeze_world(c),
        _ => checkpointed.freeze_views(),
    }
    // The world the last judgement had in effect is kept, to be resumed,
    // and so are those of the checkpoints that waited for votes: the
    // device reads the key graph of the one it follows from its world.
    if let Some(c) = held.facts.chain.last() {
        checkpointed.keep_world(*c);
    }
    for p in &held.facts.pending {
        checkpointed.keep_world(p.checkpoint);
    }
    // With no checkpoint in effect, the view resolved with each one's own
    // verdict is what the device reads while one waits for votes: a full
    // replica takes the resolution the judgement makes. A replica that
    // forgot a past, its kept checkpoint's record read or not yet, has a
    // checkpoint in effect.
    let full = plain.replica() == frasil_space::Replica::Full;
    let forgot = kept.is_some() || held.kept_id.is_some() || !frozen.is_empty();
    if full && !forgot {
        checkpointed.keep_plain(&view);
    }
    let judged = checkpointed.judge(&view);
    let world_resolved = judged
        .chain
        .last()
        .and_then(|&c| checkpointed.take_world(c, &view));
    let world_unreadable = match (&world_resolved, judged.chain.last()) {
        (Some(resolved), Some(&c)) => checkpointed.unreadable_in(c, resolved.view()),
        _ => Vec::new(),
    };
    let before = match (judged.chain.first(), &kept) {
        (Some(&first), None) => {
            let past = checkpointed.held_past(first);
            checkpointed
                .judged_over(&past)
                .map(|judged| (held.inputs.clone(), past, judged))
        }
        _ => None,
    };
    let mut stable_seed = held.facts.stable_seed.clone();
    for (c, over) in checkpointed.found_stable() {
        stable_seed.entry(c).or_insert(over);
    }
    let last = judged.chain.last().copied();
    let mut read = BTreeMap::new();
    for &id in parts.keys() {
        if let Some(record) = checkpointed.record(id) {
            read.insert(id, record);
        }
    }
    if let Some(kept) = &kept {
        read.insert(kept.checkpoint, kept.record.clone());
    }
    let mut pending = Vec::new();
    for (&c, record) in &read {
        if judged.chain.contains(&c) || record.previous != last {
            continue;
        }
        if !checkpointed.validity(c).is_valid() {
            continue;
        }
        if let Some(last) = last
            && checkpointed.follows(c, last) != Ok(true)
        {
            continue;
        }
        let Some(author) = log.event(c).map(|event| *event.author()) else {
            continue;
        };
        pending.push(PendingCheckpoint {
            checkpoint: c,
            epoch: record.epoch,
            author,
            waiting: checkpointed.waiting_for(c, &view),
        });
    }
    // Voting (roster.md, 3.15.7): a pending checkpoint that waits for this
    // device is voted for only once its record, space members' keys 18 to
    // 20 included, equals the one this device derives from its past.
    let mut agreement = BTreeMap::new();
    let mut unsure = BTreeSet::new();
    for p in &pending {
        if !p.waiting.iter().any(|w| w.device == *me) {
            continue;
        }
        let known = held.facts.agreement.get(&p.checkpoint).copied();
        match known.or_else(|| checkpointed.record_agrees(p.checkpoint)) {
            Some(agrees) => {
                agreement.insert(p.checkpoint, agrees);
            }
            None => {
                unsure.insert(p.checkpoint);
            }
        }
    }
    // A pending checkpoint whose record leaves out an administrator's slot
    // (roster.md, 3.15.7, "A record that leaves out an administrator's
    // slot"), read from its record and its cut, which the application is
    // told of.
    let mut left_out = BTreeMap::new();
    for p in &pending {
        let Some(record) = read.get(&p.checkpoint) else {
            continue;
        };
        let previous = record.previous.and_then(|previous| read.get(&previous));
        let devices = left_out_of(log, plain, p.checkpoint, record, previous.map(|r| &**r));
        if devices.is_empty() {
            continue;
        }
        left_out.insert(p.checkpoint, devices);
    }
    // Contested checkpoints (roster.md, 3.15.7, "Contested checkpoints"):
    // a device never cites or votes for a pending checkpoint that hears it,
    // nor one whose author or kept administrator its own view lowers by a
    // concurrent event signed by a member that outranks the one it lowers.
    // It stops treating one so once it takes effect without the device.
    // One that its own events already follow, its own checkpoint among
    // them, it keeps following: each event it writes follows that one
    // through `prev` (events.md, 3.11 Cuts), and it has voted for it or
    // has no vote in it. It is told of the contest all the same.
    let own: Vec<EventId> = log.chain(me);
    let followed: BTreeSet<EventId> = pending
        .iter()
        .map(|p| p.checkpoint)
        .chain(held.facts.withheld.iter().copied())
        .filter(|&c| {
            own.iter()
                .any(|&id| id == c || checkpointed.follows(id, c) == Ok(true))
        })
        .collect();
    let mut withheld: BTreeSet<EventId> = held
        .facts
        .withheld
        .iter()
        .copied()
        .filter(|c| parts.contains_key(c) && !judged.chain.contains(c))
        .filter(|c| !followed.contains(c))
        .collect();
    let mut contested = withheld.clone();
    for p in &pending {
        if checkpointed.contest(me, p.checkpoint, &view).is_some() {
            contested.insert(p.checkpoint);
            if !followed.contains(&p.checkpoint) {
                withheld.insert(p.checkpoint);
            }
        }
    }
    // The lowering events on both sides of each contested checkpoint, which
    // the application is told of as it is of a duel.
    let mut contests = BTreeMap::new();
    if !contested.is_empty() {
        let lowerings = checkpointed.lowerings(&view);
        for &c in &contested {
            let past = log.past(c);
            let kept: BTreeSet<DeviceId> = read
                .get(&c)
                .map(|record| record.administrators().collect())
                .unwrap_or_default();
            let author = log.event(c).map(|event| *event.author());
            let theirs: Vec<EventId> = lowerings
                .iter()
                .filter(|lowering| past.contains(&lowering.event))
                .map(|lowering| lowering.event)
                .collect();
            let ours: Vec<EventId> = lowerings
                .iter()
                .filter(|lowering| lowering.event != c && log.concurrent(lowering.event, c))
                .filter(|lowering| {
                    lowering
                        .targets
                        .iter()
                        .any(|t| Some(t.device) == author || kept.contains(&t.device))
                })
                .map(|lowering| lowering.event)
                .collect();
            contests.insert(c, (theirs, ours));
        }
    }
    let refused: BTreeSet<EventId> = agreement
        .iter()
        .filter(|(_, agrees)| !**agrees)
        .map(|(c, _)| *c)
        .collect();
    // A pending checkpoint whose cut a peer the device reaches does not hold
    // yet, for an administrator: the device votes for it by no event until
    // each holds it, so that no peer carries out a request the checkpoint
    // could still make late (peers.md, "The administrator's duties"). An
    // administrator is one at `administer` in the checkpoint's record,
    // `frasil.dormant` or not (roster.md, section 2). A member of its
    // electorate that the checkpoint hears waits as one: one it still waits
    // for, or that voted already by an event after it (roster.md, 3.15.4
    // Votes and effect). A device that reaches no peer waits for nothing,
    // nor does any other member: its events after the checkpoint are no
    // votes for it. One its own events already follow, its own checkpoint
    // among them, it has voted for: it follows that one at once, and cites
    // nothing concurrent with it, or its next event, after it through
    // `prev`, would be `MixedCut`.
    let votes = |p: &PendingCheckpoint| {
        let c = p.checkpoint;
        p.waiting.iter().any(|w| w.device == *me)
            || read.get(&c).is_some_and(|record| {
                record.administrators().any(|device| device == *me)
                    || (record.heard.iter().any(|heard| heard.device == *me)
                        && own
                            .last()
                            .is_some_and(|&id| id == c || checkpointed.follows(id, c) == Ok(true)))
            })
    };
    let unacknowledged: BTreeSet<EventId> = pending
        .iter()
        .filter(|p| votes(p))
        .map(|p| p.checkpoint)
        .filter(|&c| {
            let Some(cut) = log.event(c).and_then(frasil_peers::skeleton::named_twin) else {
                return false;
            };
            !held
                .peer_holdings
                .iter()
                .all(|holds| holds.contains(&cut) || holds.iter().any(|&x| log.precedes(cut, x)))
        })
        .collect();
    // The checkpoint this device follows: the last in effect, or a pending
    // one its own events already follow, else the pending one with the
    // smallest ID (roster.md, 3.15.7, "Following"); never one it builds on
    // no event of.
    let accepts =
        |c: &EventId| !withheld.contains(c) && !refused.contains(c) && !unsure.contains(c);
    let builds_on = |c: &EventId| accepts(c) && !unacknowledged.contains(c);
    let following = pending
        .iter()
        .filter(|p| accepts(&p.checkpoint))
        .find(|p| followed.contains(&p.checkpoint))
        .or_else(|| pending.iter().find(|p| builds_on(&p.checkpoint)))
        .map(|p| p.checkpoint)
        .or(last);
    // The checkpoints concurrent with the one followed, by the order
    // their cuts give (events.md, 3.11 Cuts): one that waits beside it, or
    // one the chain in effect passed by. An order that waits for an
    // envelope names none.
    let concurrent: BTreeSet<EventId> = following
        .map(|followed| {
            parts
                .keys()
                .copied()
                .filter(|&x| x != followed && checkpointed.concurrent(x, followed) == Ok(true))
                .collect()
        })
        .unwrap_or_default();
    let mut bad = BTreeSet::new();
    let mut late = BTreeSet::new();
    let mut mixed = BTreeSet::new();
    for (&id, status) in &judged.statuses {
        if class_is(status, SpaceClass::BadCheckpoint) {
            bad.insert(id);
        } else if class_is(status, SpaceClass::Late) {
            late.insert(id);
        } else if class_is(status, SpaceClass::MixedCut) {
            mixed.insert(id);
        }
    }
    let mut growth = Growth::default();
    for &id in &view {
        if Some(id) == last || id == log.id() {
            continue;
        }
        if let Some(last) = last
            && checkpointed.follows(id, last) != Ok(true)
        {
            continue;
        }
        let Some(event) = log.event(id) else {
            continue;
        };
        if event.kind() == kind::UNIT {
            continue;
        }
        growth.frame_bytes = growth.frame_bytes.saturating_add(event.signed_len() as u64);
        if plain.is_roster(id) && judged.statuses.get(&id).is_some_and(Status::is_valid) {
            growth.roster_events += 1;
        }
    }
    let late_roster = late
        .iter()
        .filter_map(|&id| {
            let opened = plain.opened(id)?;
            if opened.checkpoint().is_some() || opened.changes().is_empty() {
                return None;
            }
            Some(LateRoster {
                event: id,
                author: *log.event(id)?.author(),
                changes: opened.changes().to_vec(),
            })
        })
        .collect();
    let beside = following
        .filter(|&c| Some(c) != last)
        .and_then(|c| Some((c, read.get(&c)?)))
        .map(|(c, record)| beside_waiting(&checkpointed, plain, &judged, c, record, log, me))
        .unwrap_or_default();
    // The record a proposal asked for: that of the past of the parents it
    // will cite (roster.md, 3.15.3).
    // It is written in the form roster.md, 3.15.7, "The form of a
    // proposal", chooses.
    let proposal = held.propose.as_ref().and_then(|parents| {
        let mut past = BTreeSet::new();
        for &parent in parents {
            past.extend(log.past(parent));
            past.insert(parent);
        }
        let previous = checkpointed.judge(&past).chain.last().copied();
        let form = match held.propose_as {
            Some((_, true)) => frasil_space::RecordForm::first(),
            Some((pseudonym, false)) => {
                checkpointed.form_for(&past, previous, Some((*me, pseudonym)))?
            }
            None => checkpointed.form_for(&past, previous, None)?,
        };
        Some(Proposal {
            parents: parents.clone(),
            record: checkpointed.record_naming_in(&past, previous, &form)?,
            standing: checkpointed.standing_naming_in(&past, previous, &form)?,
        })
    });
    // The rivals of the kept checkpoint (roster.md, 3.15.6), which hold
    // every event pending, and their past as far as the replica lacks it:
    // the device fetches it.
    let rivals: Vec<EventId> = checkpointed.rivals(&view).into_iter().collect();
    let mut rival_wanted = BTreeSet::new();
    {
        let mut todo: Vec<EventId> = rivals.clone();
        let mut seen = BTreeSet::new();
        while let Some(id) = todo.pop() {
            if !seen.insert(id) {
                continue;
            }
            match log.event(id) {
                Some(event) => todo.extend(event.parents().iter().copied()),
                None if id != log.id() => {
                    rival_wanted.insert(id);
                }
                None => {}
            }
        }
    }
    // Whether the chain may still move from its last checkpoint to a
    // smaller concurrent one (roster.md, 3.15.4): then nothing is forgotten
    // yet.
    let contested = last.is_some_and(|c| {
        parts.keys().any(|&x| {
            x < c
                && !judged.chain.contains(&x)
                && checkpointed.concurrent(x, c) == Ok(true)
                && checkpointed.validity(x).is_valid()
        })
    });
    // A held removal of a checkpoint's author concurrent with it (roster.md,
    // section 4, "A backdated checkpoint"), reported to the administrators.
    let mut backdated = Vec::new();
    for c in judged
        .chain
        .iter()
        .chain(pending.iter().map(|p| &p.checkpoint))
    {
        let Some(author) = log.event(*c).map(|event| *event.author()) else {
            continue;
        };
        for &id in &view {
            let Some(opened) = plain.opened(id) else {
                continue;
            };
            let removes = opened.changes().iter().any(|change| {
                change.op == frasil_space::Op::Remove
                    && change.member.is_some_and(|member| {
                        member.kind == frasil_space::MemberType::Device && member.id == author.0
                    })
            });
            if removes && checkpointed.concurrent(id, *c) == Ok(true) {
                backdated.push((*c, id));
            }
        }
    }
    let world = checkpointed.key_world(&view);
    let past_by_record: BTreeSet<EventId> = judged
        .chain
        .iter()
        .flat_map(|&c| checkpointed.past_by_record(c))
        .collect();
    let past_units = PastUnits::read(
        held.past_units.as_ref(),
        log,
        &checkpointed,
        &held.inputs,
        &judged.chain,
        kept_now,
        &view,
        &judged.statuses,
    );
    // The stretches before the last checkpoint in effect are judged again
    // only when the chain, the kept checkpoint or what they read changed:
    // their views are pasts of checkpoints of the chain, which the log
    // keeps.
    let earlier_key = earlier_key(&judged.chain, kept_now, &held.earlier_inputs);
    let earlier = (held.earlier_key != earlier_key).then(|| checkpointed.earlier(&view));
    // A device that follows a checkpoint still waiting for votes seals
    // under the current state of that checkpoint's world (roster.md,
    // 3.15.7, "Following"); with none in effect, any device reads the view
    // with each checkpoint's own verdict (3.15.5, "Verdicts").
    let waits = following.filter(|&c| Some(c) != last);
    let following_world = waits.and_then(|c| {
        Some(FollowingWorld {
            world: checkpointed.key_world_at(c, &view)?,
            resolved: checkpointed.take_world(c, &view),
        })
    });
    let waiting = (!parts.is_empty() && judged.chain.is_empty() && !forgot).then(|| {
        let resolved = checkpointed.take_plain();
        let presets = match &resolved {
            Some(_) => BTreeMap::new(),
            None => checkpointed.presets_without_chain(&view),
        };
        WaitingView { resolved, presets }
    });
    // What forgetting the past of `held.freeze` will keep of each unit
    // there, read in the view that judged it: the reading above, when the
    // replica holds every event of the view.
    let frozen_units =
        held.freeze
            .filter(|c| judged.chain.contains(c))
            .map(|c| match &past_units {
                Some(read) if frozen.is_empty() && judged.chain.last() == Some(&c) => {
                    (c, (*read.units).clone())
                }
                _ => {
                    let all: BTreeSet<EventId> = plain.view().iter().copied().collect();
                    (c, checkpointed.frozen_units(&all, c))
                }
            });
    let facts = Facts {
        active: true,
        apart: BTreeMap::new(),
        frozen_units,
        records: read.keys().copied().collect(),
        parts,
        chain: judged.chain.clone(),
        pending,
        following,
        bad,
        late,
        mixed,
        late_roster,
        settled: last
            .and_then(|c| Some((c, read.get(&c)?)))
            .map(|(c, record)| let_in_after(plain, &judged, log, c, record))
            .unwrap_or_default(),
        beside_propagates: following
            .and_then(|c| read.get(&c))
            .into_iter()
            .flat_map(|record| &record.members)
            .filter(|entry| {
                entry.session.is_none() && beside.iter().any(|b| b.member == Some(entry.member))
            })
            .map(|entry| entry.member)
            .collect(),
        beside,
        growth,
        proposal,
        agreement,
        unsure,
        left_out,
        withheld,
        concurrent,
        contests,
        stable_seed,
        validity_seed: ValiditySeed {
            kept: kept_now,
            inputs: held.inputs.clone(),
            verdicts: checkpointed.final_validity(),
        },
        rivals,
        rival_wanted: rival_wanted.into_iter().collect(),
        past_wanted: checkpointed.past_wanted().into_iter().collect(),
        past_by_record,
        backdated,
        contested,
        unacknowledged,
    };
    let mut statuses = judged.statuses.clone();
    statuses.extend(frozen.iter().map(|(id, status)| (*id, *status)));
    Some(Judgement {
        past_units,
        facts,
        kept,
        statuses,
        roster: judged.roster.clone(),
        policy: judged.policy,
        world,
        earlier,
        earlier_key,
        waiting,
        following_world,
        records: read,
        world_resolved,
        world_unreadable,
        before,
    })
}

/// The verdicts decided before the procedure for content units `added`
/// to the world of checkpoint `c` ([`frasil_space::checkpoint_world::WorldLog`]),
/// once `world` holds them: `None`, with `world` left as it was or not,
/// unless each follows `c` and none is a checkpoint, so that the world's
/// resolution may be resumed with them.
pub(crate) fn presets_after(
    log: &Log,
    options: Options<'_>,
    held: &Held,
    c: EventId,
    world: &mut frasil_space::checkpoint_world::WorldLog,
    unreadable: &[EventId],
    added: &[EventId],
) -> Option<BTreeMap<EventId, Status>> {
    let records = HeldRecords {
        reads: &held.record_reads,
    };
    let none: BTreeMap<EventId, Event> = BTreeMap::new();
    let inputs = CheckpointInputs {
        log,
        options,
        objects: &records,
        envelopes: &none,
        slots: None,
    };
    let checkpointed = Checkpointed::new(inputs, held.kept.clone());
    for &id in added {
        if checkpointed.follows(id, c) != Ok(true) || checkpointed.is_checkpoint(id) {
            return None;
        }
    }
    world.append(log, added).ok()?;
    Some(checkpointed.presets_after(c, world, unreadable, added))
}

/// The parents a device that follows `following` cites (roster.md, 3.15.7,
/// "Following"): among `parents`, the checkpoint itself and the events
/// after it, and `prev` whatever it is; the checkpoint itself when no other
/// parent reaches it. Without a checkpoint to follow, `parents` as given.
pub(crate) fn fence(
    log: &Log,
    following: Option<EventId>,
    prev: Option<EventId>,
    parents: Vec<EventId>,
) -> Vec<EventId> {
    let Some(c) = following else {
        return parents;
    };
    if !log.contains(c) {
        return parents;
    }
    let mut out: Vec<EventId> = parents
        .into_iter()
        .filter(|&p| Some(p) == prev || p == c || log.follows(p, c) == Ok(true))
        .collect();
    let reaches = out
        .iter()
        .any(|&p| p == c || (Some(p) != prev && log.follows(p, c) == Ok(true)))
        || prev.is_some_and(|p| log.follows(p, c) == Ok(true));
    if !reaches {
        out.push(c);
    }
    out.sort_unstable();
    out.dedup();
    out
}

impl crate::replica::Replica {
    /// Whether this device found it can never sign its own removal or
    /// demotion of `member` again ([`Held::unsignable`]).
    pub(crate) fn unsignable(&self, member: &frasil_space::MemberRef) -> bool {
        self.checkpoints.unsignable.contains(member)
    }

    /// Notes that this device can never sign its own removal or demotion of
    /// `member` again ([`Held::unsignable`]).
    pub(crate) fn mark_unsignable(&mut self, member: frasil_space::MemberRef) {
        self.checkpoints.unsignable.insert(member);
    }

    /// What the last judgement said of the space's checkpoints.
    pub(crate) fn checkpoint_facts(&self) -> &Facts {
        &self.checkpoints.facts
    }

    /// The pending checkpoints whose cut an always-on peer this device
    /// reaches does not hold yet, which it votes for by no event meanwhile
    /// as an administrator ([`Facts::unacknowledged`]). For tests; never
    /// for an application.
    #[doc(hidden)]
    pub fn unacknowledged_checkpoints(&self) -> Vec<EventId> {
        self.checkpoints
            .facts
            .unacknowledged
            .iter()
            .copied()
            .collect()
    }

    /// The checkpoint the replica keeps after forgetting what came before
    /// it.
    pub(crate) fn kept_checkpoint(&self) -> Option<&Kept> {
        self.checkpoints.kept.as_ref()
    }

    /// Whether the space needs a later version than this build: its
    /// descriptor is a later document's, or a space event of it is held as
    /// `ExtensionRequired` (roster.md, "The space
    /// descriptor", 2.8 The checkpoint record, step 3, and 3.16; a
    /// restricted space at a build without ext-restricted-spaces.md, as
    /// "The space descriptor" says). Every hook a later document defines
    /// holds such an event: a later descriptor every event after the
    /// genesis, a later record its checkpoint, whether it follows what the
    /// replica holds, rivals its kept checkpoint or is the one a snapshot
    /// named to start from, and a later roster part itself. The device
    /// signs nothing more in the space while it does.
    pub(crate) fn needs_later_version(&self) -> bool {
        if self.checkpoints.later_descriptor {
            return true;
        }
        let Some(log) = self.log() else {
            return false;
        };
        let extension = RosterClass::from(frasil_base::ErrorClass::ExtensionRequired);
        log.frame_events().any(|event| {
            event.kind() == kind::SPACE
                && self.status(&event.id()).and_then(Status::class) == Some(extension)
        })
    }

    /// The checkpoints an event citing `parents` declares (events.md, 3.11
    /// Cuts): the maximal ones its parents are or reach.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`](crate::Error::NotAllowed) while the answer
    /// waits for checkpoint envelopes or bodies the replica lacks, or for
    /// one of `parents` that it neither holds nor keeps a stub of, as this
    /// device's own last event once it collected it
    /// ([`Self::own_last_lacking`]).
    pub(crate) fn cuts_for(&self, parents: &[EventId]) -> crate::Result<Vec<EventId>> {
        let Some(log) = self.log() else {
            return Ok(Vec::new());
        };
        let facts = &self.checkpoints.facts;
        if !facts.active
            && !parents.iter().any(|parent| {
                log.event(*parent)
                    .is_some_and(|event| !event.cuts().is_empty())
                    || log.stub(*parent).is_some_and(|stub| !stub.cuts.is_empty())
            })
        {
            return Ok(Vec::new());
        }
        // Read as the judgement reads them: a space event the replica has
        // not opened may be a checkpoint, and the answer waits for it.
        #[cfg_attr(not(test), expect(unused_mut))]
        let mut reader = self.checkpoint_reader();
        #[cfg(test)]
        if self.cites_held_refused_space_events {
            reader.unread.clear();
        }
        log.cuts_for(&reader, parents).map_err(|wanted| {
            if wanted.iter().any(|id| self.unread_bodies.contains(id)) {
                crate::Error::NotAllowed("the device waits for a space event it has not opened")
            } else if wanted.iter().any(|id| parents.contains(id)) {
                crate::Error::NotAllowed("the device waits for a parent of the event it signs")
            } else {
                crate::Error::NotAllowed("the device waits for the envelopes of checkpoints")
            }
        })
    }

    /// The checkpoints this replica knows: those it opened, and those it
    /// keeps the envelope of.
    pub(crate) fn known_checkpoints(&self) -> BTreeSet<EventId> {
        let mut known = self.checkpoints.facts.ids();
        if let Some(log) = self.log() {
            known.extend(log.kept_envelopes().map(Event::id));
        }
        known.extend(self.checkpoints.kept.as_ref().map(|kept| kept.checkpoint));
        known
    }

    /// Which space events are checkpoints, as this replica reads what an
    /// event hands down to stub it or to check a stub of it (units.md, 2.10
    /// Stubs, and 3.6, "Checking"): those it knows
    /// ([`Self::known_checkpoints`]), and none of the others but a space
    /// event it holds whose body it has not read, on which that reading
    /// waits. It holds its own copy, so the replica may change meanwhile,
    /// and keeps what it reads each event to hand down while the log does
    /// not change ([`ReplicaCheckpoints::hands_down`]).
    pub(crate) fn checkpoint_reader(&self) -> ReplicaCheckpoints {
        ReplicaCheckpoints {
            known: self.known_checkpoints(),
            unread: self.unread_bodies.clone(),
            pass: core::cell::RefCell::default(),
        }
    }

    /// Whether an event this replica holds hands down every cut it
    /// declares, as it reads it with [`Self::checkpoint_reader`]
    /// (events.md, 3.11 Cuts): `Some(true)` for one that does or declares
    /// none, `Some(false)` for one that hands down none of them, `None`
    /// while that reading waits. A snapshot unit lists a stub only of an
    /// event that hands them down (units.md, 2.10 Stubs); a space snapshot
    /// stubs one that hands down none with no cuts, and no event whose
    /// reading waits (3.10).
    #[cfg(test)]
    pub(crate) fn hands_down_all(&self, event: &Event) -> Option<bool> {
        self.checkpoint_reader().hands_down_all(self.log()?, event)
    }
}

/// Which space events are checkpoints, as a replica reads them
/// ([`crate::replica::Replica::checkpoint_reader`]).
pub(crate) struct ReplicaCheckpoints {
    known: BTreeSet<EventId>,
    unread: BTreeSet<EventId>,
    /// What this reader read each event to hand down, while the log stays
    /// as it was read: one compaction, one check or one space snapshot
    /// reads each event once ([`frasil_events::cuts::Pass`]).
    pass: core::cell::RefCell<frasil_events::cuts::Pass>,
}

impl ReplicaCheckpoints {
    /// What an event `log` holds hands down, as this reader reads it
    /// ([`frasil_events::cuts::hands_down`]), each event read once while
    /// `log` does not change.
    ///
    /// # Errors
    ///
    /// As [`frasil_events::cuts::hands_down`]: what the reading waits for.
    pub(crate) fn hands_down(
        &self,
        log: &frasil_events::Log,
        id: EventId,
    ) -> Result<Vec<EventId>, Vec<EventId>> {
        frasil_events::cuts::hands_down_in(&mut self.pass.borrow_mut(), log, self, id)
    }

    /// Whether an event `log` holds hands down every cut it declares
    /// (events.md, 3.11 Cuts): `Some(true)` for one that does or declares
    /// none, `Some(false)` for one that hands down none of them, `None`
    /// while that reading waits. A snapshot unit lists a stub only of an
    /// event that hands them down (units.md, 2.10 Stubs); a space snapshot
    /// stubs one that hands down none with no cuts, and no event whose
    /// reading waits (3.10).
    pub(crate) fn hands_down_all(&self, log: &frasil_events::Log, event: &Event) -> Option<bool> {
        if event.cuts().is_empty() {
            return Some(true);
        }
        self.hands_down(log, event.id())
            .ok()
            .map(|handed| !handed.is_empty())
    }

    /// How many readings of what an event hands down this reader made.
    #[cfg(test)]
    pub(crate) fn readings_made(&self) -> usize {
        self.pass.borrow().readings_made()
    }
}

impl frasil_events::Checkpoints for ReplicaCheckpoints {
    fn is_checkpoint(&self, event: &Event) -> Option<bool> {
        if self.known.contains(&event.id()) {
            Some(true)
        } else if self.unread.contains(&event.id()) {
            None
        } else {
            Some(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn growth_calls_for_a_checkpoint_at_either_threshold() {
        let policy = CheckpointPolicy::default();
        let quiet = Growth::default();
        assert!(!quiet.calls_for_checkpoint(&policy));
        let roster = Growth {
            roster_events: PROPOSE_AT_ROSTER_EVENTS,
            frame_bytes: 0,
        };
        assert!(roster.calls_for_checkpoint(&policy));
        let bytes = Growth {
            roster_events: 0,
            frame_bytes: PROPOSE_AT_FRAME_BYTES,
        };
        assert!(bytes.calls_for_checkpoint(&policy));
        let lowered = policy.proposing_at(8, PROPOSE_AT_FRAME_BYTES);
        let few = Growth {
            roster_events: 8,
            frame_bytes: 0,
        };
        assert!(few.calls_for_checkpoint(&lowered));
        assert!(!few.calls_for_checkpoint(&policy));
    }
}
