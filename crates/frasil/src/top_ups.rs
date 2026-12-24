//! Top-ups as a replica computes them (admission.md, "Top-ups").
//!
//! A member admitted "from now on" opens what its snapshot covers, its
//! break's past, and what is sealed under states it holds, from its break
//! on. A space event or a unit concurrent with the break and sealed under a
//! state from before it stays `Sealed` at the member, and so does
//! everything after it, until a writer hands the member its body key in a
//! `frasil:body-keys` unit.
//!
//! The replica keeps, after each resolution, the space events and units of
//! its view that are in some break's top-up set and whose body key no
//! body-keys unit after that break carries. A unit after the break is
//! sealed under a state the member holds, or one it is delivered as an
//! inside device (keys.md, "Deliveries"). [`Engine::top_up`](crate::advanced::Engine)
//! publishes those whose body key this device holds, after its rank delay.
//!
//! Units appended without a full resolution are kept out of the top-up set
//! only while each follows every break: [`Frontier`] says so from its
//! parents, and a unit it cannot place calls for a full resolution.
//!
//! A checkpoint does not end a top-up. With a checkpoint in effect, the
//! replica reads the top-up sets of each stretch of the chain before it, as
//! the view that judges the stretch's events: an event owed there stays
//! owed until a valid body-keys unit of a later stretch, or of the last
//! world, carries its key ([`handed`]; admission.md, 3.12 Top-ups, "After a
//! checkpoint").
//!
//! Every member is owed, besides, the body keys of the space events sealed
//! under a state that no delivery reaches: one with a rotation that is void,
//! or late under the chain in effect ([`uncounted`]; roster.md, 3.9 Space
//! events a replica cannot open, "Body keys of states no delivery reaches").

use crate::replica::visible;
use frasil_base::ErrorClass;
use frasil_base::collect::CollectMap;
use frasil_crypto::device::DeviceId;
use frasil_events::{Event, EventId, Log, kind};
use frasil_space::{RosterClass, Space, SpaceClass, Status};
use std::collections::{BTreeMap, BTreeSet};

/// A set of breaks, one bit per break, by its position among the view's
/// breaks.
#[derive(Clone, Default)]
struct Breaks(Vec<u64>);

impl Breaks {
    fn with(count: usize) -> Self {
        Self(vec![0; count.div_ceil(64)])
    }

    fn insert(&mut self, i: usize) {
        self.0[i / 64] |= 1 << (i % 64);
    }

    fn contains(&self, i: usize) -> bool {
        self.0[i / 64] & (1 << (i % 64)) != 0
    }

    fn extend(&mut self, other: &Self) {
        for (a, b) in self.0.iter_mut().zip(&other.0) {
            *a |= b;
        }
    }

    fn is_all(&self, count: usize) -> bool {
        (0..count).all(|i| self.contains(i))
    }
}

/// For each writer, its newest event known to follow every break of the
/// view, by `seq`. An event follows every break when one of its parents is
/// such an event or comes after one in its writer's chain.
#[derive(Clone, Debug, Default)]
pub(crate) struct Frontier(BTreeMap<DeviceId, (u64, EventId)>);

impl Frontier {
    /// Whether `event` follows every break, read from its parents; if so,
    /// it becomes its writer's entry when it is newer.
    pub(crate) fn admit(&mut self, log: &Log, event: &Event) -> bool {
        let follows = event.parents().iter().any(|parent| {
            let Some(p) = log.event(*parent) else {
                return false;
            };
            self.0.get(p.author()).is_some_and(|&(seq, id)| {
                id == *parent || (p.seq() > seq && log.precedes(id, *parent))
            })
        });
        if follows {
            self.record(*event.author(), event.seq(), event.id());
        }
        follows
    }

    fn record(&mut self, author: DeviceId, seq: u64, id: EventId) {
        let entry = self.0.entry(author).or_insert((seq, id));
        if seq > entry.0 {
            *entry = (seq, id);
        }
    }
}

/// What a full resolution finds of top-ups.
#[derive(Debug, Default)]
pub(crate) struct Owed {
    /// The space events and units owed, in canonical order.
    pub ids: Vec<EventId>,
    /// `None` when the view holds no break; otherwise the events known to
    /// follow every break.
    pub frontier: Option<Frontier>,
}

/// The space events and units of a resolved view in a break's top-up set
/// whose body key no `frasil:body-keys` unit after that break carries, in
/// canonical order, and the [`Frontier`] of the events that follow every
/// break. `carried` names, for each event, the body-keys units of the
/// system stream that carry its key; `unit_state` reads the state a unit's
/// key reference names (its own state, in a restricted space).
///
/// A break is a valid rotation that carries `break` (keys.md, 2.6 The space
/// event's body). An event is in its top-up set when it is concurrent with
/// the break and sealed under a state none of whose rotations is the break
/// or follows it: a rotation concurrent with the break is sealed under
/// itself.
///
/// Order is read from the view's parents. A parent outside the view, such
/// as a stub, hides its own past, so an event counts as concurrent with a
/// break only when no such parent in either one's past stands above the
/// other: an event outside the view can lead to an earlier one only from
/// above it.
pub(crate) fn owed(
    space: &Space<'_>,
    log: &Log,
    carried: &BTreeMap<EventId, Vec<EventId>>,
    unit_state: impl Fn(&Event) -> Option<Vec<EventId>>,
) -> Owed {
    let order = log.canonical_in(space.view());
    let breaks: Vec<EventId> = order
        .iter()
        .copied()
        .filter(|id| {
            log.event(*id).is_some_and(|e| !e.is_genesis())
                && space.status(*id).is_some_and(|s| s.is_valid())
                && space
                    .opened(*id)
                    .is_some_and(|o| o.visible.rotates() && o.inner.is_break)
        })
        .collect();
    if breaks.is_empty() {
        return Owed::default();
    }
    let index: BTreeMap<EventId, usize> = order
        .iter()
        .enumerate()
        .map(|(i, id)| (*id, i))
        .collect_map();
    let empty = Breaks::with(breaks.len());
    // The order is canonical, so each event follows its parents: `after`
    // holds the breaks each event equals or follows, `before` those it
    // equals or precedes.
    let mut after = vec![empty.clone(); order.len()];
    let mut before = vec![empty.clone(); order.len()];
    for (j, id) in breaks.iter().enumerate() {
        if let Some(&i) = index.get(id) {
            after[i].insert(j);
            before[i].insert(j);
        }
    }
    // The highest parent outside the view in each event's past.
    let mut hidden = vec![0u64; order.len()];
    for (i, id) in order.iter().enumerate() {
        let Some(event) = log.event(*id) else {
            continue;
        };
        for p in event.parents() {
            let above = match index.get(p) {
                Some(&j) => hidden[j],
                None => log.height(*p).unwrap_or(u64::MAX),
            };
            hidden[i] = hidden[i].max(above);
        }
    }
    let height = |i: usize| log.height(order[i]).unwrap_or(0);
    let parents = |i: usize| -> Vec<usize> {
        log.event(order[i])
            .map(|e| {
                e.parents()
                    .iter()
                    .filter_map(|p| index.get(p).copied())
                    .collect()
            })
            .unwrap_or_default()
    };
    for i in 0..order.len() {
        for p in parents(i) {
            let from = after[p].clone();
            after[i].extend(&from);
        }
    }
    for i in (0..order.len()).rev() {
        let from = before[i].clone();
        for p in parents(i) {
            before[p].extend(&from);
        }
    }
    let mut frontier = Frontier::default();
    let mut out = Vec::new();
    for (i, id) in order.iter().enumerate() {
        let Some(event) = log.event(*id) else {
            continue;
        };
        if after[i].is_all(breaks.len()) {
            frontier.record(*event.author(), event.seq(), *id);
        }
        if event.is_genesis() {
            continue;
        }
        let state: Vec<EventId> = match event.kind() {
            kind::SPACE => {
                let Some(part) = visible(event) else {
                    continue;
                };
                match part.sealed_under() {
                    Some(state) => state.ids().to_vec(),
                    None => vec![*id],
                }
            }
            kind::UNIT => match unit_state(event) {
                Some(state) => state,
                None => continue,
            },
            _ => continue,
        };
        // The breaks that a body-keys unit carrying this event follows.
        let mut covered = empty.clone();
        for unit in carried.get(id).into_iter().flatten() {
            if let Some(&u) = index.get(unit) {
                covered.extend(&after[u]);
            }
        }
        let owed = breaks.iter().enumerate().any(|(j, b)| {
            let Some(&b) = index.get(b) else {
                return false;
            };
            let concurrent = !after[i].contains(j)
                && !before[i].contains(j)
                && hidden[b] <= height(i)
                && hidden[i] <= height(b);
            let from_before = state
                .iter()
                .all(|r| index.get(r).is_none_or(|&r| !after[r].contains(j)));
            concurrent && from_before && !covered.contains(j)
        });
        if owed {
            out.push(*id);
        }
    }
    Owed {
        ids: out,
        frontier: Some(frontier),
    }
}

/// The events whose body key a `frasil:body-keys` unit valid in `space`
/// carries. `carried` names, for each event, the body-keys units that carry
/// its key.
pub(crate) fn handed(
    space: &Space<'_>,
    carried: &BTreeMap<EventId, Vec<EventId>>,
) -> BTreeSet<EventId> {
    carried
        .iter()
        .filter(|(_, units)| units.iter().any(|unit| space.is_valid(*unit)))
        .map(|(id, _)| *id)
        .collect()
}

/// Whether a verdict is final and not valid: void, or late under the chain
/// in effect. An event held (roster.md, 3.9 Space events a replica cannot
/// open), or a checkpoint that waits for its predecessor, is not judged yet.
fn void_or_late(status: &Status) -> bool {
    status.class().is_some_and(|class| {
        ![
            ErrorClass::Sealed,
            ErrorClass::Pending,
            ErrorClass::NoHybridKey,
            ErrorClass::ExtensionRequired,
            ErrorClass::BadSeal,
        ]
        .iter()
        .any(|held| class == RosterClass::from(*held))
            && class != RosterClass::from(SpaceClass::CheckpointPending)
    })
}

/// The space events of `view` whose body keys every member is owed
/// (roster.md, 3.9 Space events a replica cannot open, "Body keys of states
/// no delivery reaches"), in ID order: each space event other than the
/// genesis that this replica judged, void, late or valid, sealed under a
/// state with a rotation that is void or late (a rotation is sealed under
/// itself), and whose body key no valid `frasil:body-keys` unit carries.
///
/// The key graph counts valid rotations alone, and under a checkpoint none
/// that is late (keys.md, 3.17 Keys after a checkpoint), so no delivery or
/// link reaches such a state: a member that was not inside when it was
/// made, a member admitted "with history" afterwards or a new device, never
/// opens the event, and holds it and every event after it.
///
/// `status` gives the view's verdicts, those under the chain in effect
/// where a checkpoint is in effect, and `carried` names, for each event,
/// the body-keys units that carry its key. A view with no void or late
/// rotation is read once, by its verdicts, and its events no further.
pub(crate) fn uncounted(
    log: &Log,
    view: &BTreeSet<EventId>,
    status: impl Fn(&EventId) -> Option<Status>,
    carried: &BTreeMap<EventId, Vec<EventId>>,
) -> Vec<EventId> {
    let judged = |id: &EventId| status(id).is_some_and(|s| s.is_valid() || void_or_late(&s));
    let space_event = |id: &EventId| {
        log.event(*id)
            .filter(|event| event.kind() == kind::SPACE && !event.is_genesis())
            .and_then(visible)
    };
    let rotations: BTreeSet<EventId> = view
        .iter()
        .copied()
        .filter(|id| status(id).is_some_and(|s| void_or_late(&s)))
        .filter(|id| space_event(id).is_some_and(|part| part.rotates()))
        .collect();
    if rotations.is_empty() {
        return Vec::new();
    }
    view.iter()
        .copied()
        .filter(|id| {
            let Some(part) = space_event(id) else {
                return false;
            };
            let under = match part.sealed_under() {
                Some(state) => state.ids().iter().any(|r| rotations.contains(r)),
                None => rotations.contains(id),
            };
            let handed = || {
                carried
                    .get(id)
                    .into_iter()
                    .flatten()
                    .any(|unit| status(unit).is_some_and(|s| s.is_valid()))
            };
            under && judged(id) && !handed()
        })
        .collect()
}
