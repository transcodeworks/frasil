//! The heal test as a replica computes it (keys.md, "Healing").
//!
//! A replica reads the key artifacts of its view, each with the devices it
//! was made for:
//!
//! - **Bundle wraps:** every member knows from the roster at a delivery's
//!   place which devices it wrapped for: the devices of the roster's
//!   members at that place, and for a grant state only members whose grant
//!   propagates. A device its person's list revoked since, or whose chain
//!   forked since, still holds what was wrapped for it unless the
//!   delivery's past holds the response to that end or the fork; a waiting
//!   list member, or a person's device where an active agent is forbidden,
//!   holds nothing (identity.md, "Kinds of list member").
//! - **Space wraps:** a wrap to each device of each space principal of the
//!   roster at that place.
//! - **Links and gap records,** from the sealed parts it opened.
//!
//! With them, `frasil-space`'s heal test runs over each graph, and the
//! candidates that may heal it are kept for the device's rank delay
//! (keys.md, "The rank and the delay").
//!
//! **Whom a delivery reached** (keys.md, "Healing"). That count never
//! misses a holder, which the heal test needs, but a wrap names no
//! recipient, so it credits a delivery made for one device to every device
//! of its place. What a device lacks is read from a closer count of the
//! content graph's bundle wraps, over all the deliveries of one event that
//! name the same state ([`Count::Lack`]):
//!
//! - a rotation's own delivery reached the roster at its place; with fewer
//!   wraps than those devices, its author knew fewer of a person's devices,
//!   and it reached the members' devices other than persons'; with fewer
//!   than those, none;
//! - a delivery beside a roster event that does not rotate reached the
//!   members the event grants or raises to a level that writes, and a
//!   successor's its claimant (ext-invite-links.md, "Claiming"); with fewer
//!   wraps than their devices, none;
//! - a key event that only delivers wraps its state for every inside device
//!   of every member of the roster at its place entitled to it, so a
//!   delivery there reached those devices if it carries at least that many
//!   wraps, or as many as one event may carry where they are more (its
//!   author then splits it over several key events), and none otherwise;
//! - what an invite key received, its device claimant opens as its own
//!   (ext-invite-links.md, "Keys", receipt).
//!
//! Members the merged roster holds but that receive no wraps (an invite key
//! a raced claim counts as outside) are left out. Space wraps, links and gap
//! records count as for the heal test.
//!
//! When no content heal is due, those holdings give the content deliveries
//! the view calls for (keys.md, "Deliveries"): the current state to inside
//! devices that lack it, and every other state a member is entitled to and
//! lacks, each to be wrapped for every inside device entitled to it. None
//! of this is a verdict: it decides only what this device delivers.

use frasil_events::{EventId, Log};
use frasil_keys::body::Delivery;
use frasil_keys::{KeyName, RotationSet};
use frasil_space::change::Op;
use frasil_space::keygraph::{
    Artifact, Heal, Holdings, KeyGraph, Kind, Member, SpaceHistory, Unreached, entitled_lacking,
    heal_candidates, heal_due,
};
use frasil_space::{Level, MemberRef, MemberType, Space};
use std::collections::{BTreeMap, BTreeSet};

/// A heal the view calls for in one graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HealDue {
    /// Content or grant.
    pub kind: Kind,
    /// The state to heal, the current state of that graph: its
    /// `encode_set` is the trigger.
    pub state: RotationSet,
    /// Why the test fired.
    pub reason: Heal,
    /// The devices that may heal it.
    pub candidates: Vec<[u8; 32]>,
}

/// Inside devices that derive a content state the view calls for from
/// what the view holds (keys.md, "Deliveries"). The first completion is the
/// current state: a member admitted "from now on" whose break merged with a
/// rotation concurrent with it, for one, holds the break's key and not the
/// other's. The second is every other state a member is entitled to: that
/// member holds the merged state whole only if it received it while it was
/// current, and the events sealed under it stay `Sealed` at it until it
/// does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Lacking {
    /// The state: its `encode_set` is the trigger.
    pub state: RotationSet,
    /// The devices that lack it, ascending.
    pub devices: Vec<[u8; 32]>,
    /// The devices a delivery of it wraps for, ascending: every inside
    /// device of every member of the merged roster entitled to it, those
    /// that lack it among them.
    pub recipients: Vec<[u8; 32]>,
    /// The devices that may deliver it: the writer devices, less those
    /// that lack it.
    pub candidates: Vec<[u8; 32]>,
}

/// What a resolved view calls for of its keys.
#[derive(Debug, Default)]
pub(crate) struct Called {
    /// The heals, content first.
    pub heals: Vec<HealDue>,
    /// When no content heal is due, the inside devices that lack the
    /// current content state.
    pub lacking: Option<Lacking>,
    /// When no content heal is due, each other content state inside
    /// devices are entitled to and lack, in ascending order of state.
    pub entitled: Vec<Lacking>,
    /// The content states a member granted "with history" now would not
    /// derive from the current state.
    pub unreached: Unreached,
}

/// The heals a resolved view calls for, content first; and, when no content
/// heal is due, the content states inside devices lack.
pub(crate) fn heals(
    space: &Space<'_>,
    log: &Log,
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
) -> Called {
    let heal = artifacts(space, log, graph, Count::Heal);
    let mut out = Vec::new();
    let mut lacking = None;
    let mut entitled = Vec::new();
    let mut unreached = Unreached::default();
    for kind in [Kind::Content, Kind::Grant] {
        let holdings = Holdings::new(graph, &heal, kind);
        if kind == Kind::Content {
            unreached = Unreached::new(graph, &holdings, kind);
        }
        let Some(reason) = heal_due(graph, &holdings, kind) else {
            if kind == Kind::Content {
                let reached = artifacts(space, log, graph, Count::Lack);
                let reached = Holdings::new(graph, &reached, Kind::Content);
                lacking = lacking_current(graph, &reached);
                entitled = lacking_entitled(graph, &reached);
            }
            continue;
        };
        let Some(state) = graph.current(kind) else {
            continue;
        };
        out.push(HealDue {
            kind,
            state,
            reason,
            candidates: heal_candidates(graph, kind),
        });
    }
    Called {
        heals: out,
        lacking,
        entitled,
        unreached,
    }
}

/// "Deliveries", item 2, for the content graph: each state other than the
/// current one that a member of the merged roster is entitled to, every
/// rotation of the view and every state an event is sealed under, with the
/// inside devices of such members that do not derive it. Keys that wait for
/// stability are held back.
///
/// Of the states a device lacks, one it would derive from the others it
/// lacks and from what it holds, by the view's links and merged states, is
/// left out ([`cover`]): a device that lacks a long history is owed one
/// state per merge input and per break, not one per rotation.
fn lacking_entitled(
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    holdings: &Holdings<[u8; 32]>,
) -> Vec<Lacking> {
    let inside = graph.inside(Kind::Content);
    let mut recipients: BTreeMap<RotationSet, BTreeSet<[u8; 32]>> = BTreeMap::new();
    let mut owed: BTreeMap<[u8; 32], BTreeSet<RotationSet>> = BTreeMap::new();
    for (state, device, pending) in entitled_lacking(graph, holdings, Kind::Content, false, false) {
        if pending || !inside.contains(&device) {
            continue;
        }
        // Only the devices of the roster's own members: a space principal
        // receives space wraps, which this count leaves as the heal test
        // reads them.
        let to = recipients
            .entry(state.clone())
            .or_insert_with(|| entitled_devices(graph, &state, &inside));
        if to.contains(&device) {
            owed.entry(device).or_default().insert(state);
        }
    }
    let mut covers: BTreeMap<(BTreeSet<RotationSet>, BTreeSet<RotationSet>), Vec<RotationSet>> =
        BTreeMap::new();
    let mut by_state: BTreeMap<RotationSet, Vec<[u8; 32]>> = BTreeMap::new();
    for (device, owed) in owed {
        let held = holdings.reach(std::iter::once(&device));
        let cover = covers
            .entry((owed, held))
            .or_insert_with_key(|(owed, held)| cover(holdings, owed, held));
        for state in cover.iter() {
            by_state.entry(state.clone()).or_default().push(device);
        }
    }
    let writers = heal_candidates(graph, Kind::Content);
    by_state
        .into_iter()
        .map(|(state, devices)| {
            let recipients = recipients
                .remove(&state)
                .unwrap_or_default()
                .into_iter()
                .collect();
            Lacking {
                candidates: writers
                    .iter()
                    .filter(|d| devices.binary_search(d).is_err())
                    .copied()
                    .collect(),
                state,
                devices,
                recipients,
            }
        })
        .collect()
}

/// The states of `owed` to deliver to a device that holds `held`: each
/// state is dropped in turn when the device would derive it from what it
/// holds and the states still kept, merged states first, so that what is
/// kept still gives every state owed.
fn cover(
    holdings: &Holdings<[u8; 32]>,
    owed: &BTreeSet<RotationSet>,
    held: &BTreeSet<RotationSet>,
) -> Vec<RotationSet> {
    let mut kept = owed.clone();
    let mut order: Vec<&RotationSet> = owed.iter().collect();
    order.sort_by_key(|state| std::cmp::Reverse(state.len()));
    for state in order {
        let others = held
            .iter()
            .chain(kept.iter().filter(|other| *other != state))
            .cloned();
        if holdings.reach_from(others).contains(state) {
            kept.remove(state);
        }
    }
    kept.into_iter().collect()
}

/// The inside devices of the merged roster's members entitled to a content
/// state: whom a delivery of it wraps for (keys.md, "Deliveries", item 2).
fn entitled_devices(
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    state: &RotationSet,
    inside: &BTreeSet<[u8; 32]>,
) -> BTreeSet<[u8; 32]> {
    graph
        .receiving(Kind::Content)
        .keys()
        .filter(|member| matches!(member, Member::Roster(_)))
        .filter(|member| graph.entitled(member, state, Kind::Content))
        .flat_map(|member| graph.wrap_devices(member))
        .filter(|d| inside.contains(d))
        .collect()
}

/// The devices the merged roster's members receive wraps on, inside, that
/// derive no current content state; a delivery of it wraps for all of
/// those devices (keys.md, "Deliveries", item 1).
fn lacking_current(
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    holdings: &Holdings<[u8; 32]>,
) -> Option<Lacking> {
    let state = graph.current(Kind::Content)?;
    let inside = graph.inside(Kind::Content);
    let recipients: Vec<[u8; 32]> = graph
        .receiving(Kind::Content)
        .keys()
        .filter(|member| matches!(member, Member::Roster(_)))
        .flat_map(|member| graph.wrap_devices(member))
        .filter(|d| inside.contains(d))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let devices: Vec<[u8; 32]> = recipients
        .iter()
        .filter(|d| !holdings.reaches(std::iter::once(*d), &state))
        .copied()
        .collect();
    if devices.is_empty() {
        return None;
    }
    let candidates = heal_candidates(graph, Kind::Content)
        .into_iter()
        .filter(|d| devices.binary_search(d).is_err())
        .collect();
    Some(Lacking {
        state,
        devices,
        recipients,
        candidates,
    })
}

/// How [`artifacts`] counts the devices a bundle wrap reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Count {
    /// Every device of the delivery's place: the heal test's count, for
    /// both graphs.
    Heal,
    /// The content graph alone, each delivery counted for the devices it
    /// was made for (module docs).
    Lack,
}

/// The key artifacts of a view, with the devices each was made for, as
/// `count` reads them.
fn artifacts(
    space: &Space<'_>,
    log: &Log,
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    count: Count,
) -> Vec<Artifact<[u8; 32]>> {
    let mut out = Vec::new();
    let close = (count == Count::Lack).then(|| Close::new(graph));
    for &id in space.view() {
        let Some(event) = log.event(id) else {
            continue;
        };
        let Some(visible) = crate::replica::visible(event) else {
            continue;
        };
        let name = |key: &KeyName| match key {
            KeyName::Set(set) => set.clone(),
            KeyName::SelfRef(_) => RotationSet::single(id),
        };
        if !visible.deliveries.is_empty() {
            let place = graph.place(graph.valid(), &RotationSet::single(id));
            let roster = graph.roster_at(&place);
            for delivery in &visible.deliveries {
                for (kind, state) in [
                    (Kind::Content, delivery.key_name.as_ref()),
                    (Kind::Grant, delivery.grant_name.as_ref()),
                ] {
                    if count == Count::Lack && kind == Kind::Grant {
                        continue;
                    }
                    let Some(state) = state.map(name) else {
                        continue;
                    };
                    for (member, membership) in roster.iter() {
                        if kind == Kind::Grant && membership.session {
                            continue;
                        }
                        // Bundle wraps, which the closer count reads below.
                        let wrapped = match member {
                            Member::Roster(_) => count == Count::Heal && !delivery.wraps.is_empty(),
                            Member::Principal(_) => !delivery.space_wraps.is_empty(),
                        };
                        if !wrapped {
                            continue;
                        }
                        for device in wrapped_devices(graph, member, id) {
                            out.push(Artifact::Wrap {
                                kind,
                                state: state.clone(),
                                device,
                            });
                        }
                    }
                }
            }
            if let Some(close) = &close {
                close.reached(space, id, &roster, &visible.deliveries, &mut out);
            }
        }
        let Some(opened) = space.opened(id) else {
            continue;
        };
        for link in opened
            .inner
            .links
            .iter()
            .filter(|l| count == Count::Heal || l.kind == Kind::Content)
        {
            out.push(Artifact::Link {
                kind: link.kind,
                under: name(&link.under),
                reaches: link.reaches.clone(),
            });
        }
        for gap in opened
            .inner
            .gaps
            .iter()
            .filter(|g| count == Count::Heal || g.kind == Kind::Content)
        {
            out.push(Artifact::Gap {
                kind: gap.kind,
                state: gap.state.clone(),
            });
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The devices a delivery at event `id` wrapped for, of a member of the
/// roster at its place, as the heal test counts them: a device revoked or
/// forked since still holds what it received, and one the roster's member
/// does not wrap for (a waiting list member, or a person's device where an
/// active agent is forbidden) received nothing.
fn wrapped_devices(
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    member: &Member<MemberRef>,
    id: EventId,
) -> Vec<[u8; 32]> {
    let current = graph.devices(member);
    let receiving = graph.wrap_devices(member);
    graph
        .wrapped_for(member, id)
        .into_iter()
        .filter(|d| receiving.contains(d) || !current.contains(d))
        .collect()
}

/// What the closer count reads once per view (module docs).
struct Close<'g, 'h, 's, 'a> {
    graph: &'g KeyGraph<'h, SpaceHistory<'s, 'a>>,
    /// The inside of the content graph.
    inside: BTreeSet<[u8; 32]>,
    /// Members of the merged roster that receive no wraps.
    unwrapped: BTreeSet<MemberRef>,
    /// The device claimants of the view's valid successors, by invite key.
    claimants: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
}

impl<'g, 'h, 's, 'a> Close<'g, 'h, 's, 'a> {
    fn new(graph: &'g KeyGraph<'h, SpaceHistory<'s, 'a>>) -> Self {
        let receiving = graph.receiving(Kind::Content);
        let unwrapped = graph
            .members(Kind::Content)
            .into_keys()
            .filter(|m| !receiving.contains_key(m))
            .filter_map(|m| match m {
                Member::Roster(m) => Some(m),
                Member::Principal(_) => None,
            })
            .collect();
        Self {
            graph,
            inside: graph.inside(Kind::Content),
            unwrapped,
            claimants: Self::claimants(graph),
        }
    }

    /// The device claimants of the view's valid successors, by invite key.
    #[cfg(feature = "ext-invite-links")]
    fn claimants(
        graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    ) -> BTreeMap<[u8; 32], BTreeSet<[u8; 32]>> {
        let mut out: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>> = BTreeMap::new();
        use frasil_space::keygraph::History;
        for &id in graph.valid() {
            if let Some(succession) = &graph.history().facts(id).successor
                && succession.claimant.kind == MemberType::Device
            {
                out.entry(succession.invite.id)
                    .or_default()
                    .insert(succession.claimant.id);
            }
        }
        out
    }

    #[cfg(not(feature = "ext-invite-links"))]
    fn claimants(
        _graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    ) -> BTreeMap<[u8; 32], BTreeSet<[u8; 32]>> {
        BTreeMap::new()
    }

    /// The members a roster event's deliveries beside its own are for: those
    /// it grants, those it raises to a level that writes (keys.md, "Checks
    /// against the event and its place"), and a successor's claimant.
    /// `None` for a key event.
    fn named(&self, space: &Space<'_>, id: EventId) -> Option<BTreeSet<MemberRef>> {
        let opened = space.opened(id).filter(|o| o.is_roster())?;
        let place = self
            .graph
            .place(self.graph.valid(), &RotationSet::single(id));
        let mut before = place.clone();
        before.remove(&id);
        let before = self.graph.roster_at(&before);
        let mut out: BTreeSet<MemberRef> = BTreeSet::new();
        for change in opened.changes() {
            let Some(member) = change.member else {
                continue;
            };
            let raised = change.op == Op::Change
                && change.level >= Some(Level::Write)
                && before
                    .get(&Member::Roster(member))
                    .is_some_and(|state| state.level < Level::Write);
            // A successor's change names its claimant.
            if matches!(change.op, Op::Grant | Op::Succeed) || raised {
                out.insert(member);
            }
        }
        Some(out)
    }

    /// The content wraps of event `id`'s deliveries, each with the devices
    /// it reached, into `out`.
    fn reached(
        &self,
        space: &Space<'_>,
        id: EventId,
        roster: &frasil_space::keygraph::graph::Roster<MemberRef>,
        deliveries: &[Delivery],
        out: &mut Vec<Artifact<[u8; 32]>>,
    ) {
        // Every bundle wrap of the event that names a content state, by the
        // state, and whether it is the event's own rotation.
        let mut wraps: BTreeMap<RotationSet, (bool, usize)> = BTreeMap::new();
        for delivery in deliveries.iter().filter(|d| !d.wraps.is_empty()) {
            let Some(key) = delivery.key_name.as_ref() else {
                continue;
            };
            let (state, own) = match key {
                KeyName::Set(set) => (set.clone(), false),
                KeyName::SelfRef(_) => (RotationSet::single(id), true),
            };
            let entry = wraps.entry(state).or_default();
            entry.0 |= own;
            entry.1 += delivery.wraps.len();
        }
        if wraps.is_empty() {
            return;
        }
        let named = self.named(space, id);
        for (state, (own, wraps)) in wraps {
            // The devices counted, and those of members other than persons.
            let mut all: BTreeSet<[u8; 32]> = BTreeSet::new();
            let mut own_keys: BTreeSet<[u8; 32]> = BTreeSet::new();
            for member in roster.keys() {
                let Member::Roster(m) = member else {
                    continue;
                };
                if self.unwrapped.contains(m) {
                    continue;
                }
                let counts = match (&named, own) {
                    (_, true) => true,
                    (Some(named), false) => named.contains(m),
                    (None, false) => self.graph.entitled(member, &state, Kind::Content),
                };
                if !counts {
                    continue;
                }
                let devices = if own || named.is_some() {
                    wrapped_devices(self.graph, member, id)
                } else {
                    // What a key event that only delivers wraps for: the
                    // inside devices each member receives wraps on.
                    self.graph
                        .wrap_devices(member)
                        .into_iter()
                        .filter(|d| self.inside.contains(d))
                        .collect()
                };
                if m.kind != MemberType::Person {
                    own_keys.extend(devices.iter().copied());
                }
                all.extend(devices);
            }
            // A key event that only delivers counts for all once it carries
            // a wrap for each, or as many as one event may carry where they
            // are more: its author splits such a delivery over several key
            // events, which it signs together (keys.md, "Deliveries").
            let needed = if own || named.is_some() {
                all.len()
            } else {
                all.len().min(frasil_keys::limits::MAX_WRAPS_PER_EVENT)
            };
            let reached = if wraps >= needed {
                all
            } else if own && wraps >= own_keys.len() {
                own_keys
            } else {
                continue;
            };
            for device in reached {
                for claimant in self.claimants.get(&device).into_iter().flatten() {
                    out.push(Artifact::Wrap {
                        kind: Kind::Content,
                        state: state.clone(),
                        device: *claimant,
                    });
                }
                out.push(Artifact::Wrap {
                    kind: Kind::Content,
                    state: state.clone(),
                    device,
                });
            }
        }
    }
}

/// The trigger a heal of `state` ranks by: its `encode_set`.
pub(crate) fn trigger(state: &RotationSet) -> Vec<u8> {
    state.encode()
}
