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
//!   roster at that place; and, where a delivery carries more space wraps
//!   than it was due, to each device of each principal that a notice of
//!   its event names and this space does not hold there: the notices of
//!   an event that is not valid, and of a valid event those that fail a
//!   check (keys.md, "Healing", "Space wraps beside a notice that admits
//!   nothing"). A device still in a space this space grants over a grant
//!   that counts is left out of those: its effective membership holds it.
//! - **Events that are not valid:** the wraps counted for the member a
//!   void grant names, and for the principals its notices name, count
//!   only where the event's author holds the state the delivery names: an
//!   event names any state, and its author wrapped it only if it held it.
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
//!   wraps, and none otherwise;
//! - another state's delivery in an event that rotates counts as in an
//!   event of the same kind that does not: for the named members beside a
//!   roster event, for the entitled members in a key event;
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
    Artifact, Heal, Holdings, KeyGraph, Kind, Member, Principal, Roster, SpaceHistory, SpacePast,
    StretchPast, Unreached, check_notice, entitled_lacking, entitled_lacking_among,
    heal_candidates, heal_due, outside_derives,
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
    /// The devices that lack it, ascending: those of the roster's members
    /// and those of the space principals below.
    pub devices: Vec<[u8; 32]>,
    /// The devices a delivery of it wraps for, ascending: every inside
    /// device of every member of the merged roster entitled to it, those
    /// that lack it among them.
    pub recipients: Vec<[u8; 32]>,
    /// The space principals in force, entitled to it, with an inside
    /// device that lacks it, ascending: a delivery seals each one space
    /// wrap of it (keys.md, 3.13 Deliveries, items 1 and 2).
    pub principals: Vec<Principal>,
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
    /// In a checkpoint's world, the content states before the checkpoint
    /// that such a member would not derive either: for each stretch of the
    /// chain before it that the replica holds, the last first, then the
    /// rotations of a past it forgot whose secrets it kept (keys.md, 3.17
    /// Keys after a checkpoint, "Delivering states before the checkpoint").
    pub before: Vec<Unreached>,
}

/// What a replica holds of the time before the checkpoint its view is
/// rooted at, for [`heals`] (keys.md, 3.17 Keys after a checkpoint,
/// "Delivering states before the checkpoint"). Empty when the view is
/// rooted at none.
pub(crate) struct Past<'a> {
    /// The content states of each stretch of the chain in effect before
    /// its last checkpoint, the last first ([`stretch_states`]), then, at a
    /// replica that forgot a past, the rotations of it whose secrets it
    /// kept, with no link among them ([`Unreached::unlinked`]).
    pub earlier: &'a [&'a Unreached],
    /// What those stretches tell of who was entitled to their states and
    /// which devices their deliveries reached, the first stretch first
    /// ([`stretch_states`]): one entry for each stretch of `earlier`, none
    /// for the rotations of a past the replica forgot.
    pub told: Option<&'a SpacePast>,
    /// Whether the device holds a content state other than provisionally
    /// (keys.md, 3.5 Taking a key).
    pub holds: &'a dyn Fn(&RotationSet) -> bool,
}

/// What the events of a device cite nothing beyond while a checkpoint
/// waits for votes (roster.md, 3.15.7, "Following"): the device follows
/// one, and cites nothing beside it, or it follows none and cites nothing
/// at or after the ones it avoids. Another device so fenced may hold a
/// change it cannot cite, a member's removal among them, so the roster at
/// the place of an event it signs may still hold a member it already holds
/// out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fence {
    /// The checkpoint the device follows, not yet in effect.
    Following(EventId),
    /// The checkpoints the device avoids, following none.
    Avoiding(BTreeSet<EventId>),
}

impl Fence {
    /// Whether an author fenced as this device is would sign `id` there:
    /// after the checkpoint followed, or neither at nor after one avoided.
    fn fences(&self, log: &Log, id: EventId) -> bool {
        let after = |c: EventId| id == c || log.follows(id, c) == Ok(true);
        match self {
            Self::Following(c) => id != *c && after(*c),
            Self::Avoiding(avoided) => !avoided.iter().any(|&c| after(c)),
        }
    }

    /// Whether the events of a device so fenced may cite `id`.
    fn cites(&self, log: &Log, id: EventId) -> bool {
        match self {
            Self::Following(c) => id == *c || self.fences(log, id),
            Self::Avoiding(_) => self.fences(log, id),
        }
    }

    /// The devices of members the view admitted where such an author cannot
    /// cite the admission: beside the checkpoint followed, or at or after one
    /// avoided. Its author may wrap for that member, whom the event's place
    /// lacks.
    fn admitted_uncited(
        &self,
        space: &Space<'_>,
        log: &Log,
        graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    ) -> usize {
        let roster = space.valid_roster();
        let (cited, all): (BTreeSet<EventId>, BTreeSet<EventId>) = match self {
            Self::Following(c) => (
                graph.place(graph.valid(), &RotationSet::single(*c)),
                roster
                    .iter()
                    .copied()
                    .filter(|&id| log.follows(id, *c) != Ok(true))
                    .collect(),
            ),
            Self::Avoiding(_) => (
                roster
                    .iter()
                    .copied()
                    .filter(|&id| self.fences(log, id))
                    .collect(),
                roster.clone(),
            ),
        };
        let cited = graph.roster_at(&cited);
        graph
            .roster_at(&all)
            .keys()
            .filter(|member| !cited.contains_key(*member))
            .map(|member| graph.wrap_devices(member).len())
            .sum()
    }
}

/// The heals a resolved view calls for, content first; and, when no content
/// heal is due, the content states inside devices lack.
///
/// `fence` is the device's while a checkpoint waits for votes ([`Fence`]).
/// `sealing` is the state it seals under and `granting` the grant state it
/// uses, each when that is not its graph's current state: the current
/// state of the checkpoint's world while it follows one, or one from
/// before the checkpoints it avoids; for the grant graph,
/// [`granting`]'s. No key change of the device replaces a current state
/// that holds a rotation beyond its fence, so neither test is made of one.
/// A heal of the state the device uses is due when the holders outside the
/// inside together derive it (keys.md, "Healing"). There, and in the heal
/// test of a device that avoids a checkpoint, a delivery at an event signed
/// where its author was fenced counts for every device of its place only
/// when it carries more bundle wraps than the inside devices of that place,
/// with the devices of members the view admitted where that author could
/// not cite it; otherwise for the inside devices alone. A heal by a device
/// that holds every removal this replica holds wraps for no more, which
/// ends the test for the state it heals; one by a device that lacked a
/// removal wraps for more, and is healed once more.
///
/// `past` is what the replica holds of the time before the checkpoint the
/// view is rooted at ([`Past`]). A member granted "with history" after the
/// checkpoint is entitled to every state before it: those it would not
/// derive from the current state, through the checkpoints' links back and
/// each stretch's links and merges, are owed as the states of the view are
/// (keys.md, 3.17 Keys after a checkpoint, "Delivering states before the
/// checkpoint").
pub(crate) fn heals(
    space: &Space<'_>,
    log: &Log,
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    fence: Option<&Fence>,
    sealing: Option<&RotationSet>,
    granting: Option<&RotationSet>,
    past: Past<'_>,
) -> Called {
    let Past {
        earlier,
        told,
        holds,
    } = past;
    let heal = artifacts(space, log, graph, Count::Heal, None);
    let fenced = fence.map(|fence| artifacts(space, log, graph, Count::Heal, Some(fence)));
    let avoiding = matches!(fence, Some(Fence::Avoiding(_)));
    let mut out = Vec::new();
    let mut lacking = None;
    let mut entitled = Vec::new();
    let mut unreached = Unreached::default();
    let mut before = Vec::new();
    for kind in [Kind::Content, Kind::Grant] {
        let holdings = Holdings::new(graph, &heal, kind);
        if kind == Kind::Content {
            unreached = Unreached::new(graph, &holdings, kind);
            // What the current state leads to reaches into the stretch
            // before, by the checkpoint's link back, and so on down the
            // chain.
            if let Some(current) = graph.current(kind).filter(|_| !earlier.is_empty()) {
                let mut derived = holdings.reach_from([current]);
                for stretch in earlier {
                    let (left, with) = stretch.beside(&derived);
                    derived = with;
                    before.push(left);
                }
            }
        }
        let counted = fenced
            .as_ref()
            .map(|fenced| Holdings::new(graph, fenced, kind));
        // A state that holds a rotation the device's events cite nothing
        // of is replaced by no key change of its own, before the checkpoint
        // takes effect: only the state it uses in its place is healed.
        let uncitable = fence.is_some_and(|fence| {
            graph
                .current(kind)
                .is_some_and(|state| state.ids().iter().any(|&id| !fence.cites(log, id)))
        });
        let due = match &counted {
            _ if uncitable => None,
            Some(counted) if avoiding => heal_due(graph, counted, kind),
            _ => heal_due(graph, &holdings, kind),
        };
        let used = match kind {
            Kind::Content => sealing,
            Kind::Grant => granting,
        };
        // A device that avoids a checkpoint and has no other state to use
        // goes on under the current state, although that state holds a
        // rotation it cannot cite: that state is tested in its place, as
        // counted behind the fence, so that its first heal comes when the
        // holders outside derive it, and a heal that reached no device
        // outside ends the test.
        let current = graph.current(kind);
        let used = used.or(current.as_ref().filter(|_| uncitable && avoiding));
        let sealed = due.is_none().then_some(used).flatten().filter(|state| {
            counted
                .as_ref()
                .is_some_and(|counted| outside_derives(graph, counted, kind, state))
        });
        if let Some(state) = sealed {
            out.push(HealDue {
                kind,
                state: state.clone(),
                reason: Heal::Outside,
                candidates: heal_candidates(graph, kind),
            });
            continue;
        }
        let Some(reason) = due else {
            if kind == Kind::Content {
                let reached = artifacts(space, log, graph, Count::Lack, None);
                let reached = Holdings::new(graph, &reached, Kind::Content);
                lacking = lacking_current(graph, &reached);
                let before = before
                    .iter()
                    .flat_map(|stretch| stretch.cover(holds))
                    .collect();
                let past = Past {
                    earlier,
                    told,
                    holds,
                };
                entitled = lacking_entitled(space, graph, &reached, &before, &past);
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
        before,
    }
}

/// Every content state of a stretch of the chain in effect before its last
/// checkpoint whose rotations are all valid, resolved in the view that
/// judges its events, with its links and merges ([`Unreached::whole`]):
/// what [`heals`] takes as `earlier`; and what the stretch tells of who
/// was entitled to them and which devices its deliveries reached, what
/// [`heals`] takes as `told`. `unit_state` reads a unit's key reference.
/// `told` is what the stretches before this one tell: the stretch's own
/// deliveries of their states are counted as its world counts them.
pub(crate) fn stretch_states(
    space: &Space<'_>,
    log: &Log,
    unit_state: &dyn Fn(&frasil_events::Event) -> Option<RotationSet>,
    told: &SpacePast,
) -> (Unreached, StretchPast<[u8; 32], MemberRef>) {
    let history = SpaceHistory::with_units(space, unit_state).with_past(Some(told));
    let graph = history.key_graph();
    let found = artifacts(space, log, &graph, Count::Heal, None);
    let holdings = Holdings::new(&graph, &found, Kind::Content);
    let states = Unreached::whole(&graph, &holdings, Kind::Content);
    // Which devices its deliveries reached, each delivery counted for the
    // devices it was made for: a device its person added since holds none
    // of them.
    let reached = artifacts(space, log, &graph, Count::Lack, None);
    let reached = Holdings::new(&graph, &reached, Kind::Content);
    let tells = StretchPast::of(&graph, &reached, &states);
    (states, tells)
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
///
/// `before` holds the states before the checkpoint the view is rooted at
/// that this device delivers to a space principal entitled to them. `past`
/// is what the replica holds of that time: the states before the checkpoint
/// that a member of the roster is entitled to and that a device of it
/// derives neither in the view nor in that past are owed the same way
/// ([`lacking_before`]; keys.md, 3.17 Keys after a checkpoint, "Delivering
/// states before the checkpoint").
fn lacking_entitled(
    space: &Space<'_>,
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    holdings: &Holdings<[u8; 32]>,
    before: &BTreeSet<RotationSet>,
    past: &Past<'_>,
) -> Vec<Lacking> {
    let inside = graph.inside(Kind::Content);
    let mut recipients: BTreeMap<RotationSet, BTreeSet<[u8; 32]>> = BTreeMap::new();
    let mut owed: BTreeMap<[u8; 32], BTreeSet<RotationSet>> = BTreeMap::new();
    let mut lacks = entitled_lacking(graph, holdings, Kind::Content, false, false);
    // A principal is served as before: the view's holdings alone say what
    // its devices lack.
    let mut for_principals = lacks.clone();
    if !before.is_empty() {
        for_principals.extend(entitled_lacking_among(
            graph,
            holdings,
            Kind::Content,
            false,
            before,
        ));
        for_principals.sort();
        for_principals.dedup();
    }
    let principals = principals_lacking(space, graph, holdings, &inside, &for_principals);
    lacks.extend(lacking_before(graph, holdings, &inside, past));
    lacks.sort();
    lacks.dedup();
    for (state, device, pending) in lacks {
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
    let mut to_principals: BTreeMap<RotationSet, (BTreeSet<Principal>, BTreeSet<[u8; 32]>)> =
        BTreeMap::new();
    for (principal, (owed, lacking)) in principals {
        let held = lacking
            .iter()
            .map(|device| holdings.reach(std::iter::once(device)))
            .reduce(|a, b| a.intersection(&b).cloned().collect())
            .unwrap_or_default();
        for state in cover(holdings, &owed, &held) {
            let (principals, devices) = to_principals.entry(state).or_default();
            principals.insert(principal);
            devices.extend(lacking.iter().copied());
        }
    }
    let mut states: BTreeSet<RotationSet> = by_state.keys().cloned().collect();
    states.extend(to_principals.keys().cloned());
    let writers = heal_candidates(graph, Kind::Content);
    states
        .into_iter()
        .map(|state| {
            let (principals, through) = to_principals.remove(&state).unwrap_or_default();
            let mut devices: BTreeSet<[u8; 32]> = by_state
                .remove(&state)
                .unwrap_or_default()
                .into_iter()
                .collect();
            devices.extend(through);
            let devices: Vec<[u8; 32]> = devices.into_iter().collect();
            let recipients = match recipients.remove(&state) {
                Some(to) => to.into_iter().collect(),
                None => entitled_devices(graph, &state, &inside)
                    .into_iter()
                    .collect(),
            };
            Lacking {
                candidates: writers
                    .iter()
                    .filter(|d| devices.binary_search(d).is_err())
                    .copied()
                    .collect(),
                state,
                devices,
                recipients,
                principals: principals.into_iter().collect(),
            }
        })
        .collect()
}

/// The states before the checkpoint the view is rooted at that are owed to
/// the inside devices of the roster's members: for each device, of each
/// stretch before the checkpoint, the last first, the states its member is
/// entitled to that the device does not derive, from what the view gives
/// it, from what the stretches' own deliveries gave it, and from the links
/// and merges that lead on from there; less those a link under another
/// owed state leads to, and those this device holds no key of. A member
/// granted "with history" after the checkpoint is entitled to all of them,
/// a member of the record to those its past entitled it to (keys.md, 3.17
/// Keys after a checkpoint, "States before the checkpoint").
fn lacking_before(
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    holdings: &Holdings<[u8; 32]>,
    inside: &BTreeSet<[u8; 32]>,
    past: &Past<'_>,
) -> Vec<(RotationSet, [u8; 32], bool)> {
    let Past {
        earlier,
        told,
        holds,
    } = past;
    let mut out = Vec::new();
    if earlier.is_empty() {
        return out;
    }
    let stretches = told.map_or(0, SpacePast::len);
    for member in graph.receiving(Kind::Content).keys() {
        if !matches!(member, Member::Roster(_)) {
            continue;
        }
        for device in graph.wrap_devices(member) {
            if !inside.contains(&device) {
                continue;
            }
            let mut derived = holdings.reach(std::iter::once(&device));
            for (i, stretch) in earlier.iter().enumerate() {
                // `earlier` holds the last stretch first, `told` the first
                // stretch first; what follows the stretches in `earlier`
                // is a past the replica forgot, of which nothing is told.
                let held = (i < stretches)
                    .then(|| told.and_then(|told| told.held(stretches - 1 - i, &device)))
                    .flatten();
                derived.extend(held.into_iter().flatten().cloned());
                let (left, _) = stretch.beside(&derived);
                let cover = left
                    .only(|state| graph.entitled(member, state, Kind::Content))
                    .cover(|state| holds(state));
                derived.extend(cover.iter().cloned());
                derived = stretch.lead(&derived);
                for state in cover {
                    let pending = graph.restored_pending(member, &state, Kind::Content, false);
                    out.push((state, device, pending));
                }
            }
        }
    }
    out
}

/// "Deliveries", item 2, for the space principals in force: each principal
/// that may be wrapped for, with the states other than the current one it
/// is entitled to and an inside device of it lacks, and those devices. A
/// space wrap to the principal reaches every device that holds its
/// rotation's grant seed at once, so one delivery serves all of them
/// (keys.md, 3.7, "Space principals' entitlement"; 3.13 Deliveries).
fn principals_lacking(
    space: &Space<'_>,
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    holdings: &Holdings<[u8; 32]>,
    inside: &BTreeSet<[u8; 32]>,
    lacks: &[(RotationSet, [u8; 32], bool)],
) -> BTreeMap<Principal, (BTreeSet<RotationSet>, BTreeSet<[u8; 32]>)> {
    let mut out: BTreeMap<Principal, (BTreeSet<RotationSet>, BTreeSet<[u8; 32]>)> = BTreeMap::new();
    // A device its space admitted "from now on" is entitled here only from
    // this space's response to that break (keys.md, 3.7, "Space principals'
    // entitlement"), and a principal stands for it whenever its rotation
    // follows the admission, whether or not a notice named the break
    // itself. So a state goes to a principal only when every rotation of
    // it is or follows every valid break of this space: never one before
    // or beside a response that broke.
    let breaks: Vec<EventId> = graph
        .valid()
        .iter()
        .copied()
        .filter(|&id| {
            graph.is_rotation(id, Kind::Content)
                && space.opened(id).is_none_or(|opened| opened.inner.is_break)
        })
        .collect();
    let after_breaks = |state: &RotationSet| {
        state
            .ids()
            .iter()
            .all(|&r| breaks.iter().all(|&b| graph.le(b, r)))
    };
    for member in graph.receiving(Kind::Content).keys() {
        let Member::Principal(principal) = member else {
            continue;
        };
        let devices: BTreeSet<[u8; 32]> = graph
            .wrap_devices(member)
            .into_iter()
            .filter(|d| inside.contains(d))
            .collect();
        for (state, device, pending) in lacks {
            if *pending
                || !after_breaks(state)
                || !devices.contains(device)
                || holdings.reaches(std::iter::once(device), state)
                || !graph.may_wrap(member, state)
                || !graph.entitled(member, state, Kind::Content)
            {
                continue;
            }
            let (states, lacking) = out.entry(*principal).or_default();
            states.insert(state.clone());
            lacking.insert(*device);
        }
    }
    out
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
    let mut devices: BTreeSet<[u8; 32]> = recipients
        .iter()
        .filter(|d| !holdings.reaches(std::iter::once(*d), &state))
        .copied()
        .collect();
    // The space principals in force with an inside device that lacks it:
    // each receives a space wrap of it, which reaches every device that
    // holds its rotation's grant seed (keys.md, 3.13 Deliveries, item 1).
    let mut principals = Vec::new();
    for member in graph.receiving(Kind::Content).keys() {
        let Member::Principal(principal) = member else {
            continue;
        };
        if !graph.may_wrap(member, &state) {
            continue;
        }
        let lacking: Vec<[u8; 32]> = graph
            .wrap_devices(member)
            .into_iter()
            .filter(|d| inside.contains(d) && !holdings.reaches(std::iter::once(d), &state))
            .collect();
        if !lacking.is_empty() {
            principals.push(*principal);
            devices.extend(lacking);
        }
    }
    let devices: Vec<[u8; 32]> = devices.into_iter().collect();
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
        principals,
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
/// `count` reads them; with a `fence`, a delivery at an event signed
/// where its author was fenced counts as [`heals`] says.
fn artifacts(
    space: &Space<'_>,
    log: &Log,
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    count: Count,
    fence: Option<&Fence>,
) -> Vec<Artifact<[u8; 32]>> {
    let mut out = Vec::new();
    let close = (count == Count::Lack).then(|| Close::new(graph));
    let inside = fence.map(|_| graph.inside(Kind::Content));
    let admitted = fence.map_or(0, |fence| fence.admitted_uncited(space, log, graph));
    // The wraps of events that are not valid, each with its event's author:
    // counted below, once the rest of the view is.
    let mut unproven: Vec<([u8; 32], Artifact<[u8; 32]>)> = Vec::new();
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
            // An author fenced at the event cited what it may hold beyond
            // the fence nowhere, so the roster at its place may hold members
            // its author already held out. One that held every removal this
            // replica holds wrapped for the inside devices alone; one that
            // carries more wraps reached a device outside.
            let follows = fence.is_some_and(|fence| fence.fences(log, id));
            let informed = match (&inside, follows) {
                (Some(inside), true) => {
                    admitted
                        + roster
                            .keys()
                            .filter(|member| matches!(member, Member::Roster(_)))
                            .flat_map(|member| wrapped_devices(graph, member, id))
                            .filter(|device| inside.contains(device))
                            .collect::<BTreeSet<_>>()
                            .len()
                }
                _ => 0,
            };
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
                        let counted = !follows || delivery.wraps.len() > informed;
                        for device in wrapped_devices(graph, member, id) {
                            if !counted
                                && !inside
                                    .as_ref()
                                    .is_some_and(|inside| inside.contains(&device))
                            {
                                continue;
                            }
                            out.push(Artifact::Wrap {
                                kind,
                                state: state.clone(),
                                device,
                            });
                        }
                    }
                }
            }
            // A grant void in the view, for a removal concurrent with it
            // that won, still delivered to the member it names, whom the
            // roster at its place lacks.
            if count == Count::Heal
                && space.status(id).is_some_and(|status| !status.is_valid())
                && let Some(opened) = space.opened(id)
            {
                let named: Vec<[u8; 32]> = opened
                    .changes()
                    .iter()
                    .filter(|change| change.op == Op::Grant)
                    .filter_map(|change| change.member)
                    .flat_map(|member| wrapped_devices(graph, &Member::Roster(member), id))
                    .collect();
                for delivery in visible.deliveries.iter().filter(|d| !d.wraps.is_empty()) {
                    for (kind, state) in [
                        (Kind::Content, delivery.key_name.as_ref()),
                        (Kind::Grant, delivery.grant_name.as_ref()),
                    ] {
                        let Some(state) = state.map(name) else {
                            continue;
                        };
                        for &device in &named {
                            unproven.push((
                                event.author().0,
                                Artifact::Wrap {
                                    kind,
                                    state: state.clone(),
                                    device,
                                },
                            ));
                        }
                    }
                }
            }
            if let Some(close) = &close {
                close.reached(space, id, &roster, &visible.deliveries, &mut out);
            }
            // A space wrap opens for every device that holds the grant key
            // it was sealed to, whatever this replica makes of the event
            // that carries it or of that event's notice. A delivery with
            // more space wraps than the principals it was due to seal to
            // sealed the others to the principals its event's notices name
            // and this space does not hold at its place.
            if count == Count::Heal {
                let wrapped = visible.deliveries.iter().any(|d| !d.space_wraps.is_empty());
                let mut devices: BTreeSet<[u8; 32]> = wrapped
                    .then(|| refused_principals(space, log, graph, id, &roster))
                    .into_iter()
                    .flatten()
                    .flat_map(|principal| graph.devices(&Member::Principal(principal)))
                    .collect();
                let uncounted = if devices.is_empty() {
                    BTreeSet::new()
                } else {
                    space.uncounted_grants(space.valid_roster())
                };
                // A device still in a space this space grants over a grant
                // that counts is held by its effective membership, whether
                // or not a principal of that space is in force.
                if !devices.is_empty() {
                    use frasil_space::keygraph::History;
                    let held: BTreeSet<[u8; 32]> = space
                        .roster_at(space.valid_roster())
                        .members_in()
                        .filter(|(m, _)| m.kind == MemberType::Space)
                        .map(|(m, _)| EventId(m.id))
                        .filter(|granted| !uncounted.contains(granted))
                        .filter_map(|granted| graph.history().grantee_current(granted))
                        .flatten()
                        .collect();
                    devices.retain(|device| !held.contains(device));
                }
                if !devices.is_empty() {
                    let valid = space.status(id).is_some_and(|status| status.is_valid());
                    for delivery in &visible.deliveries {
                        let own =
                            delivery.key_name.as_ref().map(&name) == Some(RotationSet::single(id));
                        // A rotation seals its own state to every principal
                        // in force whose grant counts; any other delivery
                        // beside a notice is made for the principals the
                        // event admits.
                        let due = roster
                            .iter()
                            .filter(|(member, membership)| match member {
                                Member::Principal(p) if own => !uncounted.contains(&p.space),
                                Member::Principal(_) => membership.grants.contains(&id),
                                Member::Roster(_) => false,
                            })
                            .count();
                        if delivery.space_wraps.len() <= due {
                            continue;
                        }
                        for (kind, state) in [
                            (Kind::Content, delivery.key_name.as_ref()),
                            (Kind::Grant, delivery.grant_name.as_ref()),
                        ] {
                            let Some(state) = state.map(&name) else {
                                continue;
                            };
                            for &device in &devices {
                                let wrap = Artifact::Wrap {
                                    kind,
                                    state: state.clone(),
                                    device,
                                };
                                if valid {
                                    out.push(wrap);
                                } else {
                                    unproven.push((event.author().0, wrap));
                                }
                            }
                        }
                    }
                }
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
    held_by_author(graph, &mut out, unproven);
    out.sort();
    out.dedup();
    out
}

/// Adds to `out` the wraps of events that are not valid whose author
/// holds the state they name, as `out` counts it (keys.md, "Healing", the
/// heal test). An event names any state it likes, and no replica can tell
/// a wrap of that state from a wrap of anything else; but its author
/// wrapped the state only if it held it, and the count never misses a
/// holder. A wrap so counted may make the author of another a holder, so
/// the rest are tried again until none is added.
fn held_by_author(
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    out: &mut Vec<Artifact<[u8; 32]>>,
    mut unproven: Vec<([u8; 32], Artifact<[u8; 32]>)>,
) {
    while !unproven.is_empty() {
        let before = unproven.len();
        for kind in [Kind::Content, Kind::Grant] {
            if !unproven.iter().any(|(_, wrap)| wrap.kind() == kind) {
                continue;
            }
            let holdings = Holdings::new(graph, out, kind);
            unproven.retain(|(author, wrap)| {
                let Artifact::Wrap { state, .. } = wrap else {
                    return false;
                };
                if wrap.kind() != kind {
                    return true;
                }
                // A merged state the view names nowhere else is held when
                // each of its rotations is.
                let derived = holdings.reach(std::iter::once(author));
                let held = derived.contains(state)
                    || state
                        .ids()
                        .iter()
                        .all(|&id| derived.contains(&RotationSet::single(id)));
                if held {
                    out.push(wrap.clone());
                }
                !held
            });
        }
        if unproven.len() == before {
            break;
        }
    }
}

/// The principals that the notices of event `id` name and that this
/// replica can tell are no principals of this space at the event (keys.md,
/// "Healing", the heal test): every one a notice of an event that is not
/// valid names, and of a valid event every one whose notice fails a check
/// (keys.md, 3.4 Notices and space principals, checks 2 to 5). An event
/// whose verdict waits, or that the replica cannot open, names none, and
/// neither does a notice that is unresolved or names a space whose log the
/// replica does not hold: the heal is left to a replica that can tell.
fn refused_principals(
    space: &Space<'_>,
    log: &Log,
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    id: EventId,
    roster: &Roster<MemberRef>,
) -> Vec<Principal> {
    let (Some(event), Some(status)) = (log.event(id), space.status(id)) else {
        return Vec::new();
    };
    if !status.judged() {
        return Vec::new();
    }
    let others = space.options().others;
    let held = |principal: &Principal| others.space(&principal.space).is_some();
    let Some(opened) = space.opened(id) else {
        // An event whose body is void: its notices as far as they read,
        // under the body key that showed it void.
        let (Some(key), Some(visible)) = (
            space.screened().void_body_key(id),
            crate::replica::visible(event),
        ) else {
            return Vec::new();
        };
        let space_id = log.id();
        let nonce = visible.nonce.unwrap_or_default();
        let log_bytes: &[u8] = if id == space_id { &nonce } else { &space_id.0 };
        return visible
            .noticed(key, log_bytes, event.author(), event.seq())
            .into_iter()
            .map(|(space, rotation)| Principal { space, rotation })
            .filter(held)
            .collect();
    };
    let author = event.author().0;
    // Check 4 reads the events of the granted space that the valid events
    // of this space at the event's place name, its own included.
    let named = |granted: EventId| -> Vec<EventId> {
        graph
            .valid()
            .iter()
            .filter(|&&x| x == id || log.precedes(x, id))
            .flat_map(|&x| space.refs_of(x))
            .filter(|r| r.log == granted)
            .map(|r| r.id)
            .collect()
    };
    opened
        .inner
        .notices
        .iter()
        .filter(|notice| {
            let Some(granted) = others.space(&notice.space) else {
                return false;
            };
            if !status.is_valid() {
                return true;
            }
            // A principal of the roster at the event's place is held there.
            if roster.contains_key(&Member::Principal(Principal {
                space: notice.space,
                rotation: notice.rotation,
            })) {
                return false;
            }
            let stale = granted.rotation(notice.rotation).is_some()
                && named(notice.space).into_iter().any(|x| {
                    x != notice.rotation
                        && granted
                            .rotation(x)
                            .is_some_and(|r| r.valid && r.grant_commitment.is_some())
                        && !granted.precedes(x, notice.rotation)
                });
            let checked = check_notice(
                &notice.public,
                notice.from_now_on,
                granted.rotation(notice.rotation).as_ref(),
                stale,
                granted.propagates_at(&author, notice.rotation),
            );
            checked.is_err_and(|class| class != frasil_base::ErrorClass::Pending.into())
        })
        .map(|notice| Principal {
            space: notice.space,
            rotation: notice.rotation,
        })
        .collect()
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
            // Counted for all once it carries a wrap for each.
            let reached = if wraps >= all.len() {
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

/// The devices the grant key of each rotation signed behind `fence`
/// reached, counted as [`heals`] counts them for this space's own test: what
/// a space that grants this one reads as the rotation's holders, where the
/// roster at its place still holds a member its author could not cite the
/// removal of (keys.md, 3.9).
pub(crate) fn grant_reached(
    space: &Space<'_>,
    log: &Log,
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    fence: &Fence,
) -> BTreeMap<EventId, BTreeSet<[u8; 32]>> {
    let mut out: BTreeMap<EventId, BTreeSet<[u8; 32]>> = space
        .view()
        .iter()
        .filter(|&&id| fence.fences(log, id))
        .map(|&id| (id, BTreeSet::new()))
        .collect();
    for artifact in artifacts(space, log, graph, Count::Heal, Some(fence)) {
        if let Artifact::Wrap {
            kind: Kind::Grant,
            state,
            device,
        } = artifact
            && let [rotation] = state.ids()
            && let Some(reached) = out.get_mut(rotation)
        {
            reached.insert(device);
        }
    }
    out
}

/// The trigger a heal of `state` ranks by: its `encode_set`.
pub(crate) fn trigger(state: &RotationSet) -> Vec<u8> {
    state.encode()
}

/// The grant state a device uses while a checkpoint waits for votes, for
/// its own events and for what other spaces notice of this one: the view's
/// current one, `view`; but when that merges the checkpoint's rotation with
/// one beside it, which no notice can name, the first of `others` that is
/// one rotation and that the holders outside do not derive, so that a space
/// that grants this one answers the removal.
pub(crate) fn granting(
    space: &Space<'_>,
    log: &Log,
    graph: &KeyGraph<'_, SpaceHistory<'_, '_>>,
    fence: Option<&Fence>,
    view: Option<RotationSet>,
    others: Vec<RotationSet>,
) -> Option<RotationSet> {
    let state = view?;
    if state.ids().len() < 2 || others.is_empty() {
        return Some(state);
    }
    let made = artifacts(space, log, graph, Count::Heal, fence);
    let holdings = Holdings::new(graph, &made, Kind::Grant);
    let other = others
        .into_iter()
        .find(|o| o.ids().len() == 1 && !outside_derives(graph, &holdings, Kind::Grant, o));
    Some(other.unwrap_or(state))
}
