//! A granted space as another space reads it (roster.md, "Checks across
//! logs", "Grants of spaces and effective membership").
//!
//! A space that grants another reads that space's roster, resolved by its
//! own rules over the events this device holds of it. [`GrantedFacts`]
//! keeps what the granting space's checks ask of it, taken from the
//! granted space's last resolution: its view and causal order, its
//! effective membership and propagating writers (and those that reach it
//! through a path that is not waiting), how each of those devices
//! reaches it with its capabilities, the ends of each device's
//! path and the re-entries after them, its rotations with their grant commitments and grant holders, the
//! devices its grants name, valid or void, and the keys they carry. It reads the granted space's own
//! lists, and the spaces it grants in turn only as far as its own
//! resolution did.

use frasil_base::collect::CollectMap;
use frasil_crypto::device::{DeviceId, KeyRing};
use frasil_events::{EventId, Log, Ref};
use frasil_space::graph::{Reach, UnitReach, Verdicts, merge_written};
use frasil_space::keygraph::graph::KeyGraph;
use frasil_space::keygraph::space::SpaceHistory;
use frasil_space::{GrantedSpace, GranteeRotation, Level, MemberType, OtherLogs, PathsFor, Space};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// The devices a grant of an opened space event names, valid or void
/// (roster.md, "Strangers' events").
fn named_devices(space: &Space<'_>) -> BTreeSet<DeviceId> {
    let screened = space.screened();
    let mut candidates = BTreeSet::new();
    for &id in screened.events() {
        if let Some(opened) = screened.opened(id) {
            candidates.extend(
                opened
                    .changes()
                    .iter()
                    .filter_map(|change| change.member)
                    .map(|member| DeviceId(member.id)),
            );
        }
    }
    candidates.retain(|device| screened.names(device));
    candidates
}

/// What a space reads of a space it grants.
pub(crate) struct GrantedFacts {
    space: EventId,
    log: Log,
    view: BTreeSet<EventId>,
    /// The units of its log it holds only as stubs, confirmed, undisputed
    /// and resting on no snapshot unit it has yet to judge, less the stubs
    /// of its base it has not seen the unit of ([`unit_stubs`],
    /// [`GrantedFacts::leave_out_stubs`]).
    unit_stubs: BTreeSet<EventId>,
    /// The space events of `view` whose verdict waits or that are held, as
    /// ones it cannot open, in the stretch that judges them ([`unjudged`]).
    unjudged: BTreeSet<EventId>,
    /// The devices a grant of its log names, valid or void, or a
    /// checkpoint's record lists.
    named: BTreeSet<DeviceId>,
    /// The keys those grants and records carry, by their hashes.
    keys: KeyRing,
    /// Its effective membership: each device's highest level over every
    /// path, and its highest over the paths that propagate.
    effective: BTreeMap<[u8; 32], (Level, Option<Level>)>,
    /// How each device reaches it, with its capabilities, over each kind
    /// of paths.
    reach: BTreeMap<(PathsFor, [u8; 32]), Reach>,
    /// How each propagating writer reaches it for a unit, in its two
    /// parts, the earlier places of every stretch of its history merged:
    /// what `reach` holds for [`PathsFor::Unit`].
    unit: BTreeMap<[u8; 32], UnitReach>,
    grants: Vec<(EventId, EventId)>,
    rotations: BTreeMap<EventId, GranteeRotation>,
    holders: BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    /// For each valid rotation, the devices beyond `holders` that a
    /// principal of it stands for in upkeep ([`HeldThrough`]).
    through: BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    /// The spaces `through` reads, each with its distance in counted grants.
    below: BTreeMap<EventId, usize>,
    propagating: BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    writers: BTreeSet<[u8; 32]>,
    /// Those of `writers` that reach it through some path that is not
    /// waiting (roster.md, 3.10 The write rule, step 3).
    unwaiting: BTreeSet<[u8; 32]>,
    ends: BTreeMap<[u8; 32], Vec<Ref>>,
    /// Each device's re-entries after the ends of its path in this log
    /// (roster.md, 3.11, "Re-entries"), over every stretch: only devices
    /// whose path ended here have any.
    reentries: BTreeMap<[u8; 32], Vec<Ref>>,
    /// Whether this replica holds a space event of this log, in any
    /// stretch, that it cannot judge for want of a key, by an author that
    /// administered there: no re-entry counts then
    /// ([`GrantedSpace::holds_unopened`]).
    unopened: bool,
    restricted: bool,
    /// Its descriptor's kind: an edge to a space whose descriptor a later
    /// document defines never counts (roster.md, 3.3).
    kind: frasil_space::DescriptorKind,
    /// The checkpoint this device keeps when it forgot what came before it,
    /// or started from it (roster.md, 3.15.6): its history before it is
    /// not held, so a path there cannot be judged.
    kept: Option<EventId>,
    /// Whether a space whose facts it reads, at any depth, has a history
    /// this device does not hold whole: a path through both cannot be
    /// judged either (roster.md, 3.15.8).
    reads_forgotten: bool,
    /// Distinct for each set of facts this device made, and moved on when
    /// the view grows: what a replica compares to tell whether what it
    /// read of this space changed.
    generation: u64,
}

/// The next [`GrantedFacts`] generation.
fn next_generation() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl core::fmt::Debug for GrantedFacts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GrantedFacts")
            .field("space", &self.space)
            .field("effective", &self.effective.len())
            .finish_non_exhaustive()
    }
}

/// The units of a log it holds only as stubs: confirmed and undisputed
/// (units.md, 3.9 Placing against stubs), and none a pending snapshot
/// unit's own, which the replica may yet take back. A notice's principal
/// reads each as held and no rotation (keys.md, 3.4 Notices and space
/// principals).
fn unit_stubs(log: &Log) -> BTreeSet<EventId> {
    let provisional: BTreeSet<EventId> = log.provisional_stubs().collect();
    log.stubs()
        .filter(|stub| {
            stub.kind == frasil_events::kind::UNIT
                && !log.contains(stub.id)
                && log.is_stub_confirmed(stub.id)
                && !provisional.contains(&stub.id)
        })
        .map(|stub| stub.id)
        .collect()
}

/// The space events of a resolved space's view that it has not judged:
/// their verdict waits (`Pending`), or they are held, as ones the replica
/// cannot open (`Sealed`). Any of them may be a rotation, so a notice's
/// principal reads each as an event the replica does not hold (keys.md,
/// 3.4 Notices and space principals). No other event rotates.
fn unjudged(space: &Space<'_>) -> BTreeSet<EventId> {
    space
        .view()
        .iter()
        .copied()
        .filter(|id| !GrantedSpace::judged(space, *id))
        .collect()
}

/// The spaces a resolved space's roster names, in or out: those whose
/// facts its paths read (roster.md, 3.11, "Paths").
pub(crate) fn spaces_named<'a>(space: &'a Space<'_>) -> impl Iterator<Item = EventId> + 'a {
    space
        .roster()
        .iter()
        .filter(|(member, _)| member.kind == frasil_space::MemberType::Space)
        .map(|(member, _)| EventId(member.id))
}

/// The keys a resolved space's grants carry and the devices they name,
/// with those of the record of the checkpoint it is resolved from, which
/// names the members granted before it (roster.md, 3.15.5, "Keys").
fn keys_and_named(space: &Space<'_>) -> (KeyRing, BTreeSet<DeviceId>) {
    let mut keys = space.screened().keys().clone();
    let mut named = named_devices(space);
    if let Some(root) = space.root_keys() {
        keys.extend(root);
        named.extend(root.device_ids());
    }
    (keys, named)
}

/// A resolved space's rotations that commit to a grant key, valid or void,
/// with the grant holders of each, the propagating devices of each valid
/// one, and what a principal of each valid one stands for beyond its grant
/// holders. In a checkpoint's world the genesis takes no part.
struct Rotations {
    rotations: BTreeMap<EventId, GranteeRotation>,
    holders: BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    propagating: BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    through: HeldThrough,
}

/// For upkeep, the devices a principal of each valid rotation of a space
/// stands for beyond the rotation's grant holders: those of the space
/// principals over counted grants that the rotation's state was sealed to,
/// as the granted spaces' own facts give them, to the depth the grant
/// graph allows (keys.md, 3.4 Notices and space principals; 3.10 Cascades,
/// "What a state is sealed to"). The heal test and the key graph count the
/// grant holders only.
#[derive(Default)]
struct HeldThrough {
    /// By rotation, those devices; none for a rotation that has none.
    devices: BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    /// The spaces whose principals they were read from, each with its
    /// distance in counted grants, 1 for a space this one grants.
    spaces: BTreeMap<EventId, usize>,
}

/// `graph` is the key graph of `space`'s view and valid set, when the
/// caller has made it; else one is made when the roster grants a space.
fn rotations_of(
    space: &Space<'_>,
    genesis: EventId,
    graph: Option<&KeyGraph<'_, SpaceHistory<'_, '_>>>,
) -> Rotations {
    let mut rotations = BTreeMap::new();
    let mut holders = BTreeMap::new();
    let mut propagating = BTreeMap::new();
    let world = space.root() != genesis;
    for &id in space.screened().events() {
        if world && id == genesis {
            continue;
        }
        if let Some(rotation) = space.rotation(id)
            && rotation.grant_commitment.is_some()
        {
            rotations.insert(id, rotation);
            // A rotation that is not valid wrapped its grant key all the
            // same: for the devices of its place, and its author holds it.
            let mut reached = GrantedSpace::grant_holders(space, id);
            if rotation.valid {
                propagating.insert(id, space.holders_of(id, false));
            } else {
                reached.extend(space.device_of(id));
            }
            holders.insert(id, reached);
        }
    }
    let through = held_through(space, &rotations, &holders, graph);
    Rotations {
        rotations,
        holders,
        propagating,
        through,
    }
}

/// The [`HeldThrough`] of a resolved space. Only grants of the roster in
/// force that count, and grants the roster no longer holds, are followed
/// (roster.md, 3.3 Grants of spaces and effective membership), and through
/// each, what the granted space's facts
/// give: its own [`GrantedSpace::grant_holders_through`], so one level is
/// read per space and each space's are found once. A granted space whose
/// own chain reads this space is not followed, and one whose chain would
/// pass [`frasil_space::graph::MAX_GRANT_DEPTH`] spaces gives its grant
/// holders only.
fn held_through(
    space: &Space<'_>,
    rotations: &BTreeMap<EventId, GranteeRotation>,
    holders: &BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    graph: Option<&KeyGraph<'_, SpaceHistory<'_, '_>>>,
) -> HeldThrough {
    let me = space.log().id();
    let mut out = HeldThrough::default();
    let mut counted: BTreeMap<EventId, (&dyn GrantedSpace, bool)> = BTreeMap::new();
    let mut uncounted: Option<BTreeSet<EventId>> = None;
    // A space no longer granted is followed as well: a state sealed to a
    // principal of it is still open to the devices that principal stood
    // for (keys.md, 3.4 Notices and space principals).
    for (member, standing) in space.roster().iter() {
        if member.kind != MemberType::Space {
            continue;
        }
        let id = EventId(member.id);
        if id == me {
            continue;
        }
        if matches!(standing, frasil_space::state::Standing::In(_))
            && uncounted
                .get_or_insert_with(|| space.uncounted_grants(space.valid_roster()))
                .contains(&id)
        {
            continue;
        }
        let Some(granted) = space.options().others.space(&id) else {
            continue;
        };
        let below = granted.spaces_held_through();
        if below.contains_key(&me) {
            continue;
        }
        let farthest = below.values().copied().max().unwrap_or(0);
        let deep = farthest + 2 <= frasil_space::graph::MAX_GRANT_DEPTH;
        out.spaces.entry(id).or_insert(1);
        if deep {
            for (further, distance) in below {
                let at = out.spaces.entry(further).or_insert(distance + 1);
                *at = (*at).max(distance + 1);
            }
        }
        counted.insert(id, (granted, deep));
    }
    if counted.is_empty() {
        return out;
    }
    let valid = rotations
        .iter()
        .filter(|(_, rotation)| rotation.valid)
        .map(|(id, _)| *id);
    let sealed = match graph {
        Some(graph) => graph.sealed_to_each(valid),
        None => SpaceHistory::new(space).key_graph().sealed_to_each(valid),
    };
    let mut read: BTreeMap<(EventId, EventId), Rc<BTreeSet<[u8; 32]>>> = BTreeMap::new();
    for (id, sealed) in sealed {
        let own = holders.get(&id);
        let mut more = BTreeSet::new();
        for (granted, principals) in sealed {
            let Some((view, deep)) = counted.get(&granted) else {
                continue;
            };
            for rotation in principals {
                let devices = read.entry((granted, rotation)).or_insert_with(|| {
                    Rc::new(if *deep {
                        view.grant_holders_through(rotation)
                    } else {
                        view.grant_holders(rotation)
                    })
                });
                more.extend(
                    devices
                        .iter()
                        .filter(|d| own.is_none_or(|own| !own.contains(*d))),
                );
            }
        }
        if !more.is_empty() {
            out.devices.insert(id, more);
        }
    }
    out
}

/// The devices whose path ends a resolved space reads: those of its
/// effective membership, its propagating writers and its device members.
fn ends_of(
    space: &Space<'_>,
    effective: &BTreeMap<[u8; 32], (Level, Option<Level>)>,
    writers: &BTreeSet<[u8; 32]>,
) -> BTreeMap<[u8; 32], Vec<Ref>> {
    let mut devices: BTreeSet<[u8; 32]> = effective.keys().copied().collect();
    devices.extend(writers.iter().copied());
    for (member, _) in space.roster().iter() {
        if member.kind == frasil_space::MemberType::Device {
            devices.insert(member.id);
        }
    }
    devices.iter().map(|d| (*d, space.ends(d))).collect_map()
}

/// The re-entries a resolved space's own roster gives each device whose
/// path ended there.
fn reentries_of(
    space: &Space<'_>,
    ends: &BTreeMap<[u8; 32], Vec<Ref>>,
) -> BTreeMap<[u8; 32], Vec<Ref>> {
    ends.keys()
        .map(|d| (*d, GrantedSpace::reentries(space, d)))
        .filter(|(_, events)| !events.is_empty())
        .collect_map()
}

/// The devices whose path ends in `log` itself, among `ends`.
fn ended_in(ends: &BTreeMap<[u8; 32], Vec<Ref>>, log: EventId) -> Vec<[u8; 32]> {
    ends.iter()
        .filter(|(_, ends)| ends.iter().any(|end| end.log == log))
        .map(|(device, _)| *device)
        .collect()
}

/// A resolved space's [`Space::first_places`], as refs of its log.
fn first_places_of(space: &Space<'_>, log: EventId) -> BTreeMap<[u8; 32], Vec<Ref>> {
    space
        .first_places()
        .iter()
        .map(|(device, ids)| {
            let refs = ids.iter().map(|&id| Ref { log, id }).collect();
            (*device, refs)
        })
        .collect_map()
}

/// What the stretches of a space's chain in effect before its last
/// checkpoint give other spaces (roster.md, 3.15.5, "Verdicts"), each read
/// in the view that judges its events: the past of the first checkpoint,
/// then the world of each checkpoint over the past of the next. A space
/// that grants it reads its roster at any earlier valid place (roster.md,
/// 3.11, "Paths"), and these places are among them.
#[derive(Default)]
pub(crate) struct Stretches {
    view: BTreeSet<EventId>,
    /// The space events of `view` the stretch that judges them has not
    /// judged.
    unjudged: BTreeSet<EventId>,
    named: BTreeSet<DeviceId>,
    keys: KeyRing,
    rotations: BTreeMap<EventId, GranteeRotation>,
    holders: BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    through: BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    below: BTreeMap<EventId, usize>,
    propagating: BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    writers: BTreeSet<[u8; 32]>,
    unwaiting: BTreeSet<[u8; 32]>,
    /// Each device's places where it wrote and propagated, merged
    /// ([`Space::written_reaches`]).
    written: BTreeMap<[u8; 32], Reach>,
    ends: BTreeMap<[u8; 32], Vec<Ref>>,
    /// The re-entries found so far: those of each stretch's own roster,
    /// and the first places of a later stretch for a device whose path
    /// ended in an earlier one.
    reentries: BTreeMap<[u8; 32], Vec<Ref>>,
    /// The first places of the stretches added so far, for each device
    /// whose path no stretch added yet ends: a re-entry once an earlier
    /// one does.
    firsts: BTreeMap<[u8; 32], Vec<Ref>>,
    /// Whether a stretch holds a space event this replica cannot judge for
    /// want of a key, by an author that administered there.
    unopened: bool,
    /// The spaces their rosters name, in or out, whose facts they read.
    /// Neither the last world nor the whole view need name them: a late
    /// event can void in the whole view a grant that stood in a stretch.
    spaces: BTreeSet<EventId>,
    /// The content states of each stretch, the last first, with their
    /// links and merges ([`crate::healing::stretch_states`]): the states
    /// before the last checkpoint that this replica delivers to a member
    /// entitled to them (keys.md, 3.17 Keys after a checkpoint,
    /// "Delivering states before the checkpoint").
    states: Vec<frasil_space::keygraph::Unreached>,
    /// The events of a break's top-up set in a stretch whose body key no
    /// body-keys unit after the break in that stretch carries, nor one
    /// valid in a later stretch: owed in the last world until a valid
    /// body-keys unit there carries it (admission.md, 3.12 Top-ups, "After
    /// a checkpoint"). The first stretch's first, each in canonical order.
    top_ups: Vec<EventId>,
    /// What each stretch tells of who was entitled to its states and which
    /// devices its deliveries reached, the first stretch first: what a
    /// member of the last checkpoint's record is entitled to of them, and
    /// lacks (keys.md, 3.17 Keys after a checkpoint, "States before the
    /// checkpoint").
    told: frasil_space::keygraph::SpacePast,
}

impl Stretches {
    /// The top-ups the stretches leave owed.
    pub fn top_ups(&self) -> &[EventId] {
        &self.top_ups
    }

    /// Sets the top-ups the stretches leave owed.
    pub fn set_top_ups(&mut self, owed: Vec<EventId>) {
        self.top_ups = owed;
    }

    /// The content states of each stretch, the last first.
    pub fn states(&self) -> &[frasil_space::keygraph::Unreached] {
        &self.states
    }

    /// What each stretch tells of its content states, the first stretch
    /// first.
    pub fn told(&self) -> &frasil_space::keygraph::SpacePast {
        &self.told
    }

    /// Sets the content states of the stretches added, the last first, and
    /// what each tells of them, the first stretch first.
    pub fn set_states(
        &mut self,
        states: Vec<frasil_space::keygraph::Unreached>,
        told: frasil_space::keygraph::SpacePast,
    ) {
        self.states = states;
        self.told = told;
    }

    /// The spaces the stretches' rosters name, in or out.
    pub fn spaces(&self) -> impl Iterator<Item = EventId> + '_ {
        self.spaces.iter().copied()
    }

    /// Adds a stretch, earlier than each one already added, resolved in the
    /// view that judges its events. A rotation both read, a checkpoint
    /// that roots a later world, is read from the later one.
    pub fn add_earlier(&mut self, space: &Space<'_>, genesis: EventId) {
        let effective = GrantedSpace::effective(space, 0, &[]);
        let writers = space.propagating_writers();
        for (device, written) in space.written_reaches(&writers) {
            let merged = merge_written(self.written.get(&device).into_iter().chain([&written]));
            if let Some(merged) = merged {
                self.written.insert(device, merged);
            }
        }
        let ends = ends_of(space, &effective, &writers);
        // A device whose path ends here re-enters at the first places of
        // each later stretch where it writes (roster.md, 3.15.8, "Each
        // stretch as it was judged").
        for device in ended_in(&ends, genesis) {
            if let Some(firsts) = self.firsts.remove(&device) {
                join_ends(self.reentries.entry(device).or_default(), firsts);
            }
        }
        for (device, found) in reentries_of(space, &ends) {
            join_ends(self.reentries.entry(device).or_default(), found);
        }
        for (device, firsts) in first_places_of(space, genesis) {
            join_ends(self.firsts.entry(device).or_default(), firsts);
        }
        for (device, ends) in ends {
            join_ends(self.ends.entry(device).or_default(), ends);
        }
        self.unopened |= space.holds_unopened();
        let (keys, named) = keys_and_named(space);
        self.keys.extend(&keys);
        self.named.extend(named);
        // An event both read is read from the later stretch, added first.
        let unjudged: Vec<EventId> = unjudged(space)
            .into_iter()
            .filter(|id| !self.view.contains(id))
            .collect();
        self.unjudged.extend(unjudged);
        self.view.extend(space.view().iter().copied());
        self.spaces.extend(spaces_named(space));
        let Rotations {
            rotations,
            holders,
            propagating,
            through,
        } = rotations_of(space, genesis, None);
        for (id, rotation) in rotations {
            if let std::collections::btree_map::Entry::Vacant(entry) = self.rotations.entry(id) {
                entry.insert(rotation);
                if let Some(holders) = holders.get(&id) {
                    self.holders.insert(id, holders.clone());
                }
                if let Some(devices) = through.devices.get(&id) {
                    self.through.insert(id, devices.clone());
                }
                if let Some(propagating) = propagating.get(&id) {
                    self.propagating.insert(id, propagating.clone());
                }
            }
        }
        join_below(&mut self.below, &through.spaces);
        self.writers.extend(writers);
        self.unwaiting.extend(space.unwaiting_writers());
    }
}

/// Adds the spaces of `more` to `below`, each at the larger distance.
fn join_below(below: &mut BTreeMap<EventId, usize>, more: &BTreeMap<EventId, usize>) {
    for (space, distance) in more {
        let at = below.entry(*space).or_insert(*distance);
        *at = (*at).max(*distance);
    }
}

/// Adds `more` to `ends`, each once, in order.
fn join_ends(ends: &mut Vec<Ref>, more: Vec<Ref>) {
    ends.extend(more);
    ends.sort_unstable();
    ends.dedup();
}

impl GrantedFacts {
    /// The facts of a resolved space. `graph` is the key graph of its view
    /// and valid set, when the caller has made it.
    pub fn of(
        space: &Space<'_>,
        log: &Log,
        graph: Option<&KeyGraph<'_, SpaceHistory<'_, '_>>>,
    ) -> Self {
        let effective = GrantedSpace::effective(space, 0, &[]);
        let writers = space.propagating_writers();
        let unwaiting = space.unwaiting_writers();
        let mut reach = BTreeMap::new();
        for &device in effective.keys() {
            if let Some(found) = GrantedSpace::reach(space, &device, PathsFor::Current) {
                reach.insert((PathsFor::Current, device), found);
            }
        }
        let unit: BTreeMap<[u8; 32], UnitReach> =
            writers.iter().map(|d| (*d, space.unit_reach(d))).collect();
        for (device, found) in &unit {
            if let Some(found) = found.reach() {
                reach.insert((PathsFor::Unit, *device), found);
            }
        }
        let (keys, named) = keys_and_named(space);
        let Rotations {
            rotations,
            holders,
            propagating,
            through,
        } = rotations_of(space, log.id(), graph);
        let ends = ends_of(space, &effective, &writers);
        Self {
            space: log.id(),
            log: log.clone(),
            view: space.view().clone(),
            unit_stubs: unit_stubs(log),
            unjudged: unjudged(space),
            named,
            keys,
            reentries: reentries_of(space, &ends),
            unopened: space.holds_unopened(),
            ends,
            effective,
            reach,
            unit,
            grants: space.space_grants(),
            rotations,
            holders,
            through: through.devices,
            below: through.spaces,
            propagating,
            writers,
            unwaiting,
            restricted: space.is_restricted(),
            kind: space.screened().genesis().descriptor.kind,
            kept: None,
            reads_forgotten: false,
            generation: next_generation(),
        }
    }

    /// Adds what the earlier stretches of the space's chain in effect give
    /// to the facts of its last world: their events, the devices and keys
    /// their grants and records name, their rotations, their propagating
    /// writers with the places where they wrote, and the ends of their
    /// paths, with the re-entries after them: a device whose path ended in
    /// an earlier stretch re-enters at the first places in `world`, the
    /// last world, where it writes again. The merged roster, and what it
    /// gives, stay the last world's.
    /// A device that writes and propagates there reaches the space for a
    /// unit as it does there; one that no longer does, over every earlier
    /// place where it did, merged as paths are (roster.md, 3.11, "Paths").
    pub fn join_earlier(&mut self, earlier: &Stretches, world: &Space<'_>) {
        // An event the last world reads is read from it.
        let unjudged: Vec<EventId> = earlier
            .unjudged
            .iter()
            .copied()
            .filter(|id| !self.view.contains(id))
            .collect();
        self.unjudged.extend(unjudged);
        self.view.extend(earlier.view.iter().copied());
        self.named.extend(earlier.named.iter().copied());
        self.keys.extend(&earlier.keys);
        for (id, rotation) in &earlier.rotations {
            if let std::collections::btree_map::Entry::Vacant(entry) = self.rotations.entry(*id) {
                entry.insert(*rotation);
                if let Some(holders) = earlier.holders.get(id) {
                    self.holders.insert(*id, holders.clone());
                }
                if let Some(devices) = earlier.through.get(id) {
                    self.through.insert(*id, devices.clone());
                }
                if let Some(propagating) = earlier.propagating.get(id) {
                    self.propagating.insert(*id, propagating.clone());
                }
            }
        }
        join_below(&mut self.below, &earlier.below);
        self.writers.extend(earlier.writers.iter().copied());
        self.unwaiting.extend(earlier.unwaiting.iter().copied());
        for (device, written) in &earlier.written {
            let unit = self.unit.entry(*device).or_default();
            unit.earlier = merge_written(unit.earlier.iter().chain([written]));
            if let Some(found) = unit.reach() {
                self.reach.insert((PathsFor::Unit, *device), found);
            }
        }
        self.unopened |= earlier.unopened;
        for (device, found) in &earlier.reentries {
            join_ends(self.reentries.entry(*device).or_default(), found.clone());
        }
        let mut firsts = first_places_of(world, self.space);
        for device in ended_in(&earlier.ends, self.space) {
            if let Some(found) = firsts.remove(&device) {
                join_ends(self.reentries.entry(device).or_default(), found);
            }
        }
        for (device, ends) in &earlier.ends {
            join_ends(self.ends.entry(*device).or_default(), ends.clone());
        }
        self.generation = next_generation();
    }

    /// Leaves as holders of each rotation of `reached` only the devices its
    /// grant key reached, where the roster at its place holds more, and so
    /// too of those a principal of it stands for in upkeep.
    pub fn reached_only(&mut self, reached: &BTreeMap<EventId, BTreeSet<[u8; 32]>>) {
        for (id, devices) in reached {
            if let Some(holders) = self.holders.get_mut(id) {
                holders.retain(|device| devices.contains(device));
            }
            if let Some(through) = self.through.get_mut(id) {
                through.retain(|device| devices.contains(device));
                if through.is_empty() {
                    self.through.remove(id);
                }
            }
        }
    }

    /// Whether `id` is a rotation these facts hold as valid.
    pub(crate) fn valid_rotation(&self, id: EventId) -> bool {
        self.rotations.get(&id).is_some_and(|r| r.valid)
    }

    /// Whether `id` is an event these facts do not hold, or hold and have
    /// not judged: it may be a rotation, and a principal reads it as one
    /// (keys.md, 3.4 Notices and space principals). An event held only as
    /// a stub of a unit that counts for a principal is held and no
    /// rotation.
    pub(crate) fn may_rotate_unjudged(&self, id: EventId) -> bool {
        !self.holds(id) && !self.unit_stubs.contains(&id) || self.unjudged.contains(&id)
    }

    /// Whether `id` is a rotation these facts hold as void: a notice that
    /// names it admits no principal (keys.md, "Notices and space
    /// principals", check 2).
    pub(crate) fn void_rotation(&self, id: EventId) -> bool {
        self.rotations.get(&id).is_some_and(|r| !r.valid)
    }

    /// Holds every event of the space this device has, those no view of its
    /// chain judges among them: void, whatever they are.
    pub fn hold_rest(&mut self, all: &BTreeSet<EventId>) {
        self.view.extend(all.iter().copied());
    }

    /// Leaves out of the unit stubs those that do not count for a notice's
    /// principal: the stubs of the replica's base whose unit it has not
    /// seen, and those a signed source contradicted
    /// ([`crate::replica::Replica::unshown_base_stubs`]). Each holds the
    /// principal out of force, as an event the replica does not hold does
    /// (keys.md, 3.4 Notices and space principals).
    pub fn leave_out_stubs(&mut self, stubs: &BTreeSet<EventId>) {
        self.unit_stubs.retain(|id| !stubs.contains(id));
    }

    /// Notes the checkpoint this device keeps, when it forgot what came
    /// before it or started from it.
    pub fn set_kept(&mut self, kept: Option<EventId>) {
        self.kept = kept;
    }

    /// Whether a unit `device` writes in a space that reads this one
    /// carries this space's heads (units.md, 2.5, "Refs"): its path ended
    /// here once, or may have in the past this device does not hold.
    pub fn cited_by(&self, device: &[u8; 32]) -> bool {
        self.kept.is_some()
            || self
                .ends
                .get(device)
                .is_some_and(|ends| ends.iter().any(|end| end.log == self.space))
    }

    /// Whether this replica holds an event of this space, in any stretch,
    /// that it cannot judge for want of a key and whose author administered
    /// here: it then counts no re-entry into it
    /// ([`GrantedSpace::holds_unopened`]).
    pub fn holds_unopened(&self) -> bool {
        self.unopened
    }

    /// Whether a path of `device` ended in this space's own log, as this
    /// replica holds it. A re-entry after that end may be among the events
    /// the replica cannot judge yet, so the re-entries it found do not
    /// answer this.
    pub fn ended_here(&self, device: &[u8; 32]) -> bool {
        self.ends
            .get(device)
            .is_some_and(|ends| ends.iter().any(|end| end.log == self.space))
    }

    /// Whether `device` is out of this space as this replica holds it: an
    /// end of its path in this space's own log has no re-entry after it.
    pub fn left(&self, device: &[u8; 32]) -> bool {
        let reentries = self.reentries.get(device).map_or(&[][..], Vec::as_slice);
        self.ends.get(device).is_some_and(|ends| {
            ends.iter().any(|end| {
                end.log == self.space
                    && !reentries
                        .iter()
                        .any(|entry| self.precedes(end.id, entry.id))
            })
        })
    }

    /// Whether an event of this space this device holds is a re-entry of
    /// `device` or has one in its past: a ref to it lets a unit of the
    /// device stand against the responses to the end before that
    /// re-entry.
    pub fn follows_reentry(&self, device: &[u8; 32], event: EventId) -> bool {
        self.reentries.get(device).is_some_and(|found| {
            found
                .iter()
                .any(|entry| entry.id == event || self.precedes(entry.id, event))
        })
    }

    /// What [`Self::set_reads_forgotten`] noted.
    #[cfg(debug_assertions)]
    pub fn reads_forgotten(&self) -> bool {
        self.reads_forgotten
    }

    /// Notes whether a space it reads has a history this device does not
    /// hold whole.
    pub fn set_reads_forgotten(&mut self, forgotten: bool) {
        self.reads_forgotten = forgotten;
    }

    /// The facts once content units were placed and judged in the view,
    /// which changes which events the space holds and nothing else these
    /// facts read.
    pub fn add_events(&mut self, log: &Log, added: &[EventId]) {
        for id in added {
            if let Some(event) = log.event(*id) {
                let _ = self.log.place(event.clone());
                self.view.insert(*id);
                self.unit_stubs.remove(id);
            }
        }
        self.generation = next_generation();
    }

    /// Whether two sets of facts hold the same events of the space, in
    /// the same order: what [`reads_as`](Self::reads_as) leaves out.
    #[cfg(debug_assertions)]
    pub fn holds_same(&self, other: &Self) -> bool {
        self.view == other.view && self.log.canonical() == other.log.canonical()
    }
}

/// A granted space's facts with the other logs its own checks read: the
/// persons' lists the device holds.
pub(crate) struct GrantedView<'a> {
    facts: &'a GrantedFacts,
    others: OtherLogs<'a>,
}

impl<'a> GrantedView<'a> {
    /// The facts' generation.
    pub fn generation(&self) -> u64 {
        self.facts.generation
    }

    /// A view of the facts over these lists.
    pub fn new(
        facts: &'a GrantedFacts,
        lists: &BTreeMap<[u8; 32], crate::lists::PersonList>,
    ) -> Self {
        let mut others = OtherLogs::none();
        for list in lists.values() {
            others = others.with_list(list.held());
        }
        Self { facts, others }
    }
}

impl GrantedSpace for GrantedView<'_> {
    fn space_id(&self) -> EventId {
        self.facts.space
    }

    fn holds(&self, event: EventId) -> bool {
        self.facts.holds(event)
    }

    fn holds_unit_stub(&self, event: EventId) -> bool {
        self.facts.unit_stubs.contains(&event)
    }

    fn judged(&self, event: EventId) -> bool {
        !self.facts.unjudged.contains(&event)
    }

    fn precedes(&self, earlier: EventId, later: EventId) -> bool {
        self.facts.precedes(earlier, later)
    }

    fn is_restricted(&self) -> bool {
        self.facts.restricted
    }

    fn descriptor_kind(&self) -> frasil_space::DescriptorKind {
        self.facts.kind
    }

    fn other_logs(&self) -> &OtherLogs<'_> {
        &self.others
    }

    fn keys(&self) -> &KeyRing {
        &self.facts.keys
    }

    fn history_held(&self) -> bool {
        self.facts.kept.is_none() && !self.facts.reads_forgotten
    }

    fn names(&self, device: &DeviceId) -> bool {
        self.facts.named.contains(device)
    }

    fn effective(
        &self,
        depth: usize,
        seen: &[EventId],
    ) -> BTreeMap<[u8; 32], (Level, Option<Level>)> {
        self.facts.effective(depth, seen)
    }

    fn effective_counted(
        &self,
        depth: usize,
        seen: &[EventId],
        verdicts: &Verdicts,
    ) -> BTreeMap<[u8; 32], (Level, Option<Level>)> {
        self.facts.effective_counted(depth, seen, verdicts)
    }

    fn reach(&self, device: &[u8; 32], paths: PathsFor) -> Option<Reach> {
        self.facts.reach(device, paths)
    }

    fn space_grants(&self) -> Vec<(EventId, EventId)> {
        self.facts.grants.clone()
    }

    fn rotation(&self, id: EventId) -> Option<GranteeRotation> {
        self.facts.rotation(id)
    }

    fn propagates_at(&self, device: &[u8; 32], rotation: EventId) -> Option<bool> {
        self.facts.propagates_at(device, rotation)
    }

    fn grant_holders(&self, rotation: EventId) -> BTreeSet<[u8; 32]> {
        self.facts.grant_holders(rotation)
    }

    fn grant_holders_through(&self, rotation: EventId) -> BTreeSet<[u8; 32]> {
        self.facts.grant_holders_through(rotation)
    }

    fn spaces_held_through(&self) -> BTreeMap<EventId, usize> {
        self.facts.below.clone()
    }

    fn propagating_writers(&self) -> BTreeSet<[u8; 32]> {
        self.facts.writers.clone()
    }

    fn unwaiting_writers(&self) -> BTreeSet<[u8; 32]> {
        self.facts.unwaiting.clone()
    }

    fn ends(&self, device: &[u8; 32]) -> Vec<Ref> {
        self.facts.ends(device)
    }

    fn holds_unopened(&self) -> bool {
        self.facts.unopened
    }

    fn reentries(&self, device: &[u8; 32]) -> Vec<Ref> {
        self.facts
            .reentries
            .get(device)
            .cloned()
            .unwrap_or_default()
    }
}

impl GrantedFacts {
    /// Whether another space reads the same of this one in both, leaving
    /// out which events each holds and how they are ordered: what a settle
    /// compares to tell whether the other spaces must be judged again.
    pub(crate) fn reads_as(&self, other: &Self) -> bool {
        self.space == other.space
            && self.unit_stubs == other.unit_stubs
            && self.unjudged == other.unjudged
            && self.named == other.named
            && self.keys == other.keys
            && self.effective == other.effective
            && self.reach == other.reach
            && self.grants == other.grants
            && self.rotations == other.rotations
            && self.holders == other.holders
            && self.through == other.through
            && self.below == other.below
            && self.propagating == other.propagating
            && self.writers == other.writers
            && self.unwaiting == other.unwaiting
            && self.ends == other.ends
            && self.reentries == other.reentries
            && self.unopened == other.unopened
            && self.restricted == other.restricted
            && self.kind == other.kind
            && self.kept == other.kept
            && self.reads_forgotten == other.reads_forgotten
    }

    /// How a device reaches the space over the paths `paths` names, with
    /// its capabilities.
    pub(crate) fn reach(&self, device: &[u8; 32], paths: PathsFor) -> Option<Reach> {
        self.reach.get(&(paths, *device)).cloned()
    }

    /// An event of the kept checkpoint's past this device dropped is one it
    /// held: what names it counts as resolved (roster.md, 3.15.8, "Granted
    /// spaces and lists across logs").
    fn holds(&self, event: EventId) -> bool {
        self.view.contains(&event) || self.log.is_dropped(event)
    }

    /// A dropped event is in the kept checkpoint's past, so in the past of
    /// the checkpoint and of every event after it.
    fn precedes(&self, earlier: EventId, later: EventId) -> bool {
        self.log.precedes(earlier, later)
            || (self.log.is_dropped(earlier)
                && self.kept.is_some_and(|c| {
                    later == c || self.log.follows(later, c).is_ok_and(|follows| follows)
                }))
    }

    fn effective(
        &self,
        _depth: usize,
        _seen: &[EventId],
    ) -> BTreeMap<[u8; 32], (Level, Option<Level>)> {
        self.effective.clone()
    }

    fn effective_counted(
        &self,
        _depth: usize,
        _seen: &[EventId],
        _verdicts: &Verdicts,
    ) -> BTreeMap<[u8; 32], (Level, Option<Level>)> {
        self.effective.clone()
    }

    /// `None` for a dropped event too: whether it was a rotation, and
    /// valid, went with it.
    fn rotation(&self, id: EventId) -> Option<GranteeRotation> {
        if !self.view.contains(&id) {
            return None;
        }
        Some(self.rotations.get(&id).copied().unwrap_or(GranteeRotation {
            valid: false,
            grant_commitment: None,
        }))
    }

    fn propagates_at(&self, device: &[u8; 32], rotation: EventId) -> Option<bool> {
        self.propagating
            .get(&rotation)
            .map(|holders| holders.contains(device))
    }

    /// The devices of this space that hold the rotation's grant seed: what
    /// the heal test and the key graph count for a principal of it.
    pub(crate) fn grant_holders(&self, rotation: EventId) -> BTreeSet<[u8; 32]> {
        self.holders.get(&rotation).cloned().unwrap_or_default()
    }

    /// What a principal of the rotation stands for in upkeep:
    /// [`Self::grant_holders`] and the devices of the principals over
    /// counted grants its state was sealed to (keys.md, 3.4 Notices and
    /// space principals).
    pub(crate) fn grant_holders_through(&self, rotation: EventId) -> BTreeSet<[u8; 32]> {
        let mut out = self.grant_holders(rotation);
        if let Some(through) = self.through.get(&rotation) {
            out.extend(through.iter().copied());
        }
        out
    }

    /// Those of [`Self::grant_holders_through`] that are not among
    /// [`Self::grant_holders`].
    pub(crate) fn held_through(&self, rotation: EventId) -> Option<&BTreeSet<[u8; 32]>> {
        self.through.get(&rotation)
    }

    fn ends(&self, device: &[u8; 32]) -> Vec<Ref> {
        self.ends.get(device).cloned().unwrap_or_default()
    }
}
