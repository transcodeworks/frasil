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
//! path, its rotations with their grant commitments and grant holders, the
//! devices its grants name, valid or void, and the keys they carry. It reads the granted space's own
//! lists, and the spaces it grants in turn only as far as its own
//! resolution did.

use frasil_base::collect::CollectMap;
use frasil_crypto::device::{DeviceId, KeyRing};
use frasil_events::{EventId, Log, Ref};
use frasil_space::graph::{Reach, UnitReach, Verdicts, merge_written};
use frasil_space::{GrantedSpace, GranteeRotation, Level, OtherLogs, PathsFor, Space};
use std::collections::{BTreeMap, BTreeSet};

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
    propagating: BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    writers: BTreeSet<[u8; 32]>,
    /// Those of `writers` that reach it through some path that is not
    /// waiting (roster.md, 3.10 The write rule, step 3).
    unwaiting: BTreeSet<[u8; 32]>,
    ends: BTreeMap<[u8; 32], Vec<Ref>>,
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
/// with the grant holders and propagating devices of each valid one. In a
/// checkpoint's world the genesis takes no part.
type Rotations = (
    BTreeMap<EventId, GranteeRotation>,
    BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    BTreeMap<EventId, BTreeSet<[u8; 32]>>,
);

fn rotations_of(space: &Space<'_>, genesis: EventId) -> Rotations {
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
            if rotation.valid {
                holders.insert(id, GrantedSpace::grant_holders(space, id));
                propagating.insert(id, space.holders_of(id, false));
            }
        }
    }
    (rotations, holders, propagating)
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

/// What the stretches of a space's chain in effect before its last
/// checkpoint give other spaces (roster.md, 3.15.5, "Verdicts"), each read
/// in the view that judges its events: the past of the first checkpoint,
/// then the world of each checkpoint over the past of the next. A space
/// that grants it reads its roster at any earlier valid place (roster.md,
/// 3.11, "Paths"), and these places are among them.
#[derive(Default)]
pub(crate) struct Stretches {
    view: BTreeSet<EventId>,
    named: BTreeSet<DeviceId>,
    keys: KeyRing,
    rotations: BTreeMap<EventId, GranteeRotation>,
    holders: BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    propagating: BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    writers: BTreeSet<[u8; 32]>,
    unwaiting: BTreeSet<[u8; 32]>,
    /// Each device's places where it wrote and propagated, merged
    /// ([`Space::written_reaches`]).
    written: BTreeMap<[u8; 32], Reach>,
    ends: BTreeMap<[u8; 32], Vec<Ref>>,
    /// The spaces their rosters name, in or out, whose facts they read.
    /// Neither the last world nor the whole view need name them: a late
    /// event can void in the whole view a grant that stood in a stretch.
    spaces: BTreeSet<EventId>,
}

impl Stretches {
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
        for (device, ends) in ends_of(space, &effective, &writers) {
            join_ends(self.ends.entry(device).or_default(), ends);
        }
        let (keys, named) = keys_and_named(space);
        self.keys.extend(&keys);
        self.named.extend(named);
        self.view.extend(space.view().iter().copied());
        self.spaces.extend(spaces_named(space));
        let (rotations, holders, propagating) = rotations_of(space, genesis);
        for (id, rotation) in rotations {
            if let std::collections::btree_map::Entry::Vacant(entry) = self.rotations.entry(id) {
                entry.insert(rotation);
                if let Some(holders) = holders.get(&id) {
                    self.holders.insert(id, holders.clone());
                }
                if let Some(propagating) = propagating.get(&id) {
                    self.propagating.insert(id, propagating.clone());
                }
            }
        }
        self.writers.extend(writers);
        self.unwaiting.extend(space.unwaiting_writers());
    }
}

/// Adds `more` to `ends`, each once, in order.
fn join_ends(ends: &mut Vec<Ref>, more: Vec<Ref>) {
    ends.extend(more);
    ends.sort_unstable();
    ends.dedup();
}

impl GrantedFacts {
    /// The facts of a resolved space.
    pub fn of(space: &Space<'_>, log: &Log) -> Self {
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
        let (rotations, holders, propagating) = rotations_of(space, log.id());
        Self {
            space: log.id(),
            log: log.clone(),
            view: space.view().clone(),
            named,
            keys,
            ends: ends_of(space, &effective, &writers),
            effective,
            reach,
            unit,
            grants: space.space_grants(),
            rotations,
            holders,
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
    /// paths. The merged roster, and what it gives, stay the last world's.
    /// A device that writes and propagates there reaches the space for a
    /// unit as it does there; one that no longer does, over every earlier
    /// place where it did, merged as paths are (roster.md, 3.11, "Paths").
    pub fn join_earlier(&mut self, earlier: &Stretches) {
        self.view.extend(earlier.view.iter().copied());
        self.named.extend(earlier.named.iter().copied());
        self.keys.extend(&earlier.keys);
        for (id, rotation) in &earlier.rotations {
            if let std::collections::btree_map::Entry::Vacant(entry) = self.rotations.entry(*id) {
                entry.insert(*rotation);
                if let Some(holders) = earlier.holders.get(id) {
                    self.holders.insert(*id, holders.clone());
                }
                if let Some(propagating) = earlier.propagating.get(id) {
                    self.propagating.insert(*id, propagating.clone());
                }
            }
        }
        self.writers.extend(earlier.writers.iter().copied());
        self.unwaiting.extend(earlier.unwaiting.iter().copied());
        for (device, written) in &earlier.written {
            let unit = self.unit.entry(*device).or_default();
            unit.earlier = merge_written(unit.earlier.iter().chain([written]));
            if let Some(found) = unit.reach() {
                self.reach.insert((PathsFor::Unit, *device), found);
            }
        }
        for (device, ends) in &earlier.ends {
            join_ends(self.ends.entry(*device).or_default(), ends.clone());
        }
        self.generation = next_generation();
    }

    /// Leaves as holders of each rotation of `reached` only the devices its
    /// grant key reached, where the roster at its place holds more.
    pub fn reached_only(&mut self, reached: &BTreeMap<EventId, BTreeSet<[u8; 32]>>) {
        for (id, devices) in reached {
            if let Some(holders) = self.holders.get_mut(id) {
                holders.retain(|device| devices.contains(device));
            }
        }
    }

    /// Whether `id` is a rotation these facts hold as valid.
    pub(crate) fn valid_rotation(&self, id: EventId) -> bool {
        self.rotations.get(&id).is_some_and(|r| r.valid)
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

    /// Notes the checkpoint this device keeps, when it forgot what came
    /// before it or started from it.
    pub fn set_kept(&mut self, kept: Option<EventId>) {
        self.kept = kept;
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

    fn propagating_writers(&self) -> BTreeSet<[u8; 32]> {
        self.facts.writers.clone()
    }

    fn unwaiting_writers(&self) -> BTreeSet<[u8; 32]> {
        self.facts.unwaiting.clone()
    }

    fn ends(&self, device: &[u8; 32]) -> Vec<Ref> {
        self.facts.ends(device)
    }
}

impl GrantedFacts {
    /// Whether another space reads the same of this one in both, leaving
    /// out which events each holds and how they are ordered: what a settle
    /// compares to tell whether the other spaces must be judged again.
    pub(crate) fn reads_as(&self, other: &Self) -> bool {
        self.space == other.space
            && self.named == other.named
            && self.keys == other.keys
            && self.effective == other.effective
            && self.reach == other.reach
            && self.grants == other.grants
            && self.rotations == other.rotations
            && self.holders == other.holders
            && self.propagating == other.propagating
            && self.writers == other.writers
            && self.unwaiting == other.unwaiting
            && self.ends == other.ends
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

    pub(crate) fn grant_holders(&self, rotation: EventId) -> BTreeSet<[u8; 32]> {
        self.holders.get(&rotation).cloned().unwrap_or_default()
    }

    fn ends(&self, device: &[u8; 32]) -> Vec<Ref> {
        self.ends.get(device).cloned().unwrap_or_default()
    }
}
