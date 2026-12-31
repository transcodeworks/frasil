//! The replica engine: one space's log as this device holds it, judged in
//! roster.md's order of verification, with the keys it takes and the
//! streams its adapters build.
//!
//! A [`Replica`] holds the space's placed events (`frasil-events`' [`Log`]),
//! the secrets of every rotation it has taken, and the verdicts of its last
//! resolution. [`Replica::refresh`] runs, after every batch of events:
//!
//! 1. **The order of verification** (roster.md, "The order of
//!    verification"), by `frasil-space`'s [`Space::resolve`]: envelopes and
//!    placement, each space event's body opened or held, the ML-DSA-65
//!    halves, the roster events by the resolution procedure with the twins
//!    the skeleton gives, each key event by the write rule, then each unit,
//!    anchor and storage event. Units are read through units.md's
//!    [`UnitReader`] over the keys held.
//! 2. **Taking keys** (keys.md, "Reading key names, bundles, wraps and
//!    links", "Taking a key"): every delivery of an opened space event that
//!    names a state this device lacks is tried with its X-Wing seed, and
//!    each secret of a single rotation is checked slot by slot against the
//!    rotation's commitments. Links under held states give the states they
//!    reach. A new key can open more events, so 1 and 2 repeat until no key
//!    is taken.
//! 3. **What replicas derive**: the merged roster, the current content and
//!    grant states, the valid set.
//! 4. **Units to their adapters** (units.md, "A unit, at a member", step
//!    16, and "Rebuilds"): each unit that opened goes to its stream's
//!    adapter after the content check, valid or not, so that adapters that
//!    count count it; a unit whose verdict changed marks its stream for one
//!    rebuild per batch.
//!
//! Nothing here reads a clock or draws randomness; the device gives the
//! reading at which a verdict is first reached (its first sight).

use crate::adapters::{AdapterRegistry, ContentOutcome, StreamRuntime};
use frasil_adapter::Locator;
use frasil_adapter::{Capabilities, Capability, Mode, StreamUnit};
use frasil_base::ErrorClass;
use frasil_base::collect::CollectMap;
use frasil_base::errors::{Class, Sort};
use frasil_base::time::Reading;
use frasil_crypto::device::{DeviceId, HybridKeys, KeyRing, KeySource};
use frasil_events::{Event, EventId, Log, Placement, VerifiedEvent, kind};
use frasil_keys::KeyName;
use frasil_keys::RotationSet;
use frasil_keys::body::{RotationKeys, VisiblePart};
use frasil_keys::derive::{GrantKey, Secret, SecretKind, read_credential, state_secret};
use frasil_keys::links::LinkKind;
use frasil_keys::reference::{Lookup, RotationLog};
use frasil_keys::wraps::find_own_wrap;
use frasil_space::across::AuthorReach;
use frasil_space::graph::Reach;
use frasil_space::keygraph::{GrantedNotices, Kind, SpaceHistory, take_slots};
use frasil_space::{
    KeyEventChecks, Keyring, Level, Limits, MemberRef, MemberType, Options, OtherLogs, PathsFor,
    Policy, Roster, RosterClass, Space, Status, Twins,
};
use frasil_store::tables::EventState;
use frasil_units::Stub as UnitStub;
use frasil_units::body::KeyReference;
use frasil_units::snapshot::StreamEntry;
use frasil_units::stream::{StreamId, content_check};
use frasil_units::unit::{KeyringKeys, StateKey, UnitKeys};
use frasil_units::{Unit, UnitError};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use zeroize::Zeroizing;

/// The most events of one author a replica keeps that it cannot place
/// (events.md, "Placement and order").
pub const MAX_PENDING_PER_AUTHOR: usize = 1_024;

/// The most events in all a replica keeps that it cannot place (events.md,
/// "Placement and order").
pub const MAX_PENDING_EVENTS: usize = 8_192;

/// The most bytes of signed events in all a replica keeps that it cannot
/// place (events.md, "Placement and order").
pub const MAX_PENDING_BYTES: usize = 64 << 20;

pub use crate::unjudged::{
    UNJUDGED_BOUND, UNJUDGED_FORMER_BOUND, UNJUDGED_RETURN, UNJUDGED_SPACE_BOUND,
};

/// The most witnesses a partial replica keeps at rest in one log, as
/// events kept alone (units.md, 3.15 Partial replicas, "Keeping what it
/// placed"; at-rest.md, the `event` table, state 6), those a space event
/// names first. One past the bound is held in memory only.
pub const MAX_WITNESSES_AT_REST: usize = 8_192;

/// The most bytes of signed events a partial replica keeps at rest in one
/// log as witnesses ([`MAX_WITNESSES_AT_REST`]).
pub const MAX_WITNESS_BYTES_AT_REST: usize = 64 << 20;

/// What a partial replica's store holds of its witnesses changes so
/// ([`Replica::witness_changes`]).
#[derive(Default)]
pub(crate) struct WitnessChanges {
    /// The witnesses to keep, each as an `event` record in state 6.
    pub put: Vec<Event>,
    /// The witnesses no longer kept, whose records go.
    pub delete: Vec<EventId>,
    /// The witnesses placed since, whose records take their verdicts.
    pub placed: Vec<EventId>,
}

/// This device, as the replica engine needs it: its device ID and the
/// X-Wing seed it opens wraps with.
pub(crate) struct Me {
    /// The device ID.
    pub device: DeviceId,
    /// The X-Wing seed.
    pub xwing_seed: Secret,
    /// The invite keys this device claims with, whose wraps it opens too
    /// (ext-invite-links.md, "Claiming").
    #[cfg(feature = "ext-invite-links")]
    pub invites: Vec<InviteMe>,
    /// The list member a device recovers with, a recovery key or a passkey
    /// member: its device ID and X-Wing seed, whose wraps it opens too
    /// (identity.md, "Recovery", step 2).
    pub recovering: Option<(DeviceId, Secret)>,
    /// The person this device is a device of, if any.
    pub person: Option<[u8; 32]>,
}

/// A unit the device holds no key for: its ID, its key reference, and the
/// keys the device held for it when it found so ([`Replica::keys_for`]).
type Keyless = (EventId, Vec<u8>, KeysFor);

/// The keys a device holds for one unit ([`Replica::keys_for`]): the
/// content key its reference names, 0 when it holds none, 1 when it holds
/// one received whole that it could not check, 2 when it derived it; and
/// how many body keys of the unit it holds, opened, derived or handed over.
type KeysFor = (u8, usize);

/// An invite key a claimant holds while it claims: its device ID, the
/// X-Wing seed its wraps open with, and the invite entry.
#[cfg(feature = "ext-invite-links")]
#[derive(Clone)]
pub(crate) struct InviteMe {
    /// `K`, a device ID.
    pub device: DeviceId,
    /// `K`'s X-Wing seed.
    pub xwing_seed: Secret,
    /// The invite entry.
    pub entry: EventId,
}

impl Me {
    /// This device's own wrap among a delivery's, then an invite key's
    /// (keys.md, "Trial decryption").
    ///
    /// `at` names the delivery, by its event and index. A delivery is a
    /// fixed part of its event, and whether a wrap opens is a function of
    /// the wrap, the info the delivery and the identity give, and the
    /// identity's seed: an identity whose trial of a delivery found nothing
    /// is kept in `tried`, and never tries that delivery again.
    fn find_wrap(
        &self,
        wraps: &[Vec<u8>],
        log: &[u8],
        key_name: Option<&KeyName>,
        grant_name: Option<&KeyName>,
        at: (EventId, usize),
        tried: &mut WrapsTried,
    ) -> Option<(usize, frasil_keys::bundle::Bundle)> {
        let mut identities: Vec<(&DeviceId, &Secret)> = vec![(&self.device, &self.xwing_seed)];
        if let Some((device, xwing_seed)) = &self.recovering {
            identities.push((device, xwing_seed));
        }
        #[cfg(feature = "ext-invite-links")]
        for invite in &self.invites {
            identities.push((&invite.device, &invite.xwing_seed));
        }
        for (device, xwing_seed) in identities {
            let trial = (at.0, at.1, device.0);
            if tried.contains(&trial) {
                continue;
            }
            if let Some(found) = find_own_wrap(wraps, log, key_name, grant_name, device, xwing_seed)
            {
                return Some(found);
            }
            tried.insert(trial);
        }
        None
    }
}

/// The deliveries an identity of this device tried and found no wrap for,
/// as (event, the delivery's index, the identity's device ID).
pub(crate) type WrapsTried = BTreeSet<(EventId, usize, [u8; 32])>;

/// The space wraps of deliveries tried with a granted space's rotation's
/// grant key and found to open none, as (event, the delivery's index, the
/// granted space, its rotation, the SHA-256 of the grant key's public key).
pub(crate) type SpaceWrapsTried = BTreeSet<(EventId, usize, EventId, EventId, [u8; 32])>;

/// The secrets of one rotation this device holds, each checked against the
/// rotation's commitments or drawn by this device.
#[derive(Clone, Default)]
pub(crate) struct RotationSecrets {
    /// `k_R`.
    pub content: Option<Secret>,
    /// `w_R`.
    pub upload: Option<Secret>,
    /// `g_R`.
    pub grant: Option<Secret>,
}

impl RotationSecrets {
    fn merge(&mut self, other: &RotationSecrets) -> bool {
        let mut changed = false;
        for (mine, theirs) in [
            (&mut self.content, &other.content),
            (&mut self.upload, &other.upload),
            (&mut self.grant, &other.grant),
        ] {
            if mine.is_none() && theirs.is_some() {
                *mine = theirs.clone();
                changed = true;
            }
        }
        changed
    }
}

/// The visible parts of a log's space events, each read and checked once
/// (keys.md, "The visible part"): an event's bytes never change under its
/// ID, so neither does what its visible part reads as.
#[derive(Default)]
pub(crate) struct VisibleParts(std::sync::Mutex<BTreeMap<EventId, Option<Arc<VisiblePart>>>>);

impl VisibleParts {
    /// A space event's visible part, as [`visible`] reads it.
    pub(crate) fn of(&self, event: &Event) -> Option<Arc<VisiblePart>> {
        if event.kind() != kind::SPACE {
            return None;
        }
        let id = event.id();
        let mut parts = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        parts
            .entry(id)
            .or_insert_with(|| visible(event).map(Arc::new))
            .clone()
    }

    /// Whether a space event's visible part rotates.
    pub(crate) fn rotates(&self, event: &Event) -> bool {
        self.of(event).is_some_and(|v| v.rotates())
    }
}

/// What a replica read of each unit, by event ID (units.md, "A unit, at a
/// member"): steps 1 to 10 once, and, once its seal opened, its sealed part.
/// An event's bytes never change under its ID, so a unit reads the same each
/// time; a seal that opened under a key the replica holds opens to the same
/// sealed part under any key it holds later, and every check passed on the
/// way (the key reference against the log, the seal, step 14) passes again.
/// A unit whose reading failed, or waits on a key or an event, is read again
/// at each refresh. Nothing is kept until the system stream is known, since
/// step 14 reads it.
#[derive(Default)]
pub(crate) struct UnitReads {
    read: std::sync::Mutex<BTreeMap<EventId, Result<Arc<Unit>, UnitError>>>,
    opened: std::sync::Mutex<BTreeMap<EventId, Arc<frasil_units::Inner>>>,
    /// Units whose kept sealed part no longer holds the content: their
    /// stream took it.
    released: std::sync::Mutex<BTreeSet<EventId>>,
}

impl UnitReads {
    /// A unit, read from its event (units.md, "A unit, at a member", steps
    /// 1, 2 and 4 to 10).
    pub(crate) fn unit(&self, event: &Event) -> Result<Arc<Unit>, UnitError> {
        let id = event.id();
        if let Some(read) = lock(&self.read).get(&id) {
            return read.clone();
        }
        let read = Unit::from_event(event.clone()).map(Arc::new);
        lock(&self.read).insert(id, read.clone());
        read
    }

    /// The state a unit's key reference names, a restricted space's own
    /// state for its units: what the key graph reads as the state the unit
    /// is sealed under (keys.md, 3.15 Reading a unit's key reference).
    pub(crate) fn key_state(&self, event: &Event) -> Option<RotationSet> {
        match &self.unit(event).ok()?.body.reference {
            KeyReference::Set(state) | KeyReference::Restricted { own: state, .. } => {
                Some(state.clone())
            }
        }
    }

    /// A unit's sealed part, opened at a member (steps 11 to 14).
    pub(crate) fn open(
        &self,
        unit: &Unit,
        keys: &impl UnitKeys,
        system: Option<&StreamId>,
    ) -> Result<Arc<frasil_units::Inner>, UnitError> {
        let id = unit.id();
        if system.is_some()
            && let Some(inner) = lock(&self.opened).get(&id)
        {
            return Ok(Arc::clone(inner));
        }
        let inner = Arc::new(unit.open_at_member(keys, system)?);
        if system.is_some() {
            lock(&self.opened).insert(id, Arc::clone(&inner));
        }
        Ok(inner)
    }

    /// [`open`](Self::open), with the content even where the kept sealed
    /// part let it go: opened again for it.
    pub(crate) fn open_whole(
        &self,
        unit: &Unit,
        keys: &impl UnitKeys,
        system: Option<&StreamId>,
    ) -> Result<Arc<frasil_units::Inner>, UnitError> {
        if lock(&self.released).contains(&unit.id()) {
            // Read again from its event: the kept reading let its sealed
            // bytes go too.
            return Unit::from_event(unit.event.clone())?
                .open_at_member(keys, system)
                .map(Arc::new);
        }
        self.open(unit, keys, system)
    }

    /// Keeps a unit's sealed part without its content, once its stream
    /// took it: what later refreshes read of it is the rest.
    pub(crate) fn release_content(&self, id: EventId) {
        let mut opened = lock(&self.opened);
        if let Some(inner) = opened.get_mut(&id)
            && !inner.content.is_empty()
        {
            let mut kept = (**inner).clone();
            kept.content = Vec::new();
            *inner = Arc::new(kept);
            lock(&self.released).insert(id);
            // Nor the sealed bytes it opened from, which the event holds.
            if let Some(Ok(unit)) = lock(&self.read).get_mut(&id) {
                let mut kept = (**unit).clone();
                kept.body.sealed = Vec::new();
                *unit = Arc::new(kept);
            }
        }
    }

    /// Whether a unit's kept sealed part let its content go.
    #[cfg(debug_assertions)]
    fn is_released(&self, id: &EventId) -> bool {
        lock(&self.released).contains(id)
    }

    /// A unit's event read and opened: [`unit`](Self::unit), then
    /// [`open`](Self::open).
    pub(crate) fn read_open(
        &self,
        event: &Event,
        keys: &impl UnitKeys,
        system: Option<&StreamId>,
    ) -> Result<(Arc<Unit>, Arc<frasil_units::Inner>), UnitError> {
        let unit = self.unit(event)?;
        let inner = self.open(&unit, keys, system)?;
        Ok((unit, inner))
    }

    /// The sealed parts kept, by unit ID.
    #[cfg(debug_assertions)]
    fn opened(&self) -> Vec<(EventId, Arc<frasil_units::Inner>)> {
        lock(&self.opened)
            .iter()
            .map(|(id, inner)| (*id, Arc::clone(inner)))
            .collect()
    }
}

/// What the checkpoint half of a refresh's check from scratch gives: every
/// event's verdict, who wrote each unit it reads outside the whole view (a
/// unit of a forgotten past, of the past of the checkpoint in effect, or
/// after it), `None` for one attributed to nobody, and the view a device
/// that holds a checkpoint, with none in effect, derives what it reads
/// from.
#[cfg(debug_assertions)]
type CheckedFromScratch<'a> = (
    BTreeMap<EventId, Status>,
    BTreeMap<EventId, Option<Authorship>>,
    Option<Space<'a>>,
);

/// Whether each refresh is checked against a resolution from scratch
/// ([`Replica::check_from_scratch`]), in debug builds: when a test sets it;
/// with `FRASIL_CHECK_REFRESH` set in the environment (`0` turns it off);
/// and in every test of this workspace that cargo-nextest runs, which is
/// how its tests run, at about a tenth more of their time. A test of
/// another workspace that builds Frasil runs without it, and so does any
/// test while [`Replica::pause_refresh_checks`] pauses it.
#[cfg(debug_assertions)]
pub(crate) fn check_refreshes() -> bool {
    static DEFAULT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if REFRESH_CHECKS_PAUSED.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    CHECK_REFRESHES.load(std::sync::atomic::Ordering::Relaxed)
        || *DEFAULT.get_or_init(|| match std::env::var("FRASIL_CHECK_REFRESH") {
            Ok(value) => value != "0",
            Err(_) => {
                let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .and_then(std::path::Path::parent);
                std::env::var_os("NEXTEST").is_some()
                    && std::env::var_os("CARGO_MANIFEST_DIR").is_some_and(|dir| {
                        workspace.is_some_and(|root| std::path::Path::new(&dir).starts_with(root))
                    })
            }
        })
}

/// Set by a test to check every refresh.
#[cfg(debug_assertions)]
pub(crate) static CHECK_REFRESHES: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Set while a test builds a long history ([`Replica::pause_refresh_checks`]).
#[cfg(debug_assertions)]
static REFRESH_CHECKS_PAUSED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// A feature statement a replica read: its unit's device and `seq`, the
/// features it says the device implements, and those it says the space is
/// going to need (units.md, 3.11 "Feature statements").
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReadStatement {
    /// The unit's author.
    pub(crate) device: DeviceId,
    /// The unit's `seq`.
    pub(crate) seq: u64,
    /// Key 1: the features the device implements; `None` when the
    /// statement says nothing of them.
    pub(crate) has: Option<Vec<frasil_units::features::Feature>>,
    /// Key 2: the features the space is going to need.
    pub(crate) needs: Vec<frasil_units::features::Feature>,
}

/// The `frasil:features` units a replica found, and how far it looked
/// (units.md, 3.11 "Feature statements").
#[derive(Debug, Default)]
struct FeatureUnits {
    /// The generation of the keys that open units, the system stream, and
    /// how many times the log took placed events back, as the units were
    /// found.
    mark: Option<(u64, StreamId, u64)>,
    /// How many of the log's placed events were looked at.
    placed: usize,
    /// The log's revision when the placed events whose event the log did
    /// not hold were last looked at.
    revision: u64,
    /// Those placed events, looked at again when the log changes other
    /// than by placing one.
    absent: BTreeSet<EventId>,
    /// The statements found whose content reads, by unit. A unit whose
    /// content is ignored is not kept: it holds no statement.
    statements: BTreeMap<EventId, ReadStatement>,
}

fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// units.md's reading of a unit for the roster, as [`UnitReader`] reads
/// it, through what the replica read of each unit before.
struct CachedReader<'a, K> {
    log: &'a Log,
    base: Option<&'a Base>,
    forgotten: Option<EventId>,
    frozen: &'a BTreeMap<EventId, frasil_units::frozen::Frozen>,
    reads: &'a UnitReads,
    keys: &'a K,
    system: Option<StreamId>,
    /// The list copies the log holds, found when first asked for: the log
    /// and the keys do not change while this reader reads them.
    copies: std::sync::OnceLock<ListCopies<'a>>,
}

/// The units of a log that carry list events, and where each counts as
/// placed.
struct ListCopies<'a> {
    /// The units, with the list events each carries, in the log's order.
    units: Vec<(EventId, Vec<Event>)>,
    /// The units, then the kept checkpoint and the base's heads: the events
    /// a copy counts from.
    roots: Vec<EventId>,
    /// Which of `roots` are before each event.
    pasts: frasil_events::MarkedPasts<'a>,
}

impl<K: UnitKeys> CachedReader<'_, K> {
    fn copies(&self) -> &ListCopies<'_> {
        self.copies.get_or_init(|| {
            let units: Vec<_> = self
                .log
                .events()
                .map(|event| (event.id(), frasil_space::UnitBodies::list_copy(self, event)))
                .filter(|(_, carried)| !carried.is_empty())
                .collect();
            let roots: Vec<EventId> = units
                .iter()
                .map(|(id, _)| *id)
                .chain(self.forgotten)
                .chain(self.base.iter().flat_map(|base| base.heads.iter().copied()))
                .collect();
            ListCopies {
                units,
                pasts: self.log.pasts_of(roots.iter().copied()),
                roots,
            }
        })
    }
}

impl<K: UnitKeys> frasil_space::UnitBodies for CachedReader<'_, K> {
    fn held_list_copies(&self, _log: &Log) -> Vec<Event> {
        self.copies()
            .units
            .iter()
            .flat_map(|(_, carried)| carried.iter().cloned())
            .collect()
    }

    fn list_copy(&self, unit: &Event) -> Vec<Event> {
        let Ok((unit, inner)) = self.reads.read_open(unit, self.keys, self.system.as_ref()) else {
            return Vec::new();
        };
        if Some(unit.body.stream) != self.system || inner.type_ != frasil_units::types::LIST {
            return Vec::new();
        }
        frasil_units::own::read_list_copy(&inner.content).unwrap_or_default()
    }

    fn list_events_at(&self, _log: &Log, event: EventId) -> Option<Vec<EventId>> {
        let copies = self.copies();
        // Which of the roots are `event` or before it.
        let mut at = copies.pasts.before(event);
        for (at, root) in at.iter_mut().zip(&copies.roots) {
            *at |= *root == event;
        }
        let (units, rest) = at.split_at(copies.units.len());
        let (forgotten, heads) = rest.split_at(usize::from(self.forgotten.is_some()));
        let mut events: Vec<EventId> = copies
            .units
            .iter()
            .zip(units)
            .filter(|((copy, _), at)| {
                **at || (forgotten == [true] && self.frozen.contains_key(copy))
            })
            .flat_map(|((_, carried), _)| carried.iter().map(Event::id))
            .collect();
        if let Some(base) = self.base
            && heads.contains(&true)
        {
            events.extend(base.lists.iter().copied());
        }
        Some(events)
    }

    fn open(&self, unit: &Event) -> frasil_space::UnitBody {
        match self.reads.read_open(unit, self.keys, self.system.as_ref()) {
            Ok((_, inner)) => frasil_space::UnitBody::Opened(inner.refs.clone()),
            Err(class) => match class.shared() {
                Some(
                    frasil_base::ErrorClass::Pending
                    | frasil_base::ErrorClass::Sealed
                    | frasil_base::ErrorClass::ExtensionRequired,
                ) => frasil_space::UnitBody::Held(class.into()),
                _ => frasil_space::UnitBody::Void(class.into()),
            },
        }
    }
}

/// The log's rotations, as a key reference reads them (keys.md, "Reading a
/// unit's key reference"): a space event whose visible part rotates is a
/// rotation, valid or void; any other event is not.
pub(crate) struct Rotations<'a> {
    /// The log.
    pub log: &'a Log,
    /// Its visible parts, read once each.
    pub parts: &'a VisibleParts,
    /// The rotations whose secrets the device holds, when it reads its own
    /// log: a dropped one reads as a rotation only if it kept them.
    pub kept: Option<&'a BTreeMap<EventId, RotationSecrets>>,
}

impl RotationLog for Rotations<'_> {
    fn lookup(&self, id: &EventId) -> Lookup {
        match self.log.event(*id) {
            // A rotation of the past a replica forgot whose `key` record it
            // kept, its secrets checked when it held the event, for the
            // states that seal what it kept (at-rest.md, "Forgetting before
            // a checkpoint"; `frasil_store::checkpoint_state`).
            None if self.log.is_dropped(*id)
                && self.kept.is_none_or(|kept| kept.contains_key(id)) =>
            {
                Lookup::Rotation
            }
            None => Lookup::Missing,
            Some(event) if self.parts.rotates(event) => Lookup::Rotation,
            Some(_) => Lookup::NotARotation,
        }
    }

    fn precedes(&self, earlier: &EventId, later: &EventId) -> bool {
        self.log.precedes(*earlier, *later)
    }
}

/// The keys a replica reads its units with: keys.md's key reference over
/// its own keyring, or in a restricted space ext-restricted-spaces.md's,
/// over its own keyring and its parent's.
pub(crate) enum ReplicaKeys<'k, 'l> {
    /// A rotation set, over the space's own keys.
    Plain(KeyringKeys<'k, Rotations<'l>>),
    /// The restricted key reference, over the space's and its parent's.
    #[cfg(feature = "ext-restricted-spaces")]
    Restricted(
        frasil_units::ext_restricted_spaces::RestrictedKeys<'k, Rotations<'l>, Rotations<'l>>,
    ),
}

impl UnitKeys for ReplicaKeys<'_, '_> {
    fn key(&self, space: &EventId, reference: &KeyReference) -> Result<StateKey, UnitError> {
        match self {
            Self::Plain(keys) => keys.key(space, reference),
            #[cfg(feature = "ext-restricted-spaces")]
            Self::Restricted(keys) => keys.key(space, reference),
        }
    }

    fn handed(&self, unit: &EventId) -> &[Secret] {
        match self {
            Self::Plain(keys) => keys.handed(unit),
            #[cfg(feature = "ext-restricted-spaces")]
            Self::Restricted(keys) => keys.handed(unit),
        }
    }
}

/// A space event's visible part, read without a key, as a peer reads it:
/// whether the event's signature verified in full is the caller's question.
pub(crate) fn visible(event: &Event) -> Option<VisiblePart> {
    if event.kind() != kind::SPACE {
        return None;
    }
    VisiblePart::read(event.unverified_body(), event.author(), event.seq()).ok()
}

/// Whether an event is a rotation: a space event whose visible part
/// rotates.
#[cfg_attr(
    not(any(feature = "server", feature = "iroh", feature = "server-socket")),
    allow(dead_code)
)]
pub(crate) fn rotates(event: &Event) -> bool {
    visible(event).is_some_and(|v| v.rotates())
}

/// What one refresh changed.
#[derive(Debug, Default)]
pub(crate) struct Refreshed {
    /// List events found in `frasil:list` units, not yet in the device's
    /// lists.
    pub list_events: Vec<Vec<u8>>,
    /// Events whose body key a unit handed over, for the store.
    pub bodies: Vec<EventId>,
    /// Rotations whose secrets this device took, for the store.
    pub taken: Vec<EventId>,
    /// Merged states received whole, for the store.
    pub states: Vec<RotationSet>,
    /// Events whose verdict changed, or that are new.
    pub changed: Vec<EventId>,
    /// Granted copies read, for the device to take.
    pub copies: Vec<ReadCopy>,
}

impl Refreshed {
    /// Adds what a later refresh changed to what this one did.
    pub(crate) fn absorb(&mut self, later: Refreshed) {
        if self.list_events.is_empty() {
            self.list_events = later.list_events;
        }
        self.bodies.extend(later.bodies);
        self.taken.extend(later.taken);
        self.states.extend(later.states);
        self.changed.extend(later.changed);
        self.copies.extend(later.copies);
    }
}

/// A `frasil:granted` unit's content, read for the device to take what it
/// carries (units.md, 3.11 "Granted copies").
#[derive(Debug)]
pub(crate) struct ReadCopy {
    /// The author of the unit that carries it.
    pub author: DeviceId,
    /// The copy.
    pub copy: frasil_units::granted::GrantedCopy,
}

/// A unit handed to a stream.
#[derive(Debug, Clone)]
struct Handed {
    stream: StreamId,
    /// Whether it is valid by the write rule.
    valid: bool,
    /// Whether its stream applies its content if the adapter accepts it:
    /// it is valid, and its author's capabilities were found (units.md,
    /// 3.17 "Capability checks"). A unit whose verdict moves to pending
    /// stops applying, as one whose capabilities are no longer found does.
    applies: bool,
    /// Its author's capabilities at its place, as last handed.
    capabilities: Capabilities,
}

/// What a replica knows of whether its space is unhosted
/// (ext-unhosted-spaces.md, "The client's rule").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mark {
    /// The genesis is not held.
    Unknown,
    /// The genesis's descriptor carries no key 5.
    Hosted,
    /// The genesis's descriptor carries key 5.
    Unhosted,
    /// The genesis is held, and does not open with the keys held.
    Unreadable,
}

impl Mark {
    const fn read(unhosted: bool) -> Self {
        if unhosted {
            Self::Unhosted
        } else {
            Self::Hosted
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Whether a test's replicas ask for no fresh state of a document
    /// behind its base and take none, as a client without that rule.
    pub(crate) static WITHHOLD_FRESH_STATES: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// Whether a test's replicas cite the events they would pass over
    /// beside a checkpoint concurrent with the one they follow, as a
    /// client without that rule ([`Replica::passes_over`]).
    pub(crate) static CITES_WHAT_IT_PASSES_OVER: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// A stream entry of a space snapshot kept as a fresh state of a document
/// behind its base (units.md, 3.8 Rebuilds, "A document behind its base"),
/// until it loads or is refused.
#[derive(Debug, Clone, Copy)]
struct FreshEntry {
    /// The replica took it before and takes it again at open.
    again: bool,
    /// The replica held nothing of its object when it kept the entry: the
    /// object goes with a refused entry. One it held before stays, as the
    /// state the stream stands on, which an entry may name.
    brought: bool,
    /// The member that signed the snapshot it came in.
    sender: [u8; 32],
    /// The member's snapshot it came in, not stored yet, in
    /// [`Replica::fresh_offers`].
    offer: Option<u64>,
}

/// A member's space snapshot that fresh entries came in, not stored yet.
#[derive(Debug, Clone)]
pub(crate) struct FreshOffer {
    /// The signed snapshot.
    pub(crate) signed: Vec<u8>,
    /// The member that signed it.
    pub(crate) sender: [u8; 32],
    /// It answered this replica's ask on a sync session: a member whose
    /// answer loads nothing is not asked again while the device runs.
    pub(crate) answer: bool,
}

/// What a world whose record uses feature 4 makes of administrator slots
/// ([`Replica::lowers_without_twin`], [`Replica::unnamed_slots`]).
#[derive(Debug, Clone, Default)]
struct SlotsFeature {
    holders: BTreeSet<DeviceId>,
    unnamed: Vec<(frasil_peers::body::SlotId, u8)>,
}

impl SlotsFeature {
    /// Read from `space` when it resolves the world of a checkpoint whose
    /// record uses feature 4, with a skeleton.
    fn of(space: &Space<'_>) -> Option<Self> {
        let world = space.world().filter(|world| world.slots_feature)?;
        let skeleton = space.skeleton()?;
        let holders = space
            .slot_devices()
            .into_iter()
            .filter_map(|(_, device)| device)
            .collect();
        let unnamed = skeleton
            .merged()
            .iter()
            .filter(|(slot, state)| state.is_in && !world.cut_slots.contains_key(*slot))
            .filter_map(|(slot, _)| Some((*slot, skeleton.cut_entry(*slot)?.0.rank)))
            .collect();
        Some(Self { holders, unnamed })
    }
}

/// One space's replica at this device.
pub struct Replica {
    space: EventId,
    log: Option<Log>,
    staged: BTreeMap<EventId, Event>,
    secrets: BTreeMap<EventId, RotationSecrets>,
    states: BTreeMap<RotationSet, Secret>,
    statuses: BTreeMap<EventId, Status>,
    /// For each ID that an event held as void declares in its cuts, the
    /// void events that declare it, noted as each verdict is set
    /// ([`note_void_cuts`]): a unit that arrives named there makes the
    /// refresh judge the view again (events.md, 3.11 Cuts). An entry for an
    /// event no longer held or no longer void may remain; the lookup reads
    /// the verdict again.
    void_cuts: BTreeMap<EventId, BTreeSet<EventId>>,
    unresolved: Option<RosterClass>,
    roster: Roster,
    policy: Policy,
    current: Option<RotationSet>,
    grant_current: Option<RotationSet>,
    /// While the device follows a checkpoint that waits for votes and its
    /// view's grant state holds several rotations, the current grant state
    /// of that checkpoint's world: what its own key changes follow.
    world_grant: Option<RotationSet>,
    valid: BTreeSet<EventId>,
    system_stream: Option<StreamId>,
    streams: BTreeMap<StreamId, Box<dyn StreamRuntime>>,
    handed: BTreeMap<EventId, Handed>,
    refused_content: BTreeMap<EventId, &'static str>,
    /// The `frasil:granted` units whose content was read, each with the
    /// class its checks refused it with, if any (units.md, 3.11, "Granted
    /// copies"). A unit's content is bound to its ID by its seal's
    /// commitment, so each is read once; an entry goes when its unit is no
    /// longer in the view, so there are never more than its units.
    copies_read: BTreeMap<EventId, Option<&'static str>>,
    /// The `frasil:granted` units whose copy was handed to the device to
    /// take, each with whether its unit was valid then: a copy is handed
    /// once, and once more when its unit turns valid (units.md, 3.11,
    /// "Granted copies"). In memory only; an entry goes with its unit.
    copies_handed: BTreeMap<EventId, bool>,
    /// Valid units whose author's capabilities the replica did not find at
    /// their place (units.md, 3.17 "Capability checks"): content that waits
    /// (`Pending`) or is refused (`CapabilityRefused`), judged again at
    /// each resolution. Units handed before whose verdict is now undecided
    /// wait here too, with their class (units.md, 3.15 "Pending, never
    /// applied").
    unreached: BTreeMap<EventId, ContentOutcome>,
    /// Base stubs contradicted since: see [`Replica::contradicted_base`].
    contradicted_base: BTreeSet<EventId>,
    first_sight: BTreeMap<EventId, Reading>,
    /// The events whose every signature half verified, in the log or in
    /// the screening of the view.
    verified: BTreeMap<EventId, VerifiedEvent>,
    forks: frasil_events::ForkPoints,
    /// Body keys handed over, as each sender handed them: provisional.
    bodies: BTreeMap<EventId, Vec<Secret>>,
    /// The generation of the keys that open units: see
    /// [`Replica::opening_keys`].
    opening_generation: u64,
    /// Body keys this device opened or derived, which it hands newcomers.
    opened_bodies: BTreeMap<EventId, Secret>,
    /// The rotations held `Sealed` whose own deliveries this device has
    /// tried for a removal wrap (keys.md, "Trial decryption").
    removal_tried: BTreeSet<EventId>,
    /// The deliveries whose wraps an identity of this device tried and
    /// none opened (keys.md, "Trial decryption"): never tried again.
    wraps_tried: WrapsTried,
    /// Likewise for space wraps, by the grant key tried.
    space_wraps_tried: SpaceWrapsTried,
    /// Whether this device has been a member of the space since the
    /// replica was loaded: its view gave it a level.
    was_member: bool,
    /// The application kind the genesis's descriptor names, once read
    /// (roster.md, "The space descriptor").
    application: Option<String>,
    /// The kind and parent the genesis's descriptor names, once read
    /// (roster.md, "The space descriptor").
    descriptor: Option<(frasil_space::DescriptorKind, Option<EventId>)>,
    /// Whether the genesis's descriptor carries key 5, the mark of an
    /// unhosted space, once read, in every build (ext-unhosted-spaces.md,
    /// "The client's rule"). The descriptor never changes, so the mark,
    /// once read, stays.
    mark: std::sync::OnceLock<bool>,
    /// Whether the device may show the space to peers before it has read
    /// the mark: it follows the space by a route that fetches it from
    /// peers, by no welcome or by one that does not say it is unhosted
    /// (ext-unhosted-spaces.md, "Before the genesis"). Kept at rest as key
    /// 10 of the log's `state` record (at-rest.md, "Tables").
    fetches_from_peers: bool,
    /// Whether key 10 of the log's `state` record holds
    /// [`Self::fetches_from_peers`].
    fetch_recorded: bool,
    /// The base a replica that started from a snapshot holds.
    base: Option<Base>,
    /// Objects held, by locator: the header and each chunk received.
    objects: BTreeMap<Locator, HeldObject>,
    /// Objects the store holds whose locator is not yet known, by object
    /// ID: the locator hashes the whole object, which is read only once it
    /// is needed (units.md, "Objects").
    unlocated: BTreeMap<[u8; 32], HeldObject>,
    /// Objects forgotten because their bytes did not hash to their
    /// locators, or because they are fresh states of documents behind
    /// their base that did not load, whose records the device deletes.
    forgotten_objects: Vec<(Locator, BTreeSet<u64>)>,
    /// Events dropped to keep within the limits on what the replica holds
    /// of events it cannot place, whose records the device deletes.
    dropped_pending: Vec<EventId>,
    /// Whether chunks stay in the store once kept, rather than in memory:
    /// unless the log is kept in memory only.
    chunks_at_rest: bool,
    /// Objects a refresh needed whose chunks are in the store: the device
    /// reads them back and refreshes again.
    wanted_at_rest: BTreeSet<Locator>,
    /// Stream entries of a space snapshot not yet loaded.
    pending_streams: Vec<StreamEntry>,
    /// A space snapshot adopted from a message, not stored yet: kept as an
    /// object once the device can seal it under a state it holds.
    snapshot_to_keep: Option<Vec<u8>>,
    /// The locator of the adopted space snapshot the device stores, once
    /// it sealed it or found it again at open.
    adopted_snapshot: Option<Locator>,
    /// The space snapshots, stored as the device's own objects, whose
    /// stream entries it took as fresh history-free states of documents
    /// behind their base (units.md, 3.8 Rebuilds, "A document behind
    /// its base"), which it takes again at each open.
    fresh_snapshots: Vec<Locator>,
    /// The objects of the pending stream entries that are fresh states of
    /// documents behind their base: each loads in place of the state it
    /// stands on only as [`StreamRuntime::take_fresh_state`] allows.
    fresh_entries: BTreeMap<Locator, FreshEntry>,
    /// The members' space snapshots that fresh entries came in, not stored
    /// yet: each is stored once one of its entries loads, and forgotten
    /// once none of them is left to load.
    fresh_offers: BTreeMap<u64, FreshOffer>,
    /// The number the next of [`fresh_offers`](Self::fresh_offers) takes.
    next_fresh_offer: u64,
    /// The members' space snapshots of which an entry loaded, to store as
    /// the device's own objects.
    fresh_to_store: Vec<Vec<u8>>,
    /// The members whose answer to this replica's ask for fresh states it
    /// did not take while it runs: none of them is asked again until the
    /// device opens again (units.md, 3.8 Rebuilds, "A document behind its
    /// base").
    fresh_refused: BTreeSet<[u8; 32]>,
    /// The newcomer's snapshot a welcome or an invite's drop names, until
    /// it is fetched and used (admission.md, "The newcomer's snapshot").
    awaited_snapshot: Option<Locator>,
    /// A newcomer's snapshot was never used, and its locator is lost: the
    /// replica places nothing new until a member hands it one.
    wants_snapshot: bool,
    /// The replica started from a space snapshot that the device did not
    /// find again, or could not open, when it opened its store.
    snapshot_missing: bool,
    /// The administrator slots of the merged view.
    slots: crate::skeleton::Slots,
    /// The keys every opened record of the log names, valid or void, by
    /// their hash: a source for every other log (crypto.md, "Keys by their
    /// hash").
    found_keys: KeyRing,
    /// Whether the view holds an event whose ML-DSA-65 half waits for keys
    /// that hash to its `kc` (`NoHybridKey`, pending): it is judged again
    /// when the device's keys grow.
    awaits_keys: bool,
    /// The signed space snapshot this replica adopted while it held no
    /// keys that hash to its sender's `kc`: provisional, its ML-DSA-65 half
    /// checked again when the device's keys grow (units.md, "The space
    /// snapshot", "Using it", step 3).
    provisional_snapshot: Option<Vec<u8>>,
    /// The sender of the space snapshot this replica adopted, until the
    /// view grants this device and shows whether the sender reaches the
    /// space (units.md, "The space snapshot", "Using it").
    snapshot_sender: Option<DeviceId>,
    /// After a restart, whether the base this replica holds may still give
    /// way to another member's snapshot: no record keeps the snapshot's
    /// sender, so a base whose view did not grant this device as the store
    /// opened is checked only by the view granting it (units.md, 3.13 "An
    /// acknowledgement from a base"; admission.md, 3.11 The newcomer's
    /// snapshot). Set from what the replica holds; nothing keeps it at
    /// rest.
    base_unchecked: bool,
    /// The units of the log that the base's stubs took the place of while
    /// the base may still give way to another snapshot, in memory only:
    /// they are placed again if it does (units.md, 3.9 Placing against
    /// stubs, "A base"). They stay stored at rest.
    stood_in: BTreeMap<EventId, Event>,
    /// The streams whose state was loaded from the space snapshot's stream
    /// entries.
    snapshot_streams: BTreeSet<StreamId>,
    /// The base was discarded since the device last stored the log's state.
    base_discarded: bool,
    /// The base stubs found false since the last call to
    /// [`Replica::take_base_voided`]: the device then stores the base
    /// without them.
    base_voided: BTreeSet<EventId>,
    /// The stubs of the base whose ID an event of another log the device
    /// holds names in its sealed refs: the replica asks for each event
    /// ([`Replica::stubs_asked`]; units.md, 3.9 "A base", "Named
    /// elsewhere"). Set by the device from the other spaces it holds.
    stubs_named: BTreeSet<EventId>,
    /// The stubs of the base whose unit reached the replica and matched
    /// them since it opened: a notice's principal counts these, and no
    /// other stub of the base (keys.md, 3.4 Notices and space principals).
    stubs_shown: BTreeSet<EventId>,
    /// The units a stub of the base stands for that the replica did not
    /// place because its device, entitled to the space's past, held no key
    /// that opens them or a unit in their past: each with the unit it
    /// lacks a key for, that unit's key reference, and the keys the device
    /// held for that unit then ([`Self::keys_for`]). Asked for again once
    /// the device holds a key for that unit that it did not hold then
    /// (units.md, 3.9 "A base", "Entitled to the past").
    stubs_keyless: BTreeMap<EventId, Keyless>,
    /// Whether the merged view, as the last refresh resolved it, gives
    /// this device a grant in force "with history", of the device itself
    /// or of its person: its base then decides nothing for it, and the
    /// units its stubs stand for are placed as they arrive (units.md, 3.9
    /// "A base", "Entitled to the past").
    entitled_to_past: bool,
    /// The base stubs whose units were placed since the last call to
    /// [`Replica::take_base_released`]: the device then stores the base
    /// without them, in the commit that stores the units.
    base_released: BTreeSet<EventId>,
    /// How many times a refresh resolved the view in full, rather than
    /// from a kept resolution, for tests.
    #[cfg(test)]
    full_resolutions: usize,
    /// How many times the device judged this replica against the other
    /// logs it holds, for tests.
    #[cfg(test)]
    judged: usize,
    /// How many units handed before were opened whole again for a stream
    /// about to load from a space snapshot's entry, for tests.
    #[cfg(test)]
    reloaded: std::sync::atomic::AtomicUsize,
    /// Effective membership of the merged view: each device that reaches
    /// the space, with its highest level over every path and its highest
    /// over the paths that propagate, if any does.
    effective: BTreeMap<[u8; 32], (Level, Option<Level>)>,
    /// What a space that grants this one reads of it.
    facts: Option<crate::granted::GrantedFacts>,
    /// What the stretches of the chain in effect before its last
    /// checkpoint give [`Self::facts`], under the judgement's
    /// `earlier_key`, which [`crate::checkpoints::Held::earlier_key`]
    /// mirrors.
    earlier_facts: Option<Arc<crate::granted::Stretches>>,
    /// Whether the space refuses a key event this device signs now. As of
    /// the last refresh.
    refuses_my_keys: bool,
    /// The spaces the roster names, in or out, in the world, in the whole
    /// view held and in each earlier stretch of its chain: those whose
    /// history before their kept checkpoint the paths of this space's
    /// events may read (roster.md, 3.11, "Paths"), and whose facts the
    /// stretches of its own chain read. As of the last refresh.
    named_spaces: BTreeSet<EventId>,
    /// The list events the space's `frasil:list` units carry.
    list_copies: BTreeSet<EventId>,
    /// Who wrote each valid unit, as the roster and the lists held at its
    /// place: for history's attribution.
    authorship: BTreeMap<EventId, Authorship>,
    /// The events that void each unit of the view the write rule voids.
    voiders: BTreeMap<EventId, Vec<EventId>>,
    /// The spaces the roster grants over no edge that counts (roster.md,
    /// 3.3): nothing is sealed to their principals.
    uncounted_grants: BTreeSet<EventId>,
    /// The space principals in force, with the grant key a notice names.
    principals: Vec<(
        EventId,
        EventId,
        Box<[u8; frasil_crypto::sizes::XWING_PUBLIC]>,
        Level,
    )>,
    /// The heals the view calls for (keys.md, "Healing").
    heals: Vec<crate::healing::HealDue>,
    /// The space events and units whose body keys members admitted "from
    /// now on" are owed (admission.md, "Top-ups").
    top_ups: Vec<EventId>,
    /// The space events whose body keys every member is owed, since no
    /// delivery reaches the state they are sealed under (roster.md, 3.9,
    /// "Body keys of states no delivery reaches").
    uncounted: Vec<EventId>,
    /// The body keys of the units among `top_ups` this device holds.
    top_up_keys: BTreeMap<EventId, Secret>,
    /// The events known to follow every break of the view, when it holds
    /// one: units appended past them need no full resolution.
    break_frontier: Option<crate::top_ups::Frontier>,
    /// Inside devices that derive no current state (keys.md, "Deliveries").
    lacking: Option<crate::healing::Lacking>,
    /// Other content states inside devices are entitled to and lack, at
    /// the last resolution (keys.md, "Deliveries", item 2).
    entitled: Vec<crate::healing::Lacking>,
    /// The content states a member granted "with history" now would not
    /// derive from the current state, at the last resolution (keys.md,
    /// "Deliveries", items 2 and 5).
    owed_with_history: frasil_space::keygraph::Unreached,
    /// In a checkpoint's world, the content states before the checkpoint
    /// that such a member would not derive either, for each stretch of the
    /// chain before it that this replica holds, and of a past it forgot
    /// (keys.md, 3.17 Keys after a checkpoint, "Delivering states before
    /// the checkpoint").
    owed_before: Vec<frasil_space::keygraph::Unreached>,
    /// The valid roster events of the merged view.
    roster_events: BTreeSet<EventId>,
    /// Each valid roster event of the merged view with each member it
    /// granted ([`frasil_space::Space::grants_made`]).
    grants_made: BTreeSet<(EventId, MemberRef)>,
    /// Events whose author administered at their place, for welcome checks.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    administrator_authors: BTreeSet<EventId>,
    /// Each stream's opening, from its units.
    openings: BTreeMap<StreamId, frasil_units::stream::Opening>,
    /// Snapshot units whose check failed (`BadCompaction`): never used.
    bad_compactions: BTreeSet<EventId>,
    /// State objects whose header names a plaintext larger than their
    /// adapter loads: never fetched further, and the snapshot units and
    /// stream entries that name them are never used.
    oversized_states: BTreeSet<Locator>,
    /// Units that carried supersessions, with their stream and the
    /// objects they superseded (ext-file-versions.md, 3.10 A superseding
    /// unit refused).
    #[cfg(feature = "ext-file-versions")]
    superseding: BTreeMap<EventId, (StreamId, BTreeSet<frasil_adapter::Locator>)>,
    /// Snapshot units whose state a stream loaded in place of its cover.
    used_snapshots: BTreeSet<EventId>,
    /// Valid snapshot units whose state includes a unit this replica holds
    /// and refuses for good: in the cover and not `excluded`. The state
    /// stands for nothing here, as that of a snapshot unit that turned
    /// void (units.md, 3.6 "Using"; 3.7 Collecting, "A snapshot that
    /// turns void"). Found again at each hand-over.
    refused_inside: BTreeSet<EventId>,
    /// This device, once a refresh named it: the snapshot units it signed
    /// tell what it compacted without ([`Self::compacted_without`]).
    me: Option<DeviceId>,
    /// The snapshot unit whose state each stream uses as its base, while
    /// it does.
    bases: BTreeMap<StreamId, EventId>,
    /// Snapshot units whose cover this replica holds and whose check
    /// passed, with their declaration, `excluded` and parents: each may be
    /// used once settled, so that its cover can be collected.
    checked_snapshots: BTreeMap<EventId, SnapshotCandidate>,
    /// Used snapshots whose state this replica loaded without checking
    /// them: it collects nothing by them, and checks each again as more of
    /// its past arrives (units.md, 3.6 "Using").
    unchecked_snapshots: BTreeSet<EventId>,
    /// Checked, used or candidate snapshot units that are stable in the
    /// merged view.
    stable_snapshots: BTreeSet<EventId>,
    /// The declaration, `excluded` and parents of every snapshot unit
    /// handed over valid, used or not.
    declared_snapshots: BTreeMap<EventId, SnapshotCandidate>,
    /// The units collected from the store since this replica loaded,
    /// which its log may still hold until it opens again.
    collected: BTreeSet<EventId>,
    /// Whether the replica counted as dropped a unit of the past it forgot
    /// that reached it again ([`Self::of_the_forgotten_past`]), whose
    /// `dropped` record the device has yet to write.
    dropped_unstored: bool,
    /// Whether the replica takes in a unit of a past it forgot that reaches
    /// it again, and collects units of that past by a snapshot unit after
    /// its kept checkpoint, as a client without those rules does
    /// ([`crate::Engine::take_in_forgotten_units`]): tests only.
    takes_in_forgotten: bool,
    /// The device's reading at the last settling, by which a snapshot
    /// settles after `gap_key_timeout`.
    settle_reading: Option<Reading>,
    /// Valid snapshot units not yet used or refused: their declaration,
    /// `excluded` and parents.
    snapshot_candidates: BTreeMap<EventId, SnapshotCandidate>,
    /// The head statements of each member device that are not shown older
    /// than another kept (units.md, 3.13 "Head statements").
    statements: BTreeMap<DeviceId, Vec<frasil_units::statement::HeadStatement>>,
    /// Heads of statements asked of their authors and not yet held.
    stated_asked: BTreeSet<EventId>,
    /// The events of other logs that opened events of the view name in
    /// their sealed refs.
    refs_named: BTreeSet<(EventId, EventId)>,
    /// The events of other logs that valid events of the view name in their
    /// sealed refs, and that the record of a checkpoint in effect names:
    /// the ones that put a space principal out of force (keys.md, 3.4
    /// Notices and space principals).
    valid_named: BTreeSet<(EventId, EventId)>,
    /// The events of other logs that valid events of the view that rotate,
    /// and valid roster events that grant that log, name in their sealed
    /// refs: what answers a checkpoint there (keys.md, 3.10 Cascades,
    /// "Before the cascade").
    answers_named: BTreeSet<(EventId, EventId)>,
    /// For each granted space, its rotations that a valid notice of the
    /// view admitted a principal for, in force now or not.
    noticed: BTreeMap<EventId, BTreeSet<EventId>>,
    /// For each granted space, the rotations of the principals that the
    /// current state is sealed to, in force now or not (keys.md, 3.10
    /// Cascades, "What a state is sealed to").
    sealed_to: BTreeMap<EventId, BTreeSet<EventId>>,
    /// The invite keys the roster names, with what the administering
    /// devices act on (ext-invite-links.md, "Administering devices").
    #[cfg(feature = "ext-invite-links")]
    invites: BTreeMap<[u8; 32], crate::invite_links::InviteFacts>,
    /// The claimant's checks of each invite key it claims with
    /// ("Claiming", steps 6, 7 and 9).
    #[cfg(feature = "ext-invite-links")]
    claim_checks: BTreeMap<DeviceId, Result<(), frasil_space::ext_invite_links::InviteClass>>,
    /// The state a welcome or an invite's drop hands a newcomer before it
    /// holds the log: what it presents to fetch the space from a peer.
    bootstrap: Option<(RotationSet, Secret)>,
    /// The waiting list members this replica vouches for in the space, by
    /// person (ext-recovery-agent.md, "The waiting period").
    #[cfg(feature = "ext-recovery-agent")]
    vouched: BTreeMap<[u8; 32], BTreeSet<DeviceId>>,
    /// A restricted space's parent and its keys, and the space's moved
    /// streams (ext-restricted-spaces.md).
    #[cfg(feature = "ext-restricted-spaces")]
    pub(crate) restricted: crate::restricted::RestrictedPart,
    /// What the last resolution says of guests (ext-guests.md).
    #[cfg(feature = "ext-guests")]
    pub(crate) guests: crate::guests::GuestFacts,
    /// A partial replica's streams besides its frame; `None` for a full
    /// replica (units.md, "Partial replicas").
    partial: Option<BTreeSet<StreamId>>,
    /// Units that arrived at a partial replica before it knew the system
    /// stream: placed or witnessed once it does.
    undecided: Vec<Event>,
    /// What a partial replica's last resolution fetches by ID to learn the
    /// heights of contested roster events ("Heights").
    heights_wanted: Vec<EventId>,
    /// Whether this device asks again for the events it collected after
    /// the last checkpoint in effect, since it was to propose the next one
    /// (roster.md, 3.15.7, "Proposing"; [`Replica::want_for_proposal`]).
    proposal_wanted: bool,
    /// Space events whose `event` record the device opened valid with
    /// flag `0x02`: the first settle after opening writes again each whose
    /// verdict no longer rests on a provisional key, as for an own
    /// checkpoint kept before the settle that judged it (at-rest.md, the
    /// `event` table).
    provisional_at_rest: BTreeSet<EventId>,
    /// Units this replica judged valid here, so that a snapshot unit among
    /// them that it judges void since stood for what it collected or placed
    /// on its stubs (units.md, 3.7 Collecting, "A snapshot that turns
    /// void"): those a settle judged valid, those whose `event` record it
    /// opened with state 1, and those whose record it opened void with
    /// flag `0x02` (at-rest.md, the `event` table).
    held_valid: BTreeSet<EventId>,
    /// The events this replica fetches again because it collected them
    /// (see [`Replica::fetched_again`]) that a member or peer answered
    /// `Missing` for since the replica loaded, by that side's ID: that side
    /// is not asked for them again until the device opens again.
    unserved: BTreeMap<[u8; 32], BTreeSet<EventId>>,
    /// This device's own last event in the space as its head named it when
    /// the replica loaded, with its author and `seq`: the `prev` of the
    /// next event the device signs there (at-rest.md, 2.5 The head, events
    /// and keys). While the replica lacks it, it fetches it again
    /// ([`Replica::own_last_lacking`]).
    own_last: Option<(DeviceId, u64, EventId)>,
    /// At a partial replica, the units of streams it holds that it
    /// witnessed before it opened their stream and has not placed yet:
    /// each is placed once its parents are, and stays a witness until then,
    /// so that what was placed on it stays placed (units.md, 3.15 Partial
    /// replicas, "Keeping what it placed").
    witnessed_held: BTreeSet<EventId>,
    /// The space events, by author, that this replica may have placed
    /// before and does not place now: at load, every space event its
    /// store held that is not placed once its witnesses are back; at a
    /// forgetting or a base discarded, those taken back. The device signs
    /// no roster or key event in the space while one by an author that
    /// administered is not placed ([`Replica::waits_again`]); the pending
    /// limits neither drop such an event nor count it
    /// ([`Replica::limit_pending`]).
    waiting: BTreeMap<EventId, DeviceId>,
    /// The devices that administered in the replica's view: the founder,
    /// the administrators a checkpoint's record names, and each device a
    /// valid roster event names at `administer`, removed since or not.
    /// Worked out at each resolution that does not wait for heights while
    /// an event waits; `None` while none does, and from the moment one
    /// does until such a resolution, every author then counting.
    administered: Option<BTreeSet<DeviceId>>,
    /// The devices that administered in the replica's view, as
    /// [`administered`] counts them, worked out at
    /// each resolution whose roster does not wait for heights: whose space
    /// events, while the replica cannot judge them, hold it back
    /// ([`Replica::awaits_judgement`]).
    administrators: BTreeSet<DeviceId>,
    /// Those of them that administer in the view now, worked out with
    /// them: the events of the others hold the replica back on an
    /// allowance of their own (`crate::unjudged`).
    administering: BTreeSet<DeviceId>,
    /// The events of the whole view, whatever their verdict, whose opened
    /// body grants a device member `administer` or changes one to it, with
    /// those devices; and the space events of the view this replica could
    /// not open. Worked out at each resolution, for the wait on forgetting
    /// ([`Replica::collected_past_under_a_valid_snapshot`]).
    administer_named: BTreeMap<EventId, BTreeSet<DeviceId>>,
    unopened: BTreeSet<EventId>,
    /// The space events this replica holds and has not read the body of:
    /// whether one is a checkpoint, a reading of what an event that names
    /// it hands down waits to tell ([`Replica::checkpoint_reader`]).
    pub(crate) unread_bodies: BTreeSet<EventId>,
    /// Whether the roster of the last resolution waited for heights: no
    /// event holds the replica back for judgement meanwhile, as it signs
    /// only as the founder (units.md, 3.15 Partial replicas, "Keeping what
    /// it placed").
    for_heights: bool,
    /// The placed space events whose verdict the last resolution left
    /// pending or held, by author, but those held for a later version
    /// (roster.md, 3.18 Handing out keys while an event waits).
    unjudged_placed: BTreeMap<EventId, DeviceId>,
    /// How long space events of other authors that administered, which
    /// the replica cannot judge yet, may still hold it back
    /// ([`Replica::awaits_judgement`]).
    allowances: crate::unjudged::Allowances,
    /// Whether an event kept the device waiting
    /// ([`Replica::waits_again`]) as the last refresh left it. While one
    /// does, the pending limits leave every event of `waiting` alone: the
    /// event that waits may be the grant that makes the author of another
    /// an administrator.
    spares_waiting: bool,
    /// Of the events in `waiting`, those the replica can tell it never
    /// placed ([`Replica::waits_again`]): worked out at each refresh, and
    /// none from the moment an event joins `waiting` until the next.
    never_placed: BTreeSet<EventId>,
    /// Whether a waiting event, by ID, delivers the key of its own rotation
    /// in a wrap that this device's own key opens, with a content key that
    /// matches the rotation's commitment: read once per event, as neither
    /// the event's bytes nor this device's key change.
    own_wraps: BTreeMap<EventId, bool>,
    /// The rotations whose secrets the replica took that no commit is known
    /// to keep at rest yet: each commit of the space's events keeps them,
    /// until one succeeds (units.md, 3.15 Partial replicas, "Keeping what
    /// it placed").
    keys_unstored: BTreeSet<EventId>,
    /// The events the replica holds pending whose records its store keeps:
    /// those read at load, those taken back from the log, and those a
    /// settle stored while the store's share for pending events had room
    /// ([`keeps_pending_at_rest`](Self::keeps_pending_at_rest)).
    pending_at_rest: BTreeSet<EventId>,
    /// The count and bytes of [`pending_at_rest`](Self::pending_at_rest),
    /// as [`count_pending_at_rest`](Self::count_pending_at_rest) last
    /// worked them out and each event stored since added.
    pending_at_rest_size: (usize, usize),
    /// At a partial replica, the witnesses its store holds as `event`
    /// records in state 6 (at-rest.md), by ID.
    witnesses_at_rest: BTreeSet<EventId>,
    /// Whether to look again for witnesses that nothing the log holds
    /// rests on, which the store no longer keeps: after a load, a
    /// forgetting, a base discarded or pending events dropped.
    witnesses_unrooted_due: bool,
    /// When last looked at: the witnesses a space event names as a
    /// parent, those that nothing the log holds rested on, and the log's
    /// placed and pending counts and revision then. Once the log holds
    /// other events, one may rest on a witness that nothing did.
    witnesses_unrooted: (BTreeSet<EventId>, BTreeSet<EventId>, (usize, usize, u64)),
    /// The `Path`s a partial replica's last resolution asks for, as
    /// `(from, to)`: the orders that pending units wait on.
    paths_wanted: BTreeSet<(EventId, EventId)>,
    /// Units a `Missing` named as carrying the stubs of events the replica
    /// asked for (units.md, "Sync", step 4): each carrier, with the events
    /// it stubs.
    carried: BTreeMap<EventId, BTreeSet<EventId>>,
    /// The carried stubs the last refresh read, with their signers.
    carried_stubs: Vec<(DeviceId, frasil_units::Stub)>,
    /// Snapshot units pending on a parent, with their own stubs, which may
    /// place them provisionally (units.md, "Where stubs come from").
    awaiting_stubs: BTreeMap<EventId, Vec<frasil_events::Stub>>,
    /// The last resolution's verdicts on the units placed on their own
    /// stubs: valid, or refused. A unit not yet decided either way is not
    /// listed.
    provisional_verdicts: BTreeMap<EventId, bool>,
    /// The visible parts of the log's space events, read once each.
    visible_parts: VisibleParts,
    /// What the replica read of each unit.
    unit_reads: UnitReads,
    /// The feature statements found: see
    /// [`Replica::feature_statements`].
    feature_units: std::sync::Mutex<FeatureUnits>,
    /// What other replicas read of this one changed since the device last
    /// asked: its granted facts, keys or grant seeds, or a space event.
    changed_for_others: bool,
    /// Anything of this log changed since the device last asked: an event
    /// placed or a verdict changed.
    changed_log: bool,
    /// Whether an event of the view is held or pending at the last
    /// refresh: it may wait on another log.
    holds_back: bool,
    /// The last resolution, for a refresh after which only content units
    /// were placed.
    appendable: Option<Appendable>,
    /// Whether the administrators the skeleton resolves and those of the
    /// roster differ at the last refresh.
    skeleton_differs: bool,
    /// The administrators in one of the two and not the other, at the last
    /// refresh.
    differs_by: BTreeSet<DeviceId>,
    /// The slots that are in in the merged skeleton, at the last refresh.
    slots_in: BTreeSet<frasil_peers::body::SlotId>,
    /// In the world of a checkpoint whose record uses feature 4, the
    /// devices any administrator slot of that world's skeleton is made for,
    /// in or out, and the slots of its cut that are in and that no entry of
    /// its record names, with their ranks (roster.md, 3.8, "A lowering
    /// without a slot"; 3.15.7, "Repair"). `None` in any other world.
    slots_feature: Option<SlotsFeature>,
    /// What this replica, having forgotten the past before its kept
    /// checkpoint, froze of each unit of that past (`crate::frozen`).
    pub(crate) frozen_content: BTreeMap<EventId, frasil_units::frozen::Frozen>,
    /// The events a device may cite, and their heads, as of the last
    /// refresh: what [`parents`](Replica::parents) reads.
    citable: Option<(BTreeSet<EventId>, BTreeSet<EventId>)>,
    /// The log's placed count and revision the citable events are of.
    citable_at: (usize, u64),
    /// The checkpoint in effect whose past the citable events were made
    /// over as settled, when it was not citable otherwise
    /// ([`Replica::citable_view`]).
    citable_settled: Option<EventId>,
    /// The space events whose body opened, at the last resolution: a space
    /// event void as `BadSignature` and not among them is held.
    opened_space_events: BTreeSet<EventId>,
    /// For tests: the replica cites a space event it holds and refuses, as
    /// a device that takes every final class as accepted in full does. Set
    /// before such an event is placed.
    #[cfg(test)]
    pub(crate) cites_held_refused_space_events: bool,
    /// The walk down from the citable heads that avoids the checkpoints
    /// the device builds on no event of, when there are any, made as the
    /// citable events are: what [`parents`](Replica::parents) reads.
    walked: Option<crate::checkpoints::Walked>,
    /// What the replica keeps of the space's checkpoints, and what its last
    /// judgement said of them (roster.md, 3.15 Checkpoints).
    pub(crate) checkpoints: crate::checkpoints::Held,
}

/// What [`Replica::forget_past`] dropped.
#[derive(Debug, Clone)]
pub(crate) struct Forgotten {
    /// The kept checkpoint.
    pub checkpoint: EventId,
    /// The events dropped.
    pub dropped: Vec<EventId>,
    /// What was frozen of each unit kept of the past, to keep at rest
    /// (`crate::frozen`).
    pub frozen: Vec<(EventId, frasil_units::frozen::Frozen)>,
}

/// A late unit of this device, and what re-submits it (units.md, 3.11,
/// "Re-submission").
#[derive(Debug, Clone)]
pub(crate) struct LateUnitAgain {
    /// Its stream.
    pub stream: StreamId,
    /// The sealed part of the unit that re-submits it.
    pub inner: frasil_units::Inner,
    /// The objects it names.
    pub objects: Vec<Locator>,
}

/// The other logs a replica reads, as the device holds them: persons'
/// lists, and the spaces it holds, which a space may grant.
pub(crate) struct Others<'a> {
    /// Persons' lists, by person ID.
    pub lists: &'a BTreeMap<[u8; 32], crate::lists::PersonList>,
    /// Spaces this device holds, as granting spaces read them.
    pub spaces: &'a BTreeMap<EventId, &'a crate::granted::GrantedView<'a>>,
    /// The grant seeds this device holds of other spaces' rotations, by
    /// space then rotation: what opens a space wrap.
    pub grant_seeds: &'a BTreeMap<EventId, BTreeMap<EventId, [u8; 32]>>,
    /// The keys the device found in every source, by their hash (crypto.md,
    /// "Keys by their hash").
    pub keys: &'a KeyRing,
    /// What the recovery agent's waiting decisions read
    /// (ext-recovery-agent.md, "The waiting period").
    #[cfg(feature = "ext-recovery-agent")]
    pub agents: Option<crate::recovery_agent::Agents<'a>>,
    /// The other replicas the device holds: a restricted space's parent
    /// among them (ext-restricted-spaces.md, "Reading a restricted key
    /// reference").
    #[cfg(feature = "ext-restricted-spaces")]
    pub replicas: &'a BTreeMap<EventId, Replica>,
}

/// The choice of [`Replica::sealing_state`]: `in_world`, the current state
/// of the followed checkpoint's world, whether or not `held` gives its key,
/// so that a device that lacks it refuses to write rather than seal under a
/// state from before the removals of that world; only with no world, the
/// first held of `view`, the view's current state if it is a state of that
/// world, and `own`, the checkpoint's own rotation.
fn following_state(
    in_world: Option<RotationSet>,
    view: Option<RotationSet>,
    own: Option<RotationSet>,
    held: impl Fn(&RotationSet) -> bool,
) -> Option<RotationSet> {
    if in_world.is_some() {
        return in_world;
    }
    [view, own].into_iter().flatten().find(|state| held(state))
}

/// How many refreshes resolved from a kept resolution, for tests.
#[cfg(test)]
pub(crate) static APPENDED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many refreshes resumed the world of the checkpoint in effect, for
/// tests.
#[cfg(test)]
pub(crate) static WORLD_RESUMED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// The space events among `citable`, which a device cites the maximal of
/// (units.md, 3.4 "What a writer does", item 3).
fn space_events(log: &Log, citable: &BTreeSet<EventId>) -> Vec<EventId> {
    log.frame_events()
        .filter(|e| e.kind() == kind::SPACE)
        .map(Event::id)
        .filter(|id| citable.contains(id))
        .collect()
}

/// Whether an event is accepted in full and judged (events.md, 3.4
/// "Accepted in full, and what is cited"): valid, or void with a final
/// class, unless it is a space event the replica holds and refuses
/// ([`held_and_refused`]). `opened` holds the space events whose body
/// opened.
fn accepts(
    log: &Log,
    statuses: &BTreeMap<EventId, Status>,
    opened: &BTreeSet<EventId>,
    id: &EventId,
) -> bool {
    judged(statuses, id) && !held_and_refused(log, statuses, opened, id)
}

/// Whether a space event is held and refused: void as `BadSeal`, or as
/// `BadSignature` with its body not opened. Both classes are final, yet the
/// body did not open, so the event is not accepted in full; the replica
/// holds it and every event after it, and cites neither it nor anything
/// after it (roster.md, 3.9 "Space events a replica cannot open"; events.md,
/// 3.4 "Accepted in full, and what is cited"). A space event whose body
/// opened and whose signature fails is void alone, and is not held.
fn held_and_refused(
    log: &Log,
    statuses: &BTreeMap<EventId, Status>,
    opened: &BTreeSet<EventId>,
    id: &EventId,
) -> bool {
    let Some(Status::Void { class, .. }) = statuses.get(id) else {
        return false;
    };
    let held = if *class == RosterClass::from(ErrorClass::BadSeal) {
        true
    } else if *class == RosterClass::from(ErrorClass::BadSignature) {
        !opened.contains(id)
    } else {
        false
    };
    held && log.event(*id).is_some_and(|e| e.kind() == kind::SPACE)
}

/// Whether an event has a verdict that stands: valid, or void with a final
/// class.
fn judged(statuses: &BTreeMap<EventId, Status>, id: &EventId) -> bool {
    match statuses.get(id) {
        Some(Status::Valid(_)) => true,
        Some(Status::Void { class, .. }) => class.sort() == Sort::Final,
        None => false,
    }
}

/// What an event the log holds gives an event that names it as a parent,
/// as the replica records it when it drops the event (events.md, 3.11
/// Cuts, "A parent the replica dropped"; at-rest.md, the `dropped` table,
/// key 4): the event itself when it is a checkpoint, otherwise the cuts it
/// hands down, none when it hands down nothing. None while that reading
/// waits, as for a space event whose body the replica has not opened: the
/// replica then records nothing for it.
fn gave_on_dropping(
    log: &Log,
    reader: &crate::checkpoints::ReplicaCheckpoints,
    id: EventId,
) -> Option<frasil_events::Cuts> {
    let event = log.event(id)?;
    if frasil_events::cuts::may_be_checkpoint(event) {
        match frasil_events::Checkpoints::is_checkpoint(reader, event) {
            Some(true) => return frasil_events::Cuts::new(&[id]),
            Some(false) => {}
            None => return None,
        }
    }
    let handed = reader.hands_down(log, id).ok()?;
    frasil_events::Cuts::new(&handed)
}

/// A replica's last resolution, kept for a refresh after which only
/// content units were placed (see `Replica::appended_units`).
struct Appendable {
    resolved: frasil_space::Resolved,
    /// [`Log::placed_count`] and [`Log::revision`] when it was made.
    placed: usize,
    revision: u64,
    /// What it read besides the log.
    inputs: Vec<u8>,
    /// Where the system stream carries each list event copy.
    copies: BTreeMap<EventId, EventId>,
    /// With a checkpoint in effect, the world's resolutions beside the
    /// plain one, resumed as units after the checkpoint arrive.
    world: Option<Box<WorldParts>>,
}

/// What a replica keeps of the world of the checkpoint in effect, so that
/// a refresh after which only content units after it were placed resumes
/// the world's resolutions instead of judging the view again (roster.md,
/// 3.15.5). The world is a pure function of the checkpoint, its record
/// and the events after it, so its log grows by appending them.
struct WorldParts {
    /// The checkpoint.
    checkpoint: EventId,
    /// The world's log.
    log: frasil_space::WorldLog,
    /// The world as the judgement with checkpoints resolves it, with the
    /// skeleton after the checkpoint's cut: the events' verdicts.
    judged: frasil_space::Resolved,
    /// The world as the replica's key graph reads it
    /// ([`frasil_space::KeyWorld::resolve`]): roster, keys and units.
    keys: frasil_space::Resolved,
    /// The world's checkpoints whose record the replica cannot read.
    unreadable: Vec<EventId>,
    /// Each author's tip in the checkpoint's record: a unit at or below it
    /// is evidence of a fork, which reaches every event of its author.
    tips: BTreeMap<DeviceId, (u64, EventId)>,
    /// What the judgement with checkpoints read besides the log's events
    /// ([`Replica::checkpoint_inputs`]) when it was made.
    inputs: Vec<u8>,
}

/// The base of a replica that started from a space snapshot (units.md,
/// "Placing against stubs", "A base"): the heads the snapshot was taken at
/// and the stubs it came with. Every event in its past is decided.
#[derive(Debug, Clone, Default)]
pub(crate) struct Base {
    /// List events supplied at the base.
    pub lists: BTreeSet<EventId>,
    /// The heads.
    pub heads: Vec<EventId>,
    /// The stubs, by event ID.
    pub stubs: BTreeMap<EventId, UnitStub>,
}

/// A checkpoint record read prepared independently of judgement.
pub(crate) struct RecordRequest {
    pub id: EventId,
    pub part: frasil_space::CheckpointPart,
    pub binding: frasil_units::record::RecordBinding,
    key: Option<zeroize::Zeroizing<[u8; 32]>>,
    pub handed: bool,
    pub mode: frasil_space::RecordMode,
    pub store_only: bool,
}
impl RecordRequest {
    pub fn key(&self) -> Option<frasil_units::record::RecordKey<'_>> {
        self.key.as_ref().map(|key| {
            if self.handed {
                frasil_units::record::RecordKey::Object(key)
            } else {
                frasil_units::record::RecordKey::Checkpoint(key)
            }
        })
    }
}

/// An object as received: its header and chunks, by index; or, for an
/// object the application holds (at-rest.md, "Held objects"), its header
/// alone, with the chunks sealed again from the plaintext when served.
///
/// The chunks of a log the store keeps stay in the store: the replica
/// notes which it holds, and the device reads them back when it serves or
/// opens the object. A log kept in memory only keeps its chunks here.
#[derive(Debug, Clone, Default)]
pub(crate) struct HeldObject {
    /// The header bytes.
    pub header: Option<Vec<u8>>,
    /// The sealed chunks held in memory, by index.
    pub chunks: BTreeMap<u64, Vec<u8>>,
    /// The indices of the chunks the store holds.
    pub stored: BTreeSet<u64>,
    /// Whether the application holds the plaintext, so that the object
    /// counts as whole with no chunk here.
    pub held: bool,
    /// Whether the object's stored bytes were found to hash to its locator
    /// (units.md, "Reading an object", step 0), or were sealed here, since
    /// a part was last kept: its chunks may then be served a range at a
    /// time.
    pub checked: bool,
}

impl HeldObject {
    /// The object's chunk count, once its header is held.
    fn chunk_count(&self) -> Option<u64> {
        let size = frasil_units::objects::Header::read(self.header.as_ref()?)
            .ok()?
            .size;
        Some(frasil_units::objects::chunk_count(
            size,
            frasil_units::limits::CHUNK_BYTES as u64,
        ))
    }

    /// Whether a chunk is held, in memory or in the store.
    fn has_chunk(&self, index: u64) -> bool {
        self.chunks.contains_key(&index) || self.stored.contains(&index)
    }

    /// How many chunks are held, in memory or in the store.
    fn chunks_held(&self) -> u64 {
        let in_memory = self.chunks.keys().filter(|i| !self.stored.contains(i));
        (self.stored.len() + in_memory.count()) as u64
    }

    /// Whether the header and every chunk are held, or the application
    /// holds the plaintext.
    pub fn is_whole(&self) -> bool {
        (self.held && self.header.is_some())
            || self
                .chunk_count()
                .is_some_and(|count| (0..count).all(|i| self.has_chunk(i)))
    }

    /// Whether the header and every chunk are held in memory, as
    /// [`bytes`](Self::bytes) reads them, without copying them.
    fn in_memory(&self) -> bool {
        self.chunk_count()
            .is_some_and(|count| (0..count).all(|i| self.chunks.contains_key(&i)))
    }

    /// The object's stored bytes, once the header and every chunk are held
    /// in memory; `None` for an object the application holds, or whose
    /// chunks are in the store.
    pub fn bytes(&self) -> Option<Vec<u8>> {
        let header = self.header.as_ref()?;
        let size = frasil_units::objects::Header::read(header).ok()?.size;
        let count =
            frasil_units::objects::chunk_count(size, frasil_units::limits::CHUNK_BYTES as u64);
        if (0..count).any(|i| !self.chunks.contains_key(&i)) {
            return None;
        }
        let mut out = u32::try_from(header.len()).ok()?.to_be_bytes().to_vec();
        out.extend_from_slice(header);
        for i in 0..count {
            out.extend_from_slice(&self.chunks[&i]);
        }
        Some(out)
    }
}

impl core::fmt::Debug for Replica {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Replica")
            .field("space", &self.space)
            .field("events", &self.log.as_ref().map_or(0, Log::len))
            .field("streams", &self.streams.len())
            .finish_non_exhaustive()
    }
}

/// A generation of a replica's keys that open units no replica took
/// before while the process runs (see [`Replica::opening_keys`]).
fn next_opening_generation() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl Replica {
    /// Pauses in this process, until called again with `false`, the check
    /// of each refresh against a resolution from scratch that a debug
    /// build runs in this workspace's tests. Each check resolves the whole
    /// space again, so checking every refresh of a history of a thousand
    /// events resolves it a thousand times: a test pauses the checks while
    /// it builds such a history, and checks the refreshes of what it tests.
    /// It does nothing in a release build. Never for an application.
    #[doc(hidden)]
    pub fn pause_refresh_checks(paused: bool) {
        #[cfg(debug_assertions)]
        REFRESH_CHECKS_PAUSED.store(paused, std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(debug_assertions))]
        let _ = paused;
    }

    /// A replica of a space this device holds nothing of yet.
    pub fn new(space: EventId) -> Self {
        Self {
            space,
            log: None,
            staged: BTreeMap::new(),
            secrets: BTreeMap::new(),
            states: BTreeMap::new(),
            statuses: BTreeMap::new(),
            void_cuts: BTreeMap::new(),
            unresolved: None,
            #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
            administrator_authors: BTreeSet::new(),
            roster: Roster::default(),
            policy: Policy::default(),
            current: None,
            grant_current: None,
            world_grant: None,
            valid: BTreeSet::new(),
            system_stream: None,
            streams: BTreeMap::new(),
            handed: BTreeMap::new(),
            refused_content: BTreeMap::new(),
            copies_read: BTreeMap::new(),
            copies_handed: BTreeMap::new(),
            unreached: BTreeMap::new(),
            contradicted_base: BTreeSet::new(),
            first_sight: BTreeMap::new(),
            verified: BTreeMap::new(),
            forks: frasil_events::ForkPoints::default(),
            bodies: BTreeMap::new(),
            opening_generation: next_opening_generation(),
            opened_bodies: BTreeMap::new(),
            removal_tried: BTreeSet::new(),
            wraps_tried: WrapsTried::new(),
            space_wraps_tried: SpaceWrapsTried::new(),
            was_member: false,
            application: None,
            descriptor: None,
            mark: std::sync::OnceLock::new(),
            fetches_from_peers: false,
            fetch_recorded: false,
            base: None,
            objects: BTreeMap::new(),
            unlocated: BTreeMap::new(),
            forgotten_objects: Vec::new(),
            dropped_pending: Vec::new(),
            chunks_at_rest: true,
            wanted_at_rest: BTreeSet::new(),
            pending_streams: Vec::new(),
            snapshot_to_keep: None,
            adopted_snapshot: None,
            fresh_snapshots: Vec::new(),
            fresh_entries: BTreeMap::new(),
            fresh_offers: BTreeMap::new(),
            next_fresh_offer: 0,
            fresh_to_store: Vec::new(),
            fresh_refused: BTreeSet::new(),
            awaited_snapshot: None,
            wants_snapshot: false,
            snapshot_missing: false,
            slots: crate::skeleton::Slots::default(),
            found_keys: KeyRing::new(),
            awaits_keys: false,
            provisional_snapshot: None,
            snapshot_sender: None,
            base_unchecked: false,
            stood_in: BTreeMap::new(),
            snapshot_streams: BTreeSet::new(),
            base_discarded: false,
            base_voided: BTreeSet::new(),
            stubs_named: BTreeSet::new(),
            stubs_shown: BTreeSet::new(),
            stubs_keyless: BTreeMap::new(),
            entitled_to_past: false,
            base_released: BTreeSet::new(),
            #[cfg(test)]
            full_resolutions: 0,
            #[cfg(test)]
            judged: 0,
            #[cfg(test)]
            reloaded: std::sync::atomic::AtomicUsize::new(0),
            effective: BTreeMap::new(),
            facts: None,
            earlier_facts: None,
            refuses_my_keys: false,
            named_spaces: BTreeSet::new(),
            list_copies: BTreeSet::new(),
            authorship: BTreeMap::new(),
            voiders: BTreeMap::new(),
            uncounted_grants: BTreeSet::new(),
            principals: Vec::new(),
            heals: Vec::new(),
            top_ups: Vec::new(),
            uncounted: Vec::new(),
            top_up_keys: BTreeMap::new(),
            break_frontier: None,
            lacking: None,
            entitled: Vec::new(),
            owed_with_history: frasil_space::keygraph::Unreached::default(),
            owed_before: Vec::new(),
            roster_events: BTreeSet::new(),
            grants_made: BTreeSet::new(),
            openings: BTreeMap::new(),
            bad_compactions: BTreeSet::new(),
            oversized_states: BTreeSet::new(),
            #[cfg(feature = "ext-file-versions")]
            superseding: BTreeMap::new(),
            used_snapshots: BTreeSet::new(),
            refused_inside: BTreeSet::new(),
            me: None,
            bases: BTreeMap::new(),
            checked_snapshots: BTreeMap::new(),
            unchecked_snapshots: BTreeSet::new(),
            stable_snapshots: BTreeSet::new(),
            declared_snapshots: BTreeMap::new(),
            collected: BTreeSet::new(),
            dropped_unstored: false,
            takes_in_forgotten: false,
            settle_reading: None,
            snapshot_candidates: BTreeMap::new(),
            statements: BTreeMap::new(),
            stated_asked: BTreeSet::new(),
            refs_named: BTreeSet::new(),
            valid_named: BTreeSet::new(),
            answers_named: BTreeSet::new(),
            noticed: BTreeMap::new(),
            sealed_to: BTreeMap::new(),
            #[cfg(feature = "ext-invite-links")]
            invites: BTreeMap::new(),
            #[cfg(feature = "ext-invite-links")]
            claim_checks: BTreeMap::new(),
            bootstrap: None,
            #[cfg(feature = "ext-recovery-agent")]
            vouched: BTreeMap::new(),
            #[cfg(feature = "ext-restricted-spaces")]
            restricted: crate::restricted::RestrictedPart::default(),
            #[cfg(feature = "ext-guests")]
            guests: crate::guests::GuestFacts::default(),
            partial: None,
            undecided: Vec::new(),
            heights_wanted: Vec::new(),
            proposal_wanted: false,
            held_valid: BTreeSet::new(),
            provisional_at_rest: BTreeSet::new(),
            unserved: BTreeMap::new(),
            own_last: None,
            witnessed_held: BTreeSet::new(),
            waiting: BTreeMap::new(),
            administered: None,
            administrators: BTreeSet::new(),
            administering: BTreeSet::new(),
            administer_named: BTreeMap::new(),
            unopened: BTreeSet::new(),
            unread_bodies: BTreeSet::new(),
            for_heights: false,
            unjudged_placed: BTreeMap::new(),
            allowances: crate::unjudged::Allowances::default(),
            spares_waiting: false,
            never_placed: BTreeSet::new(),
            own_wraps: BTreeMap::new(),
            keys_unstored: BTreeSet::new(),
            pending_at_rest: BTreeSet::new(),
            pending_at_rest_size: (0, 0),
            witnesses_at_rest: BTreeSet::new(),
            witnesses_unrooted_due: false,
            witnesses_unrooted: (BTreeSet::new(), BTreeSet::new(), (0, 0, 0)),
            paths_wanted: BTreeSet::new(),
            carried: BTreeMap::new(),
            carried_stubs: Vec::new(),
            awaiting_stubs: BTreeMap::new(),
            provisional_verdicts: BTreeMap::new(),
            visible_parts: VisibleParts::default(),
            unit_reads: UnitReads::default(),
            feature_units: std::sync::Mutex::default(),
            changed_for_others: false,
            changed_log: false,
            holds_back: false,
            appendable: None,
            frozen_content: BTreeMap::new(),
            skeleton_differs: false,
            differs_by: BTreeSet::new(),
            slots_in: BTreeSet::new(),
            slots_feature: None,
            citable: None,
            citable_at: (0, 0),
            citable_settled: None,
            opened_space_events: BTreeSet::new(),
            #[cfg(test)]
            cites_held_refused_space_events: false,
            walked: None,
            checkpoints: crate::checkpoints::Held::default(),
        }
    }

    /// What changed for other replicas since the last call: whether what
    /// they read of this one changed, and whether anything of its log did.
    pub(crate) fn take_changes(&mut self) -> (bool, bool) {
        (
            std::mem::take(&mut self.changed_for_others),
            std::mem::take(&mut self.changed_log),
        )
    }

    /// Puts back changes [`Self::take_changes`] took that are not acted on
    /// yet.
    pub(crate) fn keep_changes(&mut self, for_others: bool, log: bool) {
        self.changed_for_others |= for_others;
        self.changed_log |= log;
    }

    /// Whether this replica may read what changed in another space's log:
    /// its view names that log's events in sealed refs, an event of its
    /// view is held or pending, or one of the two is the other's parent.
    pub(crate) fn may_read_log_of(&self, other: &Replica) -> bool {
        #[cfg(feature = "ext-restricted-spaces")]
        {
            let related = |a: &Replica, b: &Replica| {
                a.restricted.parent == Some(b.space) || a.restricted.carve_out_of == Some(b.space)
            };
            if related(self, other) || related(other, self) {
                return true;
            }
        }
        self.holds_back || self.refs_named.iter().any(|(log, _)| *log == other.space)
    }

    /// Takes a `Missing`'s pairs `[ID, unit ID]` (units.md, "Sync", step
    /// 4): the replica asks for each carrier it does not hold, and places
    /// against the stubs it carries once it does.
    pub(crate) fn take_carried(&mut self, pairs: &[(EventId, EventId)]) {
        for (id, carrier) in pairs {
            self.carried.entry(*carrier).or_default().insert(*id);
        }
    }

    /// Adds the stubs the carriers hold (units.md, "Placing against
    /// stubs"): each carrier is placed and valid, so its signer is a
    /// writer. A stub counts for units at once; a space event rests on it,
    /// and a partial replica takes it for a height, only once confirmed, by
    /// two such carriers of two different writers ("Confirming heights").
    /// Returns the events placed.
    fn add_carried_stubs(&mut self) -> Vec<EventId> {
        let sources = std::mem::take(&mut self.carried_stubs);
        let Some(log) = self.log.as_mut() else {
            return Vec::new();
        };
        let mut by_id: BTreeMap<EventId, Vec<(DeviceId, frasil_units::Stub)>> = BTreeMap::new();
        for (signer, stub) in sources {
            by_id.entry(stub.id).or_default().push((signer, stub));
        }
        let mut placed = Vec::new();
        for (id, sources) in by_id {
            if log.contains(id) {
                continue;
            }
            // A base stub stands: the base is decided. Another signer's stub
            // that disagrees with it is reported against the snapshot's
            // sender, and changes nothing (units.md, "A base").
            if let Some(stub) = self.base.as_ref().and_then(|base| base.stubs.get(&id)) {
                if sources
                    .iter()
                    .any(|(_, other)| other.event_stub() != stub.event_stub())
                {
                    self.contradicted_base.insert(id);
                }
                continue;
            }
            let confirmed = frasil_units::decisions::confirm_stub(false, &sources).placed();
            if self.heights_wanted.contains(&id) && !confirmed {
                continue;
            }
            for (_, stub) in &sources {
                placed.extend(log.add_stub_unconfirmed(stub.event_stub()));
            }
            if confirmed {
                placed.extend(log.confirm_stub(id));
            }
        }
        // A carrier is done with once each event it stubs is placed or
        // stubbed, or once it is refused or stays pending: the replica then
        // asks for those events again.
        let statuses = &self.statuses;
        self.carried.retain(|carrier, ids| {
            let refused = statuses
                .get(carrier)
                .and_then(Status::class)
                .is_some_and(|class| class.sort() == Sort::Final);
            !refused
                && !log.is_pending(*carrier)
                && ids
                    .iter()
                    .any(|id| !log.contains(*id) && log.stub(*id).is_none())
        });
        placed
    }

    /// Places each snapshot unit pending on a parent against its own
    /// stubs, provisionally, once they cover what its pending past lacks
    /// (units.md, "Where stubs come from"). Returns the events placed.
    fn place_on_own_stubs(&mut self) -> Vec<EventId> {
        let Some(log) = self.log.as_mut() else {
            return Vec::new();
        };
        let mut placed = Vec::new();
        self.awaiting_stubs.retain(|id, stubs| {
            if !log.is_pending(*id) {
                return false;
            }
            match log.add_provisional_stubs(*id, stubs) {
                Some(more) => {
                    placed.extend(more);
                    false
                }
                None => true,
            }
        });
        placed
    }

    /// Takes the last resolution's verdicts on the units placed on their
    /// own stubs (units.md, "Where stubs come from"): a valid unit's stubs
    /// stay, and a refused one's are taken back with every event placed on
    /// them. Returns whether the log changed.
    fn judge_own_stubs(&mut self) -> bool {
        let verdicts = std::mem::take(&mut self.provisional_verdicts);
        let Some(log) = self.log.as_mut() else {
            return false;
        };
        let sources = log.provisional_sources();
        let mut changed = false;
        for (source, valid) in verdicts {
            if !sources.contains(&source) {
                continue;
            }
            if valid {
                log.accept_provisional(source);
            } else {
                log.retract_provisional(source);
            }
            changed = true;
        }
        changed
    }

    /// The waiting list members this replica vouches for in the space, by
    /// person.
    #[cfg(feature = "ext-recovery-agent")]
    pub(crate) fn vouched(&self) -> &BTreeMap<[u8; 32], BTreeSet<DeviceId>> {
        &self.vouched
    }

    /// Whether a snapshot unit this replica judges valid, outside the past
    /// `before` gives of checkpoint `c` in effect, stands for a unit of that
    /// past that it collected and holds only as a stub (one of its stubs or
    /// a unit its cover ends at), while a checkpoint without that snapshot
    /// unit in its past may still take effect after `c` and make it late
    /// (roster.md, 3.15.6). Forgetting that past would drop the unit, which
    /// the stream reads again once the snapshot unit is late.
    ///
    /// Such a checkpoint is one this replica holds, not void as
    /// `BadCheckpoint` and neither before nor after the snapshot unit; or
    /// one it has not received, which only a device that administers in
    /// `c`'s world can sign: one at `administer` in `c`'s record, or one an
    /// event after `c` without the snapshot unit in its past grants
    /// `administer` or changes to it, whatever that event's verdict here,
    /// so that a removal, a lowering or a list revocation since does not
    /// count. No event of such a device rules it out: a device restored
    /// from a backup signs on a second branch of its chain, which nothing
    /// this replica holds shows. This device is ruled out by itself. A
    /// space event after `c` without the snapshot unit in its past that the
    /// replica could not open rules nothing out: it may be such a grant, or
    /// such a checkpoint. The wait ends once a checkpoint with the snapshot
    /// unit in its past takes effect.
    fn collected_past_under_a_valid_snapshot(
        &self,
        log: &Log,
        before: &impl Fn(EventId) -> bool,
        c: EventId,
        record: &frasil_space::Record,
    ) -> bool {
        let collected: BTreeSet<EventId> = self
            .collected_stubs()
            .into_iter()
            .filter(|id| before(*id))
            .collect();
        if collected.is_empty() {
            return false;
        }
        let me = self.me.as_ref();
        let after_c = |id: EventId| id != c && log.precedes(c, id);
        let in_record: BTreeSet<DeviceId> = record
            .members
            .iter()
            .filter(|entry| {
                entry.member.kind == MemberType::Device && entry.level == Level::Administer
            })
            .map(|entry| DeviceId(entry.member.id))
            .collect();
        let has = |snapshot: EventId, id: EventId| id == snapshot || log.precedes(snapshot, id);
        // Whether a checkpoint without `snapshot` in its past may still take
        // effect after `c`.
        let may_make_late = |snapshot: EventId| {
            let concurrent = |id: EventId| !has(snapshot, id) && !log.precedes(id, snapshot);
            let held = self
                .checkpoints
                .facts
                .parts
                .keys()
                .any(|&p| !self.checkpoints.facts.bad.contains(&p) && concurrent(p));
            let unopened = self
                .unopened
                .iter()
                .any(|&id| after_c(id) && !has(snapshot, id));
            let named = self
                .administer_named
                .iter()
                .filter(|(id, _)| after_c(**id) && !has(snapshot, **id))
                .flat_map(|(_, devices)| devices);
            let other = in_record
                .iter()
                .chain(named)
                .any(|device| me != Some(device));
            held || unopened || other
        };
        log.events().any(|event| {
            let id = event.id();
            event.kind() == kind::UNIT
                && !before(id)
                && self.statuses.get(&id).is_some_and(Status::is_valid)
                && self.unit_reads.unit(event).is_ok_and(|unit| {
                    unit.body.compacts.as_ref().is_some_and(|compacts| {
                        compacts
                            .stubs
                            .iter()
                            .map(|stub| stub.id)
                            .chain(compacts.covers.iter().map(|cover| cover.unit))
                            .any(|stood| collected.contains(&stood))
                    })
                })
                && may_make_late(id)
        })
    }

    /// The events the log holds as stubs that the base does not give: those
    /// this replica, or the member whose stubs it placed on, collected.
    fn collected_stubs(&self) -> BTreeSet<EventId> {
        let Some(log) = self.log.as_ref() else {
            return BTreeSet::new();
        };
        log.stubs()
            .map(|stub| stub.id)
            .filter(|id| {
                !log.contains(*id)
                    && !self
                        .base
                        .as_ref()
                        .is_some_and(|base| base.stubs.contains_key(id))
            })
            .collect()
    }

    /// The events the log holds only as stubs that the base gave: those
    /// before the base it started from, a space snapshot's (units.md, 3.9,
    /// "A base").
    fn based_stubs_held(&self) -> BTreeSet<EventId> {
        let (Some(log), Some(base)) = (self.log.as_ref(), self.base.as_ref()) else {
            return BTreeSet::new();
        };
        log.stubs()
            .map(|stub| stub.id)
            .filter(|id| !log.contains(*id) && base.stubs.contains_key(id))
            .collect()
    }

    /// The stubs of this replica's base that the next checkpoint's record
    /// reads: parents of events after the last checkpoint in effect, or of
    /// any event with none in effect, that the log holds only as stubs its
    /// base gave, and that are not known to precede that checkpoint. A
    /// replica that holds those units counts them in the record's tips and
    /// heights, and this one cannot, so it does not propose (roster.md,
    /// 3.15.7, "Proposing"). It does not ask for them: its base stops it
    /// there (units.md, 3.9, "A base").
    fn based_after_checkpoint(&self) -> BTreeSet<EventId> {
        let based = self.based_stubs_held();
        let Some(log) = self.log.as_ref() else {
            return BTreeSet::new();
        };
        if based.is_empty() {
            return BTreeSet::new();
        }
        let last = self.checkpoints.facts.last();
        let after_last = |parent: &EventId| {
            last.is_none_or(|last| {
                log.stub(*parent).is_none_or(|stub| {
                    frasil_events::cuts::stub_follows(log, &stub.cuts, last) != Ok(false)
                })
            })
        };
        let mut lacked = BTreeSet::new();
        for event in log.events() {
            if last.is_some_and(|last| log.follows(event.id(), last) != Ok(true)) {
                continue;
            }
            lacked.extend(
                event
                    .parents()
                    .iter()
                    .filter(|parent| based.contains(parent) && after_last(parent)),
            );
        }
        lacked
    }

    /// The parents of events after the last checkpoint in effect, or of
    /// any event with none in effect, that this replica collected: neither
    /// held, nor dropped, nor a stub of its base. The heights there, and so
    /// the seniorities and tips of the next record, would count from what
    /// it lacks (roster.md, 3.15.7, "Proposing").
    fn collected_after_checkpoint(&self) -> BTreeSet<EventId> {
        let Some(log) = self.log.as_ref() else {
            return BTreeSet::new();
        };
        let last = self.checkpoints.facts.last();
        let based = |id: &EventId| {
            self.base
                .as_ref()
                .is_some_and(|base| base.stubs.contains_key(id))
        };
        let mut lacked = BTreeSet::new();
        for event in log.events() {
            let parents: Vec<EventId> = event
                .parents()
                .iter()
                .copied()
                .filter(|parent| {
                    !log.contains(*parent) && !log.is_dropped(*parent) && !based(parent)
                })
                .collect();
            if !parents.is_empty()
                && last.is_none_or(|last| log.follows(event.id(), last) == Ok(true))
            {
                lacked.extend(parents);
            }
        }
        lacked
    }

    /// The events a snapshot unit this replica holds void, and judged valid
    /// here before ([`Replica::held_valid`]), stands for that it does not
    /// hold: its parents and stubs held only as stubs, and the units its
    /// cover ends at, as long as they are not dropped, not stubs of its
    /// base, and not covered by the valid snapshot whose state the unit's
    /// stream uses. What those rest on that it lacks is then asked for as a
    /// missing parent. While that unit was valid here the replica collected
    /// them, or placed on the stubs of a member that did; once it is void,
    /// as when a checkpoint that took effect since makes it late, its state
    /// no longer stands for them, and the stream reads them from the units
    /// again (units.md, 3.7 Collecting, "A snapshot that turns void"). A
    /// snapshot unit it never judged valid stood for nothing here, whoever
    /// signed it.
    fn stood_for_by_void_snapshots(&self) -> BTreeSet<EventId> {
        self.stood_for_by_void_snapshots_of(None)
    }

    /// Whether the replica fetches an event a void snapshot unit of the
    /// stream stood for ([`Self::stood_for_by_void_snapshots`]) that some
    /// other device that reaches the space may still serve: one that has
    /// not answered `Missing` for it since the replica loaded. Until it
    /// holds them, the stream reads without them, and a compaction would
    /// sign a state whose cover holds them, which it lacks (units.md, 3.5
    /// Compacting). Once every other such device lacks them too, no member
    /// can serve them, and it compacts.
    pub(crate) fn lacks_stood_for(&self, stream: &StreamId, me: &DeviceId) -> bool {
        let lacked = self.lacked_of_cover(stream);
        !lacked.is_empty() && self.some_other_may_serve(&lacked, me)
    }

    /// The units of a stream that its void snapshot units stood for
    /// ([`Self::stood_for_by_void_snapshots`]) and the replica lacks: the
    /// units their covers end at and those their stubs stand for. A
    /// snapshot unit this device signs over them has them in its cover and
    /// not in its state, and lists them in `excluded` (units.md, 3.5
    /// Compacting, item 2). A parent of such a unit that is a unit of its
    /// cover is among its stubs (item 3); any other is no unit of the
    /// cover.
    pub(crate) fn lacked_of_cover(&self, stream: &StreamId) -> BTreeSet<EventId> {
        let Some(log) = self.log.as_ref() else {
            return BTreeSet::new();
        };
        self.stood_for_by_void_units(Some(stream), false)
            .into_iter()
            .filter(|stood| !log.contains(*stood) && !log.is_pending(*stood))
            .collect()
    }

    fn stood_for_by_void_snapshots_of(&self, only: Option<&StreamId>) -> BTreeSet<EventId> {
        let Some(log) = self.log.as_ref() else {
            return BTreeSet::new();
        };
        self.stood_for_by_void_units(only, true)
            .into_iter()
            .filter(|stood| !log.contains(*stood) && !log.is_pending(*stood))
            .collect()
    }

    /// The units each stream's valid snapshot units signed by this device
    /// list in `excluded`: it compacted the stream without them. Where it
    /// lacked one that a void snapshot unit stood for, every other device
    /// that reaches the space had answered `Missing` for it, and the
    /// stream reads without it for good (units.md, 3.7 Collecting, "A
    /// snapshot that turns void").
    fn compacted_without(&self) -> BTreeSet<(StreamId, EventId)> {
        let (Some(log), Some(me)) = (self.log.as_ref(), self.me.as_ref()) else {
            return BTreeSet::new();
        };
        self.declared_snapshots
            .iter()
            .filter(|(id, _)| {
                self.statuses.get(id).is_some_and(Status::is_valid)
                    && !self.refused_inside.contains(id)
                    && log.event(**id).is_some_and(|event| event.author() == me)
            })
            .flat_map(|(_, (stream, _, excluded, _))| {
                excluded.iter().map(move |unit| (*stream, *unit))
            })
            .collect()
    }

    /// Whether a unit a void snapshot unit stood for
    /// ([`Self::stood_for_by_void_snapshots`]) is held and judged late. A
    /// unit fetched again is judged from what the replica holds: when the
    /// path from the record's tips down to it runs through a unit it
    /// collected above it, which it holds only as a stub, it is judged
    /// late until that unit is held again (units.md, 3.7 Collecting, "A
    /// snapshot that turns void"). No other verdict rests on that path.
    fn stood_for_judged_late(&self) -> bool {
        let Some(log) = self.log.as_ref() else {
            return false;
        };
        let late = frasil_space::RosterClass::from(frasil_space::SpaceClass::Late);
        self.stood_for_by_void_units(None, true)
            .into_iter()
            .any(|stood| {
                log.contains(stood)
                    && self
                        .statuses
                        .get(&stood)
                        .is_some_and(|status| status.class() == Some(late))
            })
    }

    /// Whether the replica holds an event it judges late by a checkpoint
    /// whose record places it in that checkpoint's past by its author's tip
    /// and fork point ([`frasil_space::checkpoint_record::Record::places`]).
    /// The path from the record's tips down to it then runs through an
    /// event the replica no longer holds, one it collected above it, as
    /// where it fetched the event back as a missing parent: it is judged
    /// late only until the replica holds that event again (units.md, 3.7
    /// Collecting, "A checkpoint's past").
    fn judged_late_in_a_records_past(&self) -> bool {
        let Some(log) = self.log.as_ref() else {
            return false;
        };
        self.statuses
            .iter()
            .any(|(id, status)| self.late_through_what_is_gone(log, id, status))
    }

    /// Whether `status` judges the event `id` late by a checkpoint whose
    /// record places it in that checkpoint's past
    /// ([`Self::judged_late_in_a_records_past`]). An event on another
    /// branch of its author's chain is late for good, and one of a past
    /// the replica forgot keeps the verdict frozen with it, which the view
    /// left does not show (roster.md, 3.15.6): neither counts.
    fn late_through_what_is_gone(&self, log: &Log, id: &EventId, status: &Status) -> bool {
        let late = frasil_space::RosterClass::from(frasil_space::SpaceClass::Late);
        match status {
            Status::Void {
                class,
                by: Some(by),
            } if *class == late => {
                !self.in_forgotten_past(log, id)
                    && self.checkpoints.records.get(by).is_some_and(|record| {
                        log.event(*id).is_some_and(|event| {
                            record.places(event.author(), event.seq())
                                && !self.on_another_branch(log, record, by, event)
                        })
                    })
            }
            _ => false,
        }
    }

    /// Whether a unit that reaches this replica, which does not hold it, is
    /// of the past of the checkpoint it keeps (roster.md, 3.15.6, "What a
    /// replica forgot"): it collected the unit, before or after it forgot
    /// that past. A replica that only started from a checkpoint forgot
    /// nothing, and takes in what it is served. Read from what the
    /// replica keeps and the unit's envelope: it dropped the unit as it
    /// forgot, or took it for one of that past already; or the unit is
    /// placed in that past by the kept checkpoint's record
    /// ([`Self::placed_in_forgotten_past`]). A unit the replica asks for to
    /// judge a rival of the kept checkpoint is taken in as any event.
    fn of_the_forgotten_past(&self, event: &Event) -> bool {
        let Some(log) = self.log.as_ref() else {
            return false;
        };
        let id = event.id();
        if log.contains(id) || log.is_pending(id) || log.witnessed(id).is_some() {
            return false;
        }
        if !self.decides_forgotten_units(event) {
            return false;
        }
        // One it dropped: its `dropped` record says so whether or not the
        // kept checkpoint is placed yet.
        if log.is_dropped(id)
            && matches!(
                self.checkpoints.dropped_origins.get(&id),
                Some(frasil_store::tables::DroppedOrigin::Held { .. })
            )
        {
            return true;
        }
        self.placed_in_forgotten_past(event)
    }

    /// Whether this replica decides a unit of the past it forgot that it
    /// no longer holds, rather than take it in (roster.md, 3.15.6, "What a
    /// replica forgot"): it forgot some past and keeps a checkpoint, holds
    /// no rival of it, and does not ask for the unit to judge a rival or a
    /// checkpoint held for its past.
    fn decides_forgotten_units(&self, event: &Event) -> bool {
        if self.takes_in_forgotten || event.kind() != kind::UNIT || !self.forgot_some() {
            return false;
        }
        if self.log.is_none() || self.kept_checkpoint_id().is_none() {
            return false;
        }
        let facts = &self.checkpoints.facts;
        let id = event.id();
        facts.rivals.is_empty()
            && !facts.rival_wanted.contains(&id)
            && !facts.past_wanted.contains(&id)
    }

    /// The checkpoint this replica keeps, placed or not yet.
    pub(crate) fn kept_checkpoint_id(&self) -> Option<EventId> {
        self.checkpoints
            .kept
            .as_ref()
            .map(|kept| kept.checkpoint)
            .or(self.checkpoints.kept_id)
    }

    /// Whether the record of the checkpoint this replica keeps places a
    /// unit in that checkpoint's past, and the replica does not see it on
    /// another branch of its author's chain (roster.md, 3.15.6, "What a
    /// replica forgot"): every checkpoint the unit's cuts declare is one
    /// the kept checkpoint's cuts reach, so that it does not follow the
    /// kept checkpoint, and the record places its author at its `seq`. The
    /// record's tip for the author at that `seq` is no other event, the
    /// replica holds no other event of that author at that `seq` nor a stub
    /// of one, and the author's next event of that past, where the replica
    /// holds it, names the unit as `prev`.
    fn placed_in_forgotten_past(&self, event: &Event) -> bool {
        let (Some(log), Some(c)) = (self.log.as_ref(), self.kept_checkpoint_id()) else {
            return false;
        };
        let id = event.id();
        let Some(record) = self.checkpoints.records.get(&c) else {
            return false;
        };
        // The record first: a unit above its author's tip there, as one
        // written without the checkpoint is, is settled by two lookups, and
        // the log is searched only for one the record places.
        let (author, seq) = (event.author(), event.seq());
        if !record.places(author, seq) {
            return false;
        }
        let Ok(reached) = log.cuts_reach(c) else {
            return false;
        };
        if !event.cuts().iter().all(|cut| reached.contains(cut)) {
            return false;
        }
        let other_branch = record
            .tips
            .get(author)
            .is_some_and(|&(tip, at)| tip == seq && at != id)
            || log.other_at(author, seq, id)
            || log.chain_at(author, seq.saturating_add(1)).any(|next| {
                log.follows(next, c) != Ok(true)
                    && log.event(next).is_some_and(|next| next.prev() != Some(id))
            });
        !other_branch
    }

    /// Drops each unit of the past of the checkpoint it keeps that it holds
    /// without what forgetting froze of it and judges late: one it no
    /// longer held after it forgot that past and took in again, either as a
    /// client without the rule of roster.md, 3.15.6, "What a replica
    /// forgot", does, or while the record of that checkpoint could not
    /// place it, as while the checkpoint waits for an event. The device
    /// calls it as it opens and after each intake. Such a unit is decided
    /// as one that reaches the replica now is: kept as a dropped event, at
    /// the height it was placed at when an event the log holds or waits on
    /// rests on it, so that what rests on it keeps its height. The checked
    /// snapshot units are taken up again, since the replica may now hold
    /// part of their covers only. Returns the units dropped: the device
    /// deletes their `event` records and writes their `dropped` records
    /// (at-rest.md, 3.4 "Forgetting before a checkpoint").
    pub(crate) fn drop_copies_of_the_forgotten_past(&mut self) -> Vec<EventId> {
        if self.takes_in_forgotten || !self.forgot_some() {
            return Vec::new();
        }
        let Some(log) = self.log.as_ref() else {
            return Vec::new();
        };
        let late = frasil_space::RosterClass::from(frasil_space::SpaceClass::Late);
        let copies: Vec<(EventId, Option<u64>)> = log
            .events()
            .filter(|event| {
                let id = event.id();
                !self.frozen_content.contains_key(&id)
                    && !self.checkpoints.frozen.contains_key(&id)
                    && self
                        .statuses
                        .get(&id)
                        .is_some_and(|status| status.class() == Some(late))
                    && self.decides_forgotten_units(event)
                    && self.placed_in_forgotten_past(event)
            })
            .map(|event| {
                let id = event.id();
                let rests = log
                    .events()
                    .chain(log.pending())
                    .any(|other| other.parents().contains(&id));
                (id, log.height(id).filter(|_| rests).map(|h| h.max(1)))
            })
            .collect();
        if copies.is_empty() {
            return Vec::new();
        }
        // What each gives an event that names it, read while it is held
        // (events.md, 3.11 Cuts, "A parent the replica dropped").
        let reader = self.checkpoint_reader();
        let gave: BTreeMap<EventId, frasil_events::Cuts> = copies
            .iter()
            .filter_map(|(id, _)| gave_on_dropping(log, &reader, *id).map(|gave| (*id, gave)))
            .collect_map();
        let Some(log) = self.log.as_mut() else {
            return Vec::new();
        };
        for (id, height) in &copies {
            log.drop_placed(*id, *height);
            if let Some(read) = gave.get(id) {
                log.record_dropped_gave(*id, *read);
            }
            self.checkpoints.dropped_origins.insert(
                *id,
                frasil_store::tables::DroppedOrigin::Held {
                    kind: kind::UNIT,
                    height: *height,
                    gave: gave.get(id).copied(),
                },
            );
        }
        for (id, _) in &copies {
            self.statuses.remove(id);
            self.valid.remove(id);
            self.verified.remove(id);
            self.first_sight.remove(id);
            self.opened_bodies.remove(id);
            self.checkpoints.recorded.remove(id);
        }
        let checked: Vec<(EventId, SnapshotCandidate)> =
            std::mem::take(&mut self.checked_snapshots)
                .into_iter()
                .collect();
        self.snapshot_candidates.extend(checked);
        self.appendable = None;
        self.citable = None;
        self.walked = None;
        self.changed_log = true;
        self.changed_for_others = true;
        copies.into_iter().map(|(id, _)| id).collect()
    }

    /// Makes this replica take in a unit of a past it forgot that reaches
    /// it again, and collect units of that past by a snapshot unit after
    /// its kept checkpoint, as a client without those rules does
    /// ([`crate::Engine::take_in_forgotten_units`]).
    pub(crate) fn set_takes_in_forgotten(&mut self, on: bool) {
        self.takes_in_forgotten = on;
    }

    /// Whether this replica collects units of a past it forgot by a
    /// snapshot unit after its kept checkpoint
    /// ([`Self::set_takes_in_forgotten`]).
    pub(crate) fn takes_in_forgotten(&self) -> bool {
        self.takes_in_forgotten
    }

    /// Whether the replica counted a unit as dropped since the last call
    /// ([`Self::of_the_forgotten_past`]): the device writes its `dropped`
    /// record (at-rest.md, the `dropped` table).
    pub(crate) fn take_dropped_unstored(&mut self) -> bool {
        std::mem::take(&mut self.dropped_unstored)
    }

    /// Whether an event is of the past of the checkpoint this replica
    /// keeps, having forgotten that past (roster.md, 3.15.6): one that
    /// checkpoint's record places by its author and `seq`. An event that
    /// neither follows that checkpoint nor is placed by its record is
    /// late, not forgotten, whether or not the replica keeps its verdict.
    fn in_forgotten_past(&self, log: &Log, id: &EventId) -> bool {
        let Some(kept) = self
            .checkpoints
            .kept
            .as_ref()
            .map(|kept| kept.checkpoint)
            .or(self.checkpoints.kept_id)
        else {
            return false;
        };
        log.follows(*id, kept) != Ok(true)
            && self.checkpoints.records.get(&kept).is_some_and(|record| {
                log.event(*id)
                    .is_some_and(|event| record.places(event.author(), event.seq()))
            })
    }

    /// Whether an event a checkpoint's record places by its author and
    /// `seq` is seen to be on another branch of its author's chain than the
    /// one in that checkpoint's past, so that no event collected above it
    /// leads to it (events.md, "Chains and evidence of a fork"): the
    /// record's tip for its author is another event at that `seq`; or the
    /// replica holds another event of its author at that `seq` that does
    /// not follow that checkpoint and that it does not judge late by it.
    /// Below an author's fork point a checkpoint's past holds one event of
    /// that author at each `seq`.
    fn on_another_branch(
        &self,
        log: &Log,
        record: &frasil_space::checkpoint_record::Record,
        checkpoint: &EventId,
        event: &Event,
    ) -> bool {
        let (author, seq, id) = (event.author(), event.seq(), event.id());
        if record
            .tips
            .get(author)
            .is_some_and(|&(tip, at)| tip == seq && at != id)
        {
            return true;
        }
        let late = frasil_space::RosterClass::from(frasil_space::SpaceClass::Late);
        log.events().any(|other| {
            other.author() == author
                && other.seq() == seq
                && other.id() != id
                && log.follows(other.id(), *checkpoint) != Ok(true)
                && !matches!(
                    self.statuses.get(&other.id()),
                    Some(Status::Void { class, by: Some(by) })
                        if *class == late && by == checkpoint
                )
        })
    }

    /// What the void snapshot units this replica judged valid before stand
    /// for, held or not, less what is dropped, a stub of the base, covered
    /// by the snapshot in use, or left out of a snapshot this device
    /// signed since ([`Self::compacted_without`]); with `parents`, their
    /// parents too. A stub counts only where it is a unit of the cover
    /// (units.md, 3.5 Compacting, item 3): its writer has a pair that
    /// reaches its `seq`, and the replica holds no other event of that
    /// writer at that `seq`, unless the writer forked.
    fn stood_for_by_void_units(&self, only: Option<&StreamId>, parents: bool) -> BTreeSet<EventId> {
        let Some(log) = self.log.as_ref() else {
            return BTreeSet::new();
        };
        let without = self.compacted_without();
        let mut wanted = BTreeSet::new();
        let mut covered: BTreeMap<StreamId, BTreeSet<[u8; 32]>> = BTreeMap::new();
        for id in &self.held_valid {
            // Void now, or valid with a refused unit in its state.
            if self.statuses.get(id).is_none_or(Status::is_valid)
                && !self.refused_inside.contains(id)
            {
                continue;
            }
            let Some(event) = log.event(*id).filter(|event| event.kind() == kind::UNIT) else {
                continue;
            };
            let Ok(unit) = self.unit_reads.unit(event) else {
                continue;
            };
            let Some(compacts) = unit.body.compacts.as_ref() else {
                continue;
            };
            let stream = unit.body.stream;
            if only.is_some_and(|only| *only != stream) {
                continue;
            }
            let covered = covered.entry(stream).or_insert_with(|| {
                match (self.bases.get(&stream), self.streams.get(&stream)) {
                    (Some(base), Some(runtime))
                        if self.statuses.get(base).is_some_and(Status::is_valid) =>
                    {
                        runtime.base_cover()
                    }
                    _ => BTreeSet::new(),
                }
            });
            let of_cover = |stub: &&frasil_units::Stub| {
                crate::compaction::reaches(log, compacts, &stub.author, stub.seq) != Some(false)
                    && (self.forked(&stub.author)
                        || !log.events().any(|held| {
                            held.author() == &stub.author
                                && held.seq() == stub.seq
                                && held.id() != stub.id
                        }))
            };
            wanted.extend(
                event
                    .parents()
                    .iter()
                    .copied()
                    .filter(|_| parents)
                    .chain(compacts.stubs.iter().filter(of_cover).map(|stub| stub.id))
                    .chain(compacts.covers.iter().map(|cover| cover.unit))
                    .filter(|stood| {
                        !covered.contains(&stood.0)
                            && !without.contains(&(stream, *stood))
                            && !log.is_dropped(*stood)
                            && !self
                                .base
                                .as_ref()
                                .is_some_and(|base| base.stubs.contains_key(stood))
                    }),
            );
        }
        wanted
    }

    /// Whether this unit's `event` record is written with flag `0x02`: a
    /// snapshot unit this replica judged valid here and judges void now,
    /// so that it still counts as one once the device opens again
    /// (units.md, 3.7 Collecting, "A snapshot that turns void";
    /// at-rest.md, the `event` table).
    pub(crate) fn void_after_valid(&self, id: &EventId) -> bool {
        self.held_valid.contains(id)
            && self
                .statuses
                .get(id)
                .is_some_and(|status| !status.is_valid())
            && self
                .log
                .as_ref()
                .and_then(|log| log.event(*id))
                .filter(|event| event.kind() == kind::UNIT)
                .and_then(|event| self.unit_reads.unit(event).ok())
                .is_some_and(|unit| unit.body.compacts.is_some())
    }

    /// Notes the snapshot units this replica holds valid once a settle
    /// judged them ([`Self::held_valid`]): what a refresh found in a pass
    /// that had not read every record it needed counts only once the
    /// settle's last pass finds it too.
    pub(crate) fn note_valid_snapshots(&mut self) {
        let valid: Vec<EventId> = self
            .declared_snapshots
            .keys()
            .filter(|id| self.statuses.get(id).is_some_and(Status::is_valid))
            .copied()
            .collect();
        self.held_valid.extend(valid);
    }

    /// A unit whose `event` record the device opened valid, or void with
    /// flag `0x02` ([`Self::void_after_valid`]): judged valid here before.
    pub(crate) fn note_held_valid(&mut self, id: EventId) {
        self.held_valid.insert(id);
    }

    /// A space event whose `event` record the device opened valid with
    /// flag `0x02` ([`Self::provisional_at_rest`]).
    pub(crate) fn note_provisional_at_rest(&mut self, id: EventId) {
        self.provisional_at_rest.insert(id);
    }

    /// Takes the space events opened valid with flag `0x02` whose verdict
    /// `judged` says this replica reached now, for the settle to write
    /// again; the others wait for a later settle.
    pub(crate) fn take_judged_at_rest(
        &mut self,
        judged: impl Fn(&Self, &EventId) -> bool,
    ) -> Vec<EventId> {
        let ready: Vec<EventId> = self
            .provisional_at_rest
            .iter()
            .filter(|id| self.statuses.get(id).is_some_and(Status::is_valid) && judged(self, id))
            .copied()
            .collect();
        for id in &ready {
            self.provisional_at_rest.remove(id);
        }
        ready
    }

    /// The events this replica fetches again because it collected them:
    /// those after the last checkpoint once it was to propose
    /// ([`Self::want_for_proposal`]), those a void snapshot unit stood for
    /// ([`Self::stood_for_by_void_snapshots`]), and while it lacks one of
    /// those or holds one it judges late, or holds an event a checkpoint's
    /// record places in its past that it judges late by that checkpoint
    /// ([`Self::judged_late_in_a_records_past`]), every event it collected
    /// and holds only as a stub; and this device's own last event while it
    /// lacks it ([`Self::own_last_lacking`]). Nothing it holds, if only
    /// pending, is among them. A side that answered `Missing` for one is
    /// not asked for it again until the device opens again
    /// ([`Self::note_unserved`]).
    fn fetched_again(&self) -> BTreeSet<EventId> {
        let mut again = self.fetched_again_for_void();
        // This device's own last event, which its next event names as
        // `prev`, if it collected it before it kept it (units.md, 3.7
        // Collecting, "A device's own last event").
        again.extend(self.own_last_lacking());
        // What it collected since the last checkpoint, once it was to
        // propose the next, down to what those rest on as they arrive
        // (roster.md, 3.15.7, "Proposing").
        if self.proposal_wanted {
            again.extend(self.collected_after_checkpoint());
        }
        // What it holds again, if only pending, it does not ask for again.
        if let Some(log) = self.log.as_ref() {
            again.retain(|id| !log.is_pending(*id));
        }
        again
    }

    /// Notes this device's own last event in the space as its head names
    /// it, `author`'s at `seq`, as the device loads the space: the `prev`
    /// of the next event it signs there.
    pub(crate) fn note_own_last(&mut self, author: DeviceId, seq: u64, id: EventId) {
        self.own_last = Some((author, seq, id));
    }

    /// The author of this device's own events in the space, if it had
    /// signed any there as it loaded the space.
    pub(crate) fn own_author(&self) -> Option<DeviceId> {
        self.own_last.map(|(author, _, _)| author)
    }

    /// This device's own last event in the space, which the next event it
    /// signs names as `prev`, while the replica holds it neither placed,
    /// pending nor witnessed, keeps no stub for it and has not dropped it,
    /// and holds no later event of that author: a device that collected
    /// it before it kept it (units.md, 3.7 Collecting, "A device's own
    /// last event"). It can neither place that next event nor read the
    /// cuts it declares without it.
    pub(crate) fn own_last_lacking(&self) -> Option<EventId> {
        let (author, seq, id) = self.own_last?;
        let log = self.log.as_ref()?;
        let lacking = self.lacks(id);
        let later = log
            .latest(&author)
            .and_then(|latest| log.event(latest))
            .is_some_and(|latest| latest.seq() >= seq);
        (lacking && !later).then_some(id)
    }

    /// Whether the replica fetches again events it collected
    /// ([`Self::fetched_again`]). No `Heads` brings them: the other side's
    /// heads may all be held already, so a session asks for them by ID as
    /// the other side's `Heads` arrive (units.md, 3.7 Collecting, "A
    /// snapshot that turns void").
    pub(crate) fn fetches_again(&self) -> bool {
        !self.fetched_again().is_empty()
    }

    /// What it collected under a snapshot unit that no longer stands for
    /// it, and while it lacks any such event or holds one it judges late,
    /// or holds an event judged late in a checkpoint record's past
    /// ([`Self::judged_late_in_a_records_past`]), every event it collected:
    /// a path from what it holds down to that event may run through them,
    /// and that event is judged by its place there (units.md, 3.7
    /// Collecting, "A checkpoint's past" and "A snapshot that turns
    /// void").
    fn fetched_again_for_void(&self) -> BTreeSet<EventId> {
        let Some(log) = self.log.as_ref() else {
            return BTreeSet::new();
        };
        let mut again = BTreeSet::new();
        let void = self.stood_for_by_void_snapshots();
        if !void.is_empty() || self.stood_for_judged_late() || self.judged_late_in_a_records_past()
        {
            again.extend(void);
            again.extend(
                self.collected_stubs()
                    .into_iter()
                    .filter(|id| !log.is_dropped(*id) && !log.is_pending(*id)),
            );
        }
        again
    }

    /// Whether the replica fetches again what it collected under a
    /// snapshot unit that turned void ([`Self::fetched_again_for_void`])
    /// that some other device that reaches the space has not answered
    /// `Missing` for since it loaded: forgetting would freeze verdicts
    /// judged without it (roster.md, 3.15.6; units.md, 3.7 Collecting, "A
    /// snapshot that turns void").
    pub(crate) fn fetches_again_for_void(&self, me: &DeviceId) -> bool {
        let again = self.fetched_again_for_void();
        !again.is_empty() && self.some_other_may_serve(&again, me)
    }

    /// Whether some other device that reaches the space has not answered
    /// `Missing` for one of `ids` since the replica loaded.
    fn some_other_may_serve(&self, ids: &BTreeSet<EventId>, me: &DeviceId) -> bool {
        let others: Vec<[u8; 32]> = self
            .devices()
            .into_iter()
            .map(|(device, _)| device.0)
            .filter(|device| *device != me.0)
            .collect();
        ids.iter().any(|id| {
            others.iter().any(|other| {
                !self
                    .unserved
                    .get(other)
                    .is_some_and(|unserved| unserved.contains(id))
            })
        })
    }

    /// A member or peer, by its ID, answered `Missing` for these events:
    /// those of them this replica fetches again only because it collected
    /// them ([`Self::fetched_again`]), and does not wait for as missing
    /// parents, are not asked of that side again until the device opens
    /// again (units.md, 3.7 Collecting, "A snapshot that turns void"); nor
    /// are those it asks for behind stubs of its base ([`Self::stubs_asked`];
    /// units.md, 3.9 "A base", "Named elsewhere").
    pub(crate) fn note_unserved(&mut self, side: [u8; 32], ids: &[EventId]) {
        let asked: BTreeSet<EventId> = self.stubs_asked().into_iter().collect();
        let again = self.fetched_again();
        if again.is_empty() && asked.is_empty() {
            return;
        }
        let plain: BTreeSet<EventId> = self.wanted_plain().into_iter().collect();
        let unserved = self.unserved.entry(side).or_default();
        unserved.extend(
            ids.iter()
                .copied()
                .filter(|id| asked.contains(id) || (again.contains(id) && !plain.contains(id))),
        );
    }

    /// What a member or peer, by its ID, answered `Missing` for of what
    /// this replica fetches again ([`Self::note_unserved`]): a session with
    /// it does not ask for those.
    pub(crate) fn unserved_by(&self, side: &[u8; 32]) -> BTreeSet<EventId> {
        self.unserved.get(side).cloned().unwrap_or_default()
    }

    /// Whether an event after the last checkpoint in effect names a parent
    /// this replica collected ([`Self::collected_after_checkpoint`]).
    pub(crate) fn lacks_events_after_checkpoint(&self) -> bool {
        !self.collected_after_checkpoint().is_empty()
    }

    /// Whether an event after the last checkpoint in effect names a stub of
    /// the base this replica started from that may follow that checkpoint
    /// ([`Self::based_after_checkpoint`]): the replica does not propose the
    /// next one.
    pub(crate) fn rests_on_base_after_checkpoint(&self) -> bool {
        !self.based_after_checkpoint().is_empty()
    }

    /// Whether to ask again for the events this device collected after the
    /// last checkpoint in effect, which the next one's record reads: a
    /// device that is to propose fetches them from a member or peer that
    /// holds them, as it fetches a missing parent ([`Self::wanted`];
    /// roster.md, 3.15.7, "Proposing"), and stops once a proposal goes
    /// ahead or is refused for anything else. While nobody serves them it
    /// stays set, until the next proposal or opening: a sync asks for each
    /// ID once.
    pub(crate) fn want_for_proposal(&mut self, wanted: bool) {
        self.proposal_wanted = wanted;
    }

    /// The space ID.
    pub fn space(&self) -> EventId {
        self.space
    }

    /// The log, once the genesis is held.
    pub fn log(&self) -> Option<&Log> {
        self.log.as_ref()
    }

    /// Whether the replica holds an event, placed or pending, or a stub
    /// of it from its base. A stub of its base stands for a unit only: an
    /// event of another kind with its ID is taken all the same
    /// ([`Self::base_stub_belied`]).
    pub fn holds(&self, id: EventId) -> bool {
        self.base
            .as_ref()
            .is_some_and(|base| base.stubs.contains_key(&id))
            || self.staged.contains_key(&id)
            || self.undecided.iter().any(|e| e.id() == id)
            || self.log.as_ref().is_some_and(|log| {
                log.contains(id) || log.witnessed(id).is_some() || log.is_pending(id)
            })
    }

    /// How the replica holds an event another side named as a head
    /// (units.md, 3.14 "Sync", step 5): placed, or held some other way that
    /// an `Ack` cannot assert.
    pub(crate) fn held_as(&self, id: EventId) -> frasil_units::decisions::HeldAs {
        use frasil_units::decisions::HeldAs;
        if let Some(log) = &self.log {
            if log.contains(id) {
                return HeldAs::Placed;
            }
            if log.is_pending(id) {
                return HeldAs::Pending;
            }
            if log.witnessed(id).is_some() {
                return HeldAs::Witnessed;
            }
        }
        if self.staged.contains_key(&id) {
            HeldAs::AwaitingGenesis
        } else if self.undecided.iter().any(|event| event.id() == id) {
            HeldAs::AwaitingSystemStream
        } else if self
            .base
            .as_ref()
            .is_some_and(|base| base.stubs.contains_key(&id))
        {
            HeldAs::BaseStub
        } else {
            HeldAs::Absent
        }
    }

    /// Whether the replica started from a space snapshot, and whether its
    /// base is in use (units.md, 3.13 "Heads, acknowledgements and
    /// durability", an acknowledgement from a base): the snapshot is no
    /// longer provisional and its sender is shown to reach the space
    /// ([`Replica::snapshot_unconfirmed`]). Stream entries whose objects it
    /// still fetches do not hold the base out of use.
    pub(crate) fn base_use(&self) -> frasil_units::decisions::BaseUse {
        use frasil_units::decisions::BaseUse;
        if self.base.is_none() {
            BaseUse::None
        } else if self.snapshot_unconfirmed() {
            BaseUse::NotInUse
        } else {
            BaseUse::InUse
        }
    }

    /// Whether the replica holds an event it cannot place yet: pending on
    /// a parent, or waiting for the genesis.
    pub(crate) fn is_pending(&self, id: &EventId) -> bool {
        self.staged.contains_key(id) || self.log.as_ref().is_some_and(|log| log.is_pending(*id))
    }

    /// Whether the replica holds something of an event `author` signed
    /// that it has not placed and that may lie above `height`: an event
    /// pending on a parent, waiting for the genesis or for the system
    /// stream, or witnessed, whose height it does not know, or a stub of
    /// one above `height`.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) fn holds_unplaced_by(&self, author: &DeviceId, height: u64) -> bool {
        self.staged.values().any(|event| event.author() == author)
            || self.undecided.iter().any(|event| event.author() == author)
            || self.base.as_ref().is_some_and(|base| {
                base.stubs
                    .values()
                    .any(|stub| stub.author == *author && stub.height > height)
            })
            || self.log.as_ref().is_some_and(|log| {
                log.pending().any(|event| event.author() == author)
                    || log.witnesses().any(|event| event.author() == author)
                    || log
                        .stubs()
                        .any(|stub| stub.author == *author && stub.height > height)
            })
    }

    /// Whether a walk of the past of `events`, placed events above
    /// `height`, shows that none of them has `earlier`, the placed event at
    /// `height`, in it. The walk follows each placed parent above `height`;
    /// a parent at or below it cannot have `earlier` in its past. A parent
    /// the log does not hold placed (a stub, an event of a snapshot's base,
    /// a dropped event; roster.md, 3.15.6 Forgetting, and starting from a
    /// checkpoint) ends the walk there: when its height is unknown or above
    /// `height`, what lies before it is not known, and nothing is shown.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) fn past_avoids(&self, events: Vec<EventId>, earlier: EventId, height: u64) -> bool {
        let Some(log) = self.log.as_ref() else {
            return false;
        };
        let mut seen = BTreeSet::new();
        let mut stack = events;
        while let Some(current) = stack.pop() {
            if !seen.insert(current) {
                continue;
            }
            let Some(event) = log.event(current) else {
                return false;
            };
            for &parent in event.parents() {
                if parent == earlier {
                    return false;
                }
                if log.contains(parent) {
                    if log.height(parent).is_some_and(|kept| kept > height) {
                        stack.push(parent);
                    }
                    continue;
                }
                let kept = log
                    .stub(parent)
                    .map(|stub| stub.height)
                    .or_else(|| {
                        self.base
                            .as_ref()
                            .and_then(|base| base.stubs.get(&parent))
                            .map(|stub| stub.height)
                    })
                    .or_else(|| log.dropped_height(parent));
                if kept.is_none_or(|kept| kept > height) {
                    return false;
                }
            }
        }
        true
    }

    /// Whether some record of the view names a device as an author: a
    /// grant of it in this log, an `add` of it in a list the space reads,
    /// a grant of it in a granted space, or a skeleton record of its
    /// pseudonym (roster.md, "Strangers' events").
    pub(crate) fn names_author(&self, author: &DeviceId) -> bool {
        self.roster().state(&MemberRef::device(*author)).is_some()
            || self.level_of(author).is_some()
            || self.slot_of(author).is_some()
    }

    /// Keeps what the replica holds of events it cannot place within
    /// [`MAX_PENDING_PER_AUTHOR`], [`MAX_PENDING_EVENTS`] and
    /// [`MAX_PENDING_BYTES`] (events.md, "Placement and order"). Past a
    /// limit it drops events, of the author with the most first, and of
    /// authors no record names before others; of an author, its greatest
    /// `seq` first. A dropped event is fetched again when an event the
    /// replica holds names it.
    ///
    /// It is judged once every event at hand was placed, at load every one
    /// the store keeps with what they rest on: an event that waits only for
    /// one read after it is no event the replica cannot place.
    pub(crate) fn limit_pending(&mut self) {
        for id in self.past_limits(DeviceId([0; 32]), &[]) {
            if self.staged.remove(&id).is_none()
                && let Some(log) = &mut self.log
            {
                log.drop_pending(id);
            }
            self.awaiting_stubs.remove(&id);
            self.dropped_pending.push(id);
        }
    }

    /// The events [`limit_pending`](Self::limit_pending) drops, were these
    /// events of `author`, each given by its `seq`, ID and size, waiting
    /// too.
    fn past_limits(&self, author: DeviceId, more: &[(u64, EventId, usize)]) -> Vec<EventId> {
        let mut by_author: BTreeMap<DeviceId, Vec<(u64, EventId, usize)>> = BTreeMap::new();
        let (mut count, mut bytes) = (0usize, 0usize);
        for event in self
            .log
            .iter()
            .flat_map(Log::pending)
            .chain(self.staged.values())
        {
            // The space events that keep the device from signing (units.md,
            // 3.15 Partial replicas, "Keeping what it placed") are never
            // dropped, since a view without one may be older than one the
            // device held, and take no room from the events that arrive
            // later, a removal among them. They came from the store, or
            // were placed here before: what the store keeps pending does
            // not grow with each restart, as a new pending event is kept in
            // memory only once the store's share is full
            // ([`keeps_pending_at_rest`](Self::keeps_pending_at_rest)).
            // While one of them waits, no other event waiting is dropped
            // either: it may be by an author whose own grant still waits.
            // Once none does, the rest are dropped like any pending event.
            if self.keeps_waiting(event.id())
                || (self.spares_waiting
                    && self.waiting.contains_key(&event.id())
                    && !self.tells_never_placed(event.id()))
            {
                continue;
            }
            let size = event.signed_len();
            by_author
                .entry(*event.author())
                .or_default()
                .push((event.seq(), event.id(), size));
            count += 1;
            bytes = bytes.saturating_add(size);
        }
        if !more.is_empty() {
            by_author.entry(author).or_default().extend(more);
            count += more.len();
            bytes = more
                .iter()
                .fold(bytes, |bytes, (_, _, size)| bytes.saturating_add(*size));
        }
        let within = count <= MAX_PENDING_EVENTS
            && bytes <= MAX_PENDING_BYTES
            && by_author
                .values()
                .all(|events| events.len() <= MAX_PENDING_PER_AUTHOR);
        if within {
            return Vec::new();
        }
        let named: BTreeSet<DeviceId> = by_author
            .keys()
            .filter(|author| self.names_author(author))
            .copied()
            .collect();
        let mut dropped = Vec::new();
        for events in by_author.values_mut() {
            // Ascending, so that the greatest `seq` goes first.
            events.sort_unstable();
            while events.len() > MAX_PENDING_PER_AUTHOR {
                let Some((_, id, size)) = events.pop() else {
                    break;
                };
                dropped.push(id);
                count -= 1;
                bytes = bytes.saturating_sub(size);
            }
        }
        while count > MAX_PENDING_EVENTS || bytes > MAX_PENDING_BYTES {
            let Some(author) = by_author
                .iter()
                .filter(|(_, events)| !events.is_empty())
                .max_by_key(|(author, events)| (!named.contains(*author), events.len(), **author))
                .map(|(author, _)| *author)
            else {
                break;
            };
            let Some((_, id, size)) = by_author.get_mut(&author).and_then(Vec::pop) else {
                break;
            };
            dropped.push(id);
            count -= 1;
            bytes = bytes.saturating_sub(size);
        }
        dropped
    }

    /// Whether [`limit_pending`](Self::limit_pending) would drop one of the
    /// next events of an author's chain, each given by its `seq`, ID and
    /// size, as soon as they are placed: `prev`, before the first of them,
    /// waits itself or is not held, so that they wait.
    pub(crate) fn would_drop(
        &self,
        author: DeviceId,
        prev: Option<EventId>,
        next: &[(u64, EventId, usize)],
    ) -> bool {
        let Some(log) = &self.log else {
            return false;
        };
        if !prev.is_some_and(|prev| log.is_pending(prev) || self.lacks(prev)) {
            return false;
        }
        let dropped = self.past_limits(author, next);
        next.iter().any(|(_, id, _)| dropped.contains(id))
    }

    /// Whether the replica holds an event in no form: neither placed,
    /// pending nor witnessed, with no stub for it, and not one it dropped
    /// before a checkpoint.
    pub(crate) fn lacks(&self, id: EventId) -> bool {
        self.log.as_ref().is_some_and(|log| {
            !log.contains(id)
                && !log.is_pending(id)
                && log.witnessed(id).is_none()
                && log.stub(id).is_none()
                && !log.is_dropped(id)
                && !self.base_stubs(&id)
        })
    }

    /// The events dropped by [`limit_pending`](Self::limit_pending) since
    /// the last call, whose records the device deletes.
    pub(crate) fn take_dropped_pending(&mut self) -> Vec<EventId> {
        let dropped = std::mem::take(&mut self.dropped_pending);
        if !dropped.is_empty() {
            self.witnesses_unrooted_due = true;
        }
        dropped
    }

    /// An event the replica holds, placed or pending.
    pub fn event(&self, id: EventId) -> Option<&Event> {
        if let Some(event) = self.staged.get(&id) {
            return Some(event);
        }
        let log = self.log.as_ref()?;
        log.event(id).or_else(|| log.pending_event(id))
    }

    /// Places events (events.md, "Placement and order"): a genesis of
    /// this space starts the log; events that arrive before it wait.
    /// Returns the IDs of the events this call placed, and the parents the
    /// replica now waits for. The events may come in any order: what still
    /// waits once all of them were placed is kept within the pending limits
    /// ([`limit_pending`](Self::limit_pending)).
    pub fn place(&mut self, events: Vec<Event>) -> (Vec<EventId>, Vec<EventId>) {
        let placed = self.place_all(events);
        self.limit_pending();
        self.take_handed();
        (placed, self.wanted())
    }

    /// Places, at load, the events the store keeps, in whatever order it
    /// read them, and drops none of them: some may rest on what the load
    /// takes next, the parents this replica dropped
    /// ([`take_restored_dropped`](Self::take_restored_dropped)) and the
    /// witnesses its store kept
    /// ([`restore_witnesses`](Self::restore_witnesses)). The load judges
    /// the pending limits after those
    /// ([`limit_pending`](Self::limit_pending)).
    pub(crate) fn place_stored(&mut self, events: Vec<Event>) {
        self.place_all(events);
        self.take_handed();
    }

    /// Places events, and the staged ones after a genesis, dropping none.
    /// Returns the IDs of those placed.
    fn place_all(&mut self, events: Vec<Event>) -> Vec<EventId> {
        let mut placed = Vec::new();
        // The placed events this call found to open, with every unit placed
        // in their past: each is read once however many units rest on it.
        let mut opening = BTreeSet::new();
        let mut events = VecDeque::from(events);
        while let Some(event) = events.pop_front() {
            if event.is_genesis() {
                if event.id() != self.space || self.log.is_some() {
                    continue;
                }
                let id = event.id();
                match Log::new(event) {
                    Ok(mut log) => {
                        // Every unit placed beside its stub is checked
                        // against the base before it is judged
                        // ([`Self::check_base_stubs`]).
                        log.note_placed_beside_stubs();
                        if let Some(base) = &self.base {
                            for stub in base.stubs.values() {
                                log.add_stub(stub.event_stub());
                            }
                        }
                        // The heights a forgetting replica kept of the
                        // dropped parents of its kept events, which they are
                        // placed on (events.md, "Placement and order"), and
                        // the envelopes a snapshot's cut chain handed over.
                        for (id, origin) in &self.checkpoints.dropped_origins {
                            if let frasil_store::tables::DroppedOrigin::Held {
                                height: Some(height),
                                gave,
                                ..
                            } = origin
                            {
                                log.mark_dropped_at(*id, *height);
                                if let Some(gave) = gave {
                                    log.record_dropped_gave(*id, *gave);
                                }
                            }
                        }
                        for event in std::mem::take(&mut self.checkpoints.envelopes) {
                            let _ = log.keep_envelope(event);
                        }
                        // Units that came before the genesis, which the
                        // replica could not yet tell in or out of its
                        // frame: witnessed now, as they would have been
                        // had the genesis come first.
                        let mut released = Vec::new();
                        for event in &self.undecided {
                            released.extend(log.witness(event.clone()).unwrap_or_default());
                        }
                        self.log = Some(log);
                        placed.push(id);
                        placed.extend(released);
                    }
                    Err(_) => continue,
                }
                // Those that came before the genesis, with the rest of
                // these: some may wait for an event that comes after it.
                events.extend(std::mem::take(&mut self.staged).into_values());
                continue;
            }
            if event.log_id() != self.space {
                continue;
            }
            // A unit a stub of the base names is checked against the stub
            // as it arrives, however the replica then holds it: placed,
            // kept as its stub, or witnessed (units.md, 3.9 "A base",
            // "Provisional").
            if event.kind() == kind::UNIT {
                self.check_base_stub(&event);
            }
            // A partial replica places its frame and its streams, and
            // witnesses any other event (units.md, "Partial replicas").
            let in_frame = match self.in_frame(&event) {
                Some(in_frame) => in_frame,
                None => {
                    // Witnessed meanwhile: a newcomer admitted "with history"
                    // opens the genesis, and learns the system stream, only
                    // from a grant that may rest on this unit.
                    if let Some(log) = &mut self.log {
                        placed.extend(log.witness(event.clone()).unwrap_or_default());
                    }
                    self.undecided.push(event);
                    continue;
                }
            };
            if !in_frame {
                if let Some(log) = &mut self.log {
                    placed.extend(log.witness(event).unwrap_or_default());
                } else {
                    self.staged.insert(event.id(), event);
                }
                continue;
            }
            // A base stub stands for a unit. An event of another kind with
            // its ID shows it false: the stub is void, reported as the
            // snapshot sender's `BadStub`, and the event is held as it
            // would be had the base no stub of it (units.md, 3.9 "A base").
            if event.kind() != kind::UNIT && self.base_stub_belied(event.id()) {
                self.void_base_stub(event.id());
            }
            // A unit in the past of the base is decided: the replica keeps
            // its stub, which it checked against the unit's author, `seq`,
            // kind and cuts above; a mismatch is the snapshot sender's
            // `BadStub` (units.md, "A base"; "The space snapshot"). A device entitled
            // to the space's past places the unit as any unit, whether or
            // not it matches its stub: its ID is the hash of the signed
            // event, so it is the event the stub stood for. The stub leaves
            // the base once the unit is placed. A unit before the kept
            // checkpoint stays decided, as its stub, and so does a unit
            // that the device holds no key for, or that has such a unit in
            // its past: placed, it would be held, and every event after it
            // with it (units.md, 3.9 "A base", "Entitled to the past";
            // roster.md, 3.9 Space events a replica cannot open).
            if event.kind() == kind::UNIT && self.base_stubs(&event.id()) {
                let released = self.entitled_to_past && !self.before_kept_checkpoint(&event.id());
                // Nor while it still lacks a key for a unit in its past.
                let keyless = match self.stubs_keyless.get(&event.id()) {
                    _ if !released => None,
                    Some((unit, key, _))
                        if *unit != event.id() && !self.holds_key_for(unit, key) =>
                    {
                        Some((*unit, key.clone(), self.keys_for(unit, key)))
                    }
                    _ => self.lacks_key_within(&event, &mut opening),
                };
                if !released || keyless.is_some() {
                    if let Some(keyless) = keyless {
                        self.stubs_keyless.insert(event.id(), keyless);
                    }
                    // Kept in memory while the base may still give way to
                    // another snapshot, which then places it.
                    if self.base_unchecked || self.snapshot_sender.is_some() {
                        self.stood_in.insert(event.id(), event);
                    }
                    continue;
                }
                self.stubs_keyless.remove(&event.id());
            }
            // A unit of the past this replica forgot, which it no longer
            // holds, is decided: it is not placed, stored or judged again,
            // and counts as a dropped parent for what cites it (roster.md,
            // 3.15.6, "What a replica forgot").
            if self.of_the_forgotten_past(&event) {
                let id = event.id();
                // What it gives an event that names it, read from its
                // envelope and what the log holds of its parents, unless it
                // was recorded before (events.md, 3.11 Cuts, "A parent the
                // replica dropped").
                let read = match (self.checkpoints.dropped_origins.get(&id), self.log.as_ref()) {
                    (Some(frasil_store::tables::DroppedOrigin::Held { gave, .. }), _) => *gave,
                    (None, Some(log)) => {
                        let reader = self.checkpoint_reader();
                        frasil_events::cuts::hands_down_beside(log, &reader, &event)
                            .ok()
                            .and_then(|cuts| frasil_events::Cuts::new(&cuts))
                    }
                    _ => None,
                };
                if let Some(log) = &mut self.log {
                    log.mark_dropped(id);
                    if let Some(read) = read {
                        log.record_dropped_gave(id, read);
                    }
                    placed.extend(log.release_dropped(id));
                }
                self.checkpoints.dropped_origins.entry(id).or_insert(
                    frasil_store::tables::DroppedOrigin::Held {
                        kind: event.kind(),
                        height: None,
                        gave: read,
                    },
                );
                self.dropped_unstored = true;
                continue;
            }
            match &mut self.log {
                None => {
                    self.staged.insert(event.id(), event);
                }
                Some(log) => {
                    let snapshot_stubs: Vec<frasil_units::Stub> = (event.kind() == kind::UNIT)
                        .then(|| Unit::from_event(event.clone()).ok())
                        .flatten()
                        .and_then(|unit| unit.body.compacts)
                        .map(|compacts| compacts.stubs)
                        .unwrap_or_default();
                    let id = event.id();
                    match log.place(event) {
                        Ok(Placement::Placed(ids)) => placed.extend(ids),
                        // A snapshot unit whose cover a peer collected
                        // may place against its own signed stubs, until
                        // it is judged (units.md, "Where stubs come
                        // from").
                        Ok(Placement::Pending(_)) if !snapshot_stubs.is_empty() => {
                            self.awaiting_stubs.insert(
                                id,
                                snapshot_stubs
                                    .iter()
                                    .map(frasil_units::Stub::event_stub)
                                    .collect(),
                            );
                        }
                        _ => {}
                    }
                }
            }
        }
        if let Some(log) = &mut self.log {
            placed.extend(log.confirm_held());
        }
        placed.extend(self.place_witnessed_held());
        placed.extend(self.place_on_own_stubs());
        self.check_base_stubs(placed, &mut opening)
    }

    // -- Partial replicas (units.md, "Partial replicas")

    /// Whether an event is in a partial replica's frame or streams: a
    /// space event, anchor or storage event, a unit of the system stream or
    /// of a stream it holds. `None` for a unit while the system stream is
    /// unknown. Every event is, at a full replica.
    fn in_frame(&self, event: &Event) -> Option<bool> {
        let Some(held) = &self.partial else {
            return Some(true);
        };
        if event.kind() != kind::UNIT {
            return Some(true);
        }
        // A unit that does not read is placed, and judged.
        let Ok(unit) = Unit::from_event(event.clone()) else {
            return Some(true);
        };
        let system = self.system_stream?;
        Some(unit.body.stream == system || held.contains(&unit.body.stream))
    }

    /// Whether this replica is partial.
    pub fn is_partial(&self) -> bool {
        self.partial.is_some()
    }

    /// A partial replica's streams besides its frame; `None` for a full
    /// replica.
    pub fn held_streams(&self) -> Option<&BTreeSet<StreamId>> {
        self.partial.as_ref()
    }

    /// Makes this replica partial: it keeps the streams it holds units of,
    /// and from now on places only its frame and those streams.
    #[cfg(feature = "partial-replicas")]
    pub(crate) fn make_partial(&mut self) {
        if self.partial.is_some() {
            return;
        }
        let system = self.system_stream;
        let held: BTreeSet<StreamId> = self
            .log
            .as_ref()
            .map(|log| {
                log.canonical()
                    .into_iter()
                    .filter_map(|id| crate::compaction::stream_of(log, id))
                    .filter(|stream| Some(*stream) != system)
                    .collect()
            })
            .unwrap_or_default();
        self.partial = Some(held);
        // A kept resolution was a full replica's: the next one resolves
        // the view again, as a partial replica.
        self.appendable = None;
    }

    /// Opens a stream at a partial replica: its units are placed from now
    /// on, and each one it witnessed is placed in the log as it stands,
    /// once its parents are placed (units.md, 3.15 Partial replicas,
    /// "Keeping what it placed"). A witnessed unit whose parents have not
    /// arrived stays a witness meanwhile, so that no event placed on it is
    /// taken back; the replica fetches those parents
    /// ([`wanted`](Self::wanted)). Returns the events newly placed.
    #[cfg(feature = "partial-replicas")]
    pub(crate) fn hold_stream(&mut self, stream: StreamId) -> Vec<EventId> {
        let Some(held) = &mut self.partial else {
            return Vec::new();
        };
        if !held.insert(stream) {
            return Vec::new();
        }
        let Some(log) = &self.log else {
            return Vec::new();
        };
        let opened: Vec<EventId> = log
            .witnesses()
            .filter(|event| {
                event.kind() == kind::UNIT
                    && Unit::from_event((*event).clone()).is_ok_and(|u| u.body.stream == stream)
            })
            .map(Event::id)
            .collect();
        if opened.is_empty() {
            return Vec::new();
        }
        self.witnessed_held.extend(opened);
        // The frame holds one stream more: nothing kept of the last
        // resolution applies.
        self.appendable = None;
        self.citable = None;
        self.walked = None;
        let placed = self.place_witnessed_held();
        self.check_base_stubs(placed, &mut BTreeSet::new())
    }

    /// Discards the stubs of a base (units.md, "A base") from the log as
    /// it stands: each event placed on one is pending again, with what was
    /// placed on it, and nothing else changes. The space events taken back
    /// wait again ([`waits_again`](Self::waits_again)).
    fn retract_base_stubs(&mut self, stubs: impl IntoIterator<Item = EventId>) {
        let Some(log) = self.log.as_mut() else {
            return;
        };
        let gone = log.retract_stubs(stubs);
        if gone.is_empty() {
            return;
        }
        self.witnesses_unrooted_due = true;
        // A view without them: nothing kept of the last resolution applies.
        self.appendable = None;
        self.citable = None;
        self.walked = None;
        for id in gone {
            // It keeps its record.
            self.pending_at_rest.insert(id);
            if let Some(event) = log.pending_event(id)
                && event.kind() == kind::SPACE
            {
                self.waiting.insert(id, *event.author());
            }
        }
    }

    /// Places each unit of a stream the replica holds that it witnessed
    /// before it opened the stream, once each of its parents is placed,
    /// stubbed or dropped, or witnessed and outside the replica's streams.
    /// Returns the events placed.
    fn place_witnessed_held(&mut self) -> Vec<EventId> {
        let mut placed = Vec::new();
        let Some(log) = self.log.as_mut() else {
            return placed;
        };
        loop {
            self.witnessed_held
                .retain(|id| log.witnessed(*id).is_some());
            let ready: Vec<Event> = self
                .witnessed_held
                .iter()
                .filter_map(|id| log.witnessed(*id))
                .filter(|event| {
                    event.parents().iter().all(|parent| {
                        !self.witnessed_held.contains(parent)
                            && (log.height(*parent).is_some() || log.is_dropped(*parent))
                    })
                })
                .cloned()
                .collect();
            if ready.is_empty() {
                return placed;
            }
            for event in ready {
                self.witnessed_held.remove(&event.id());
                if let Ok(Placement::Placed(ids)) = log.place(event) {
                    placed.extend(ids);
                }
            }
        }
    }

    /// Whether the replica fetches by ID what no `Heads` brings it: the
    /// parents of the units of its streams it witnessed before it opened
    /// them, and those of the space events that wait again
    /// ([`waits_again`](Self::waits_again)).
    pub(crate) fn fetches_by_id(&self) -> bool {
        !self.witnessed_held.is_empty() || self.waits_again()
    }

    /// Whether the log places an event, or holds it as dropped. A stub of
    /// it does neither: a stub stands for an event the view does not hold,
    /// and a carrier's stub may come from a view older than this one
    /// (units.md, 3.15 Partial replicas, "Keeping what it placed").
    fn settled_in(log: &Log, id: EventId) -> bool {
        log.contains(id) || log.is_dropped(id)
    }

    /// Whether a space event this replica may have placed before, by an
    /// author that administered in its view, is not placed now (units.md,
    /// 3.15 Partial replicas, "Keeping what it placed"): its view may then
    /// be older than one it held, and the device signs no roster or key
    /// event in the space until each such event is placed, valid or void.
    /// Read from the log each time it is asked, so that it ends however
    /// the event comes to be placed: by its parents, a witness, a `Path`
    /// or a `Missing`; and so that an author that administers only once
    /// another such event is placed counts from then on. An event the
    /// replica can tell it never placed counts no longer
    /// ([`note_never_placed`](Self::note_never_placed)), unless it holds
    /// a key of its rotation by now.
    pub(crate) fn waits_again(&self) -> bool {
        let Some(log) = &self.log else {
            return false;
        };
        self.waiting
            .keys()
            .any(|id| !Self::settled_in(log, *id) && self.keeps_waiting(*id))
    }

    /// The space events of other authors that administered that this
    /// replica cannot judge yet, by author: those pending for a parent or a
    /// twin, and those placed whose verdict the last resolution left
    /// pending or held (roster.md, 3.18 Handing out keys while an event
    /// waits). `None` while its roster waits for heights, when it cannot
    /// tell.
    fn unjudged_by_author(&self, me: &DeviceId) -> Option<BTreeMap<DeviceId, Vec<EventId>>> {
        let mut out: BTreeMap<DeviceId, Vec<EventId>> = BTreeMap::new();
        let Some(log) = &self.log else {
            return Some(out);
        };
        if self.for_heights {
            return None;
        }
        let pending = log
            .pending()
            .filter(|event| event.kind() == kind::SPACE)
            .map(|event| (event.id(), *event.author()));
        let placed = self
            .unjudged_placed
            .iter()
            .map(|(id, author)| (*id, *author));
        for (id, author) in pending.chain(placed) {
            if author != *me && self.administrators.contains(&author) {
                out.entry(author).or_default().push(id);
            }
        }
        Some(out)
    }

    /// Notes, after a refresh at `now` on the device's monotonic clock,
    /// which space events of other authors that administered this replica
    /// cannot judge yet, and brings up to date how long they may still
    /// hold it back (roster.md, 3.18 Handing out keys while an event
    /// waits, "The bound"; `crate::unjudged`).
    pub(crate) fn note_unjudged(&mut self, me: &DeviceId, now: u64) {
        let waiting = self.unjudged_by_author(me);
        self.allowances.note(now, waiting, &self.administering);
    }

    /// Whether, at `now` on the device's monotonic clock, a space event of
    /// another author that administered, which this replica cannot judge
    /// yet, holds it back: the event may remove a member its view still
    /// names, so the device hands out no keys on that view (roster.md, 3.18
    /// Handing out keys while an event waits). Each author's events, and
    /// the space's, hold it back for a bounded time ([`UNJUDGED_BOUND`],
    /// [`UNJUDGED_SPACE_BOUND`], [`UNJUDGED_FORMER_BOUND`]), so that none
    /// can keep it from changing members or keys for good. It ends as soon
    /// as a refresh judges or drops them
    /// ([`note_unjudged`](Self::note_unjudged)).
    pub(crate) fn awaits_judgement(&self, now: u64) -> bool {
        self.allowances.holds(now)
    }

    /// Whether an event is one of those [`waits_again`](Self::waits_again)
    /// counts while the log does not settle it.
    fn keeps_waiting(&self, id: EventId) -> bool {
        self.waiting.get(&id).is_some_and(|author| {
            !self.tells_never_placed(id)
                && self
                    .administered
                    .as_ref()
                    .is_none_or(|administered| administered.contains(author))
        })
    }

    /// Whether the replica can tell it never placed a waiting event
    /// ([`note_never_placed`](Self::note_never_placed)), and holds no key of
    /// its rotation by now.
    fn tells_never_placed(&self, id: EventId) -> bool {
        self.never_placed.contains(&id) && !self.holds_key_of(id)
    }

    /// Whether the replica holds a key of a rotation: its content key, or
    /// the key of a state that names it.
    fn holds_key_of(&self, rotation: EventId) -> bool {
        self.secrets
            .get(&rotation)
            .is_some_and(|secrets| secrets.content.is_some())
            || self
                .states
                .keys()
                .any(|state| state.ids().contains(&rotation))
    }

    /// Works out which of the space events that wait again this replica
    /// can tell it never placed (units.md, 3.15 Partial replicas, "Keeping
    /// what it placed"): one of another device's whose own rotation's key
    /// it delivers to this device's own key, checked against the
    /// rotation's commitment, while the replica holds no key of that
    /// rotation and no event of this device's is pending. A replica that
    /// placed such an event tried that delivery before it judged it, and
    /// keeps what it took at rest by the commit that keeps what it placed
    /// ([`keys_unstored`](Self::keys_unstored)); anything this
    /// device signed after placing it has it in its past.
    fn note_never_placed(&mut self, me: &Me) {
        self.never_placed.clear();
        let Some(log) = &self.log else {
            self.own_wraps.clear();
            return;
        };
        let waiting = &self.waiting;
        self.own_wraps.retain(|id, _| waiting.contains_key(id));
        if self.waiting.is_empty() || log.pending().any(|event| *event.author() == me.device) {
            return;
        }
        for (id, author) in &self.waiting {
            if *author == me.device || Self::settled_in(log, *id) {
                continue;
            }
            let opens = *self
                .own_wraps
                .entry(*id)
                .or_insert_with(|| delivers_own_key(log, &self.visible_parts, me, *id));
            if opens {
                self.never_placed.insert(*id);
            }
        }
    }

    /// The rotations whose secrets the replica took that no commit is known
    /// to keep at rest yet, for the next commit of the space's events: each
    /// such commit keeps them, and [`keys_stored`](Self::keys_stored) once
    /// one succeeds.
    pub(crate) fn keys_unstored(&self) -> Vec<EventId> {
        self.keys_unstored.iter().copied().collect()
    }

    /// Notes that a commit kept these rotations' secrets at rest.
    pub(crate) fn keys_stored(&mut self, kept: &[EventId]) {
        for id in kept {
            self.keys_unstored.remove(id);
        }
    }

    /// Notes that the store keeps a record of each event the replica holds
    /// pending now: at load, where it read them all from the store.
    pub(crate) fn note_pending_at_rest(&mut self) {
        self.pending_at_rest = self
            .log
            .iter()
            .flat_map(Log::pending)
            .chain(self.staged.values())
            .map(Event::id)
            .collect();
    }

    /// Works out what the store keeps of the events the replica holds
    /// pending, for [`keeps_pending_at_rest`](Self::keeps_pending_at_rest):
    /// once per commit, before the events it stores.
    pub(crate) fn count_pending_at_rest(&mut self) {
        let mut size = (0usize, 0usize);
        let staged = &self.staged;
        let log = self.log.as_ref();
        self.pending_at_rest.retain(|id| {
            let Some(event) = staged
                .get(id)
                .or_else(|| log.and_then(|log| log.pending_event(*id)))
            else {
                return false;
            };
            size.0 += 1;
            size.1 = size.1.saturating_add(event.signed_len());
            true
        });
        self.pending_at_rest_size = size;
    }

    /// Whether the store keeps a record of a pending event the device is
    /// about to store: yes for one it keeps already, and for a new one
    /// while what it keeps of pending events stays within
    /// [`MAX_PENDING_EVENTS`] and [`MAX_PENDING_BYTES`]. Past them the event
    /// is kept in memory only (units.md, 3.15 Partial replicas, "Keeping
    /// what it placed"): the space events the store held that keep the
    /// device from signing after a load are not dropped, so what it keeps
    /// pending must not grow with each restart. Such an event was never
    /// placed, and a sync brings it again after a stop; once placed, it is
    /// stored as any placed event is.
    pub(crate) fn keeps_pending_at_rest(&mut self, id: EventId) -> bool {
        if self.pending_at_rest.contains(&id) {
            return true;
        }
        let Some(size) = self.event(id).map(Event::signed_len) else {
            return false;
        };
        let (count, bytes) = self.pending_at_rest_size;
        if count >= MAX_PENDING_EVENTS || bytes.saturating_add(size) > MAX_PENDING_BYTES {
            return false;
        }
        self.pending_at_rest.insert(id);
        self.pending_at_rest_size = (count + 1, bytes.saturating_add(size));
        true
    }

    /// Takes, at load and before the log's events are placed, the space
    /// events its store holds, by author, so that the pending limit keeps
    /// each one that waits ([`limit_pending`](Self::limit_pending)). Once
    /// the events and the witnesses kept at rest are placed,
    /// [`keep_waiting`](Self::keep_waiting) keeps of them those still not
    /// placed.
    pub(crate) fn note_stored_space_events(
        &mut self,
        events: impl IntoIterator<Item = (EventId, DeviceId)>,
    ) {
        self.waiting.extend(events);
        self.never_placed.clear();
    }

    /// Keeps, of the space events [`note_stored_space_events`](Self::note_stored_space_events)
    /// took, those the log does not place: the store may have held them
    /// placed, as it does not say whether an event pending at rest was
    /// placed once, so they wait again, and the device fetches their
    /// parents by ID.
    pub(crate) fn keep_waiting(&mut self) {
        let Some(log) = &self.log else {
            self.waiting.clear();
            return;
        };
        self.waiting.retain(|id, _| !Self::settled_in(log, *id));
    }

    /// Takes, at load, the witnesses the store kept as `event` records in
    /// state 6 (units.md, 3.15 Partial replicas, "Keeping what it placed"):
    /// a partial replica witnesses each one again, a witness's witnessed
    /// parents first, and places what rests on them; one of a stream it
    /// holds is placed once its parents are, as when it opened the stream.
    /// A full replica, such as one opened from a partial replica's store,
    /// fetches those units whole, and its store drops the records; the
    /// space events that rest on them wait meanwhile
    /// ([`waits_again`](Self::waits_again)). Returns the events placed.
    pub(crate) fn restore_witnesses(&mut self, units: Vec<Event>) -> Vec<EventId> {
        self.witnesses_at_rest = units.iter().map(Event::id).collect();
        self.witnesses_unrooted_due = true;
        if self.partial.is_none() || self.log.is_none() {
            return Vec::new();
        }
        let held: BTreeSet<EventId> = units
            .iter()
            .filter(|event| self.in_frame(event) == Some(true))
            .map(Event::id)
            .collect();
        let Some(log) = self.log.as_mut() else {
            return Vec::new();
        };
        let mut rest: BTreeMap<EventId, Event> = units
            .into_iter()
            .filter(|event| !log.contains(event.id()) && log.witnessed(event.id()).is_none())
            .map(|event| (event.id(), event))
            .collect();
        let mut placed = Vec::new();
        while !rest.is_empty() {
            let mut ready: Vec<EventId> = rest
                .values()
                .filter(|event| event.parents().iter().all(|p| !rest.contains_key(p)))
                .map(Event::id)
                .collect();
            if ready.is_empty() {
                ready = rest.keys().copied().collect();
            }
            for id in ready {
                if let Some(event) = rest.remove(&id) {
                    placed.extend(log.witness(event).unwrap_or_default());
                }
            }
        }
        self.witnessed_held.extend(held);
        placed.extend(self.place_witnessed_held());
        let placed = self.check_base_stubs(placed, &mut BTreeSet::new());
        if !placed.is_empty() {
            self.appendable = None;
            self.citable = None;
            self.walked = None;
        }
        placed
    }

    /// The witnesses that a space event the log places or holds pending
    /// names as a parent; and those that no event it places or holds
    /// pending rests on, directly or through other witnesses.
    fn witness_roots(&self) -> (BTreeSet<EventId>, BTreeSet<EventId>) {
        let Some(log) = &self.log else {
            return (BTreeSet::new(), BTreeSet::new());
        };
        let witnesses: BTreeMap<EventId, &Event> =
            log.witnesses().map(|event| (event.id(), event)).collect();
        if witnesses.is_empty() {
            return (BTreeSet::new(), BTreeSet::new());
        }
        let mut cited = BTreeSet::new();
        let mut stack = Vec::new();
        for event in log.events().chain(log.pending()) {
            for parent in event.parents() {
                if witnesses.contains_key(parent) {
                    if event.kind() == kind::SPACE {
                        cited.insert(*parent);
                    }
                    stack.push(*parent);
                }
            }
        }
        let mut rooted = BTreeSet::new();
        while let Some(id) = stack.pop() {
            if rooted.insert(id)
                && let Some(event) = witnesses.get(&id)
            {
                stack.extend(
                    event
                        .parents()
                        .iter()
                        .copied()
                        .filter(|parent| witnesses.contains_key(parent)),
                );
            }
        }
        let unrooted = witnesses
            .into_keys()
            .filter(|id| !rooted.contains(id))
            .collect();
        (cited, unrooted)
    }

    /// What the store must change to keep, as `event` records in state 6,
    /// the witnesses of a partial replica that something the log holds
    /// rests on (units.md, 3.15 Partial replicas, "Keeping what it
    /// placed"), within `bound` records and [`MAX_WITNESS_BYTES_AT_REST`]:
    /// first those a space event names as a parent, then the others, and
    /// of each those kept already first, so that a witness a space event
    /// names takes the place of one that only units rest on. The record of
    /// one placed since takes its verdict; the others go. With `store`
    /// false, or at a full replica, it keeps none. Taken as the store will
    /// be once the caller commits.
    pub(crate) fn witness_changes(&mut self, store: bool, bound: usize) -> WitnessChanges {
        let mut out = WitnessChanges::default();
        let store = store && self.partial.is_some();
        let Some(log) = self.log.as_ref() else {
            return out;
        };
        if self.witnesses_at_rest.is_empty() && !(store && log.has_witnesses()) {
            return out;
        }
        // Looked at again after a change that can leave a witness with
        // nothing resting on it, and once the log holds other events, which
        // may rest on one that nothing did (units.md, 3.15).
        let seen = (log.len(), log.pending_count(), log.revision());
        if std::mem::take(&mut self.witnesses_unrooted_due) || self.witnesses_unrooted.2 != seen {
            let (cited, unrooted) = self.witness_roots();
            self.witnesses_unrooted = (cited, unrooted, seen);
        }
        let Some(log) = self.log.as_ref() else {
            return out;
        };
        let (cited, unrooted, _) = &self.witnesses_unrooted;
        let mut keep = BTreeSet::new();
        if store {
            let mut ranked: Vec<(bool, bool, &Event)> = log
                .witnesses()
                .filter(|event| !unrooted.contains(&event.id()))
                .map(|event| {
                    (
                        !cited.contains(&event.id()),
                        !self.witnesses_at_rest.contains(&event.id()),
                        event,
                    )
                })
                .collect();
            ranked.sort_by_key(|(other, new, _)| (*other, *new));
            let (mut count, mut bytes) = (0usize, 0usize);
            for (_, _, event) in ranked {
                let size = event.signed_len();
                if count >= bound || bytes.saturating_add(size) > MAX_WITNESS_BYTES_AT_REST {
                    continue;
                }
                count += 1;
                bytes += size;
                keep.insert(event.id());
                if !self.witnesses_at_rest.contains(&event.id()) {
                    out.put.push(event.clone());
                }
            }
        }
        for id in &self.witnesses_at_rest {
            if keep.contains(id) {
                continue;
            }
            if log.contains(*id) {
                out.placed.push(*id);
            } else {
                out.delete.push(*id);
            }
        }
        self.witnesses_at_rest = keep;
        out
    }

    /// Takes a `Path` (units.md, "Sync messages") from `from` down to `to`:
    /// one that checks witnesses its events. Returns the events it placed.
    #[cfg(feature = "partial-replicas")]
    pub(crate) fn add_path(
        &mut self,
        from: EventId,
        to: EventId,
        path: Vec<Event>,
    ) -> Vec<EventId> {
        // A unit of the path that a stub of the base names is checked
        // against the stub as any unit that arrives is (units.md, 3.9 "A
        // base", "Provisional").
        for event in &path {
            if event.kind() == kind::UNIT && event.log_id() == self.space {
                self.check_base_stub(event);
            }
        }
        let mut placed = self
            .log
            .as_mut()
            .and_then(|log| log.add_path(from, to, path).ok().flatten())
            .unwrap_or_default();
        placed.extend(self.place_witnessed_held());
        self.check_base_stubs(placed, &mut BTreeSet::new())
    }

    /// The `Path`s a partial replica asks for: for each unit pending on an
    /// event of unproven order, both ways.
    pub fn paths_wanted(&self) -> &BTreeSet<(EventId, EventId)> {
        &self.paths_wanted
    }

    /// Places or witnesses the units that waited for the system stream.
    fn place_undecided(&mut self) -> Vec<EventId> {
        if self.system_stream.is_none() || self.undecided.is_empty() {
            return Vec::new();
        }
        let undecided = std::mem::take(&mut self.undecided);
        self.place(undecided).0
    }

    /// Takes a rotation's secrets this device drew or opened earlier.
    pub(crate) fn keep_secrets(&mut self, rotation: EventId, secrets: RotationSecrets) {
        if self.secrets.entry(rotation).or_default().merge(&secrets) {
            self.opening_generation = next_opening_generation();
        }
    }

    /// Takes a merged state's key received whole: provisional.
    pub(crate) fn keep_state(&mut self, state: RotationSet, key: Secret) {
        if let std::collections::btree_map::Entry::Vacant(entry) = self.states.entry(state) {
            entry.insert(key);
            self.opening_generation = next_opening_generation();
        }
    }

    /// Takes the state a welcome or an invite's drop hands a newcomer,
    /// which it presents to a peer until the log arrives (admission.md,
    /// "Exchange mailboxes"; ext-invite-links.md, "Claiming", step 4). The
    /// rotation's secrets are taken from the delivery once it arrives,
    /// checked against its commitments.
    #[cfg_attr(
        not(any(
            feature = "server",
            feature = "iroh",
            feature = "server-socket",
            feature = "ext-invite-links"
        )),
        allow(dead_code)
    )]
    pub(crate) fn keep_bootstrap_state(&mut self, state: RotationSet, key: Secret) {
        self.bootstrap = Some((state, key));
    }

    /// The invite keys the roster names, with what the administering
    /// devices act on.
    #[cfg(feature = "ext-invite-links")]
    pub(crate) fn invites(&self) -> &BTreeMap<[u8; 32], crate::invite_links::InviteFacts> {
        &self.invites
    }

    /// The claimant's checks of an invite key it claims with, once the
    /// space has resolved.
    #[cfg(feature = "ext-invite-links")]
    pub(crate) fn claim_check(
        &self,
        key: &DeviceId,
    ) -> Option<&Result<(), frasil_space::ext_invite_links::InviteClass>> {
        self.claim_checks.get(key)
    }

    /// The secrets held for a rotation.
    pub(crate) fn secrets_of(&self, rotation: &EventId) -> Option<&RotationSecrets> {
        self.secrets.get(rotation)
    }

    /// Whether the device holds a rotation's content key.
    pub fn secrets_held(&self, rotation: &EventId) -> bool {
        self.secrets
            .get(rotation)
            .is_some_and(|secrets| secrets.content.is_some())
    }

    /// Records the reading at which the device first saw an event decided.
    pub(crate) fn set_first_sight(&mut self, id: EventId, reading: Reading) {
        self.first_sight.entry(id).or_insert(reading);
    }

    /// An event's first sight at this device.
    pub fn first_sight(&self, id: &EventId) -> Option<&Reading> {
        self.first_sight.get(id)
    }

    /// The newest first sight among the events this device holds.
    pub(crate) fn latest_sight(&self) -> Option<&Reading> {
        self.first_sight
            .values()
            .max_by_key(|reading| (reading.run, reading.timeline))
    }

    pub(crate) fn keyring(&self) -> Keyring {
        let mut keyring = Keyring::default();
        for (id, secrets) in &self.secrets {
            if let Some(content) = &secrets.content {
                keyring.rotations.insert(*id, content.clone());
            }
        }
        keyring.states = self.states.clone();
        keyring.bodies = self.bodies.clone();
        keyring
    }

    /// The generation of the keys the replica holds that open units: the
    /// rotations whose content secrets it holds, the states whose keys it
    /// holds, the body keys it holds, and for a restricted space the
    /// rotations and states of its parent's it holds. Each change to that set takes a
    /// generation no replica held before while the process runs, so a
    /// changed generation is when a unit it could not open may open, and
    /// reading it costs nothing.
    pub(crate) const fn opening_keys(&self) -> u64 {
        self.opening_generation
    }

    /// Takes body keys handed over for single events: provisional, each
    /// checked against its event's commitment where the event is held
    /// (keys.md, "Body keys"). Returns those that are new.
    pub(crate) fn keep_bodies(&mut self, keys: &[(EventId, [u8; 32])]) -> Vec<EventId> {
        let mut new = Vec::new();
        for (id, key) in keys {
            if let Some(event) = self.event(*id)
                && let Some(visible) = self.visible_parts.of(event)
                && frasil_keys::derive::body_commitment(key) != visible.commitment
            {
                continue;
            }
            let held = self.bodies.entry(*id).or_default();
            if !held.iter().any(|k| **k == *key) {
                held.push(Zeroizing::new(*key));
                new.push(*id);
            }
        }
        if !new.is_empty() {
            self.opening_generation = next_opening_generation();
        }
        new
    }

    /// The body keys this device holds of events: those it opened or
    /// derived, and those handed over.
    pub(crate) fn body_key(&self, id: &EventId) -> Option<Secret> {
        self.opened_bodies
            .get(id)
            .cloned()
            .or_else(|| self.top_up_keys.get(id).cloned())
            .or_else(|| self.bodies.get(id).and_then(|keys| keys.first().cloned()))
    }

    /// The stubs of this replica's base that an event it later held, or
    /// another signer's stub, contradicted (units.md, "A base"), and those
    /// a base did not take for an event the replica held as another kind:
    /// each a `BadStub` against the space snapshot's sender. The base
    /// stands, but for a stub an event of another kind showed false, which
    /// left it; the report is what the newcomer acts on.
    pub fn contradicted_base(&self) -> &BTreeSet<EventId> {
        &self.contradicted_base
    }

    /// Reads the granted copies again, as if none had been handed: what a
    /// refresh as the device opens read of them is not taken then, so the
    /// next refresh that resolves the view in full hands them again, and
    /// the device takes them (units.md, 3.11 "Granted copies").
    pub(crate) fn read_copies_again(&mut self) {
        self.copies_handed.clear();
    }

    /// Checks the ML-DSA-65 half of the copy of `id` the log holds under
    /// `keys` (events.md, 3.3 The ML-DSA-65 half): a half that fails lets
    /// another signed copy of the event take its place when placed, as a
    /// replica keeps the first copy whose signature it verified (events.md,
    /// 2.5).
    pub(crate) fn verify_held_hybrid(&mut self, id: EventId, keys: &HybridKeys) {
        if let Some(log) = &mut self.log {
            let _ = log.verify_hybrid(id, Some(keys));
        }
    }

    /// The stub this replica's base holds for `id` in place of the unit,
    /// as the base holds it, which a space snapshot this device makes
    /// carries for a parent or head it does not hold in full: none for a
    /// stub that something the replica later held contradicted, nor for
    /// one the log no longer holds (units.md, 3.10 The space snapshot,
    /// "The base and its stubs").
    pub(crate) fn base_stub_to_pass_on(&self, id: &EventId) -> Option<&UnitStub> {
        if self.contradicted_base.contains(id) {
            return None;
        }
        let stub = self.base.as_ref()?.stubs.get(id)?;
        let held = self.log.as_ref()?.stub(*id)?;
        (stub.kind == kind::UNIT && stub.stream.is_some() && *held == stub.event_stub())
            .then_some(stub)
    }

    /// Starts from a base: its heads and stubs (units.md, "A base").
    pub(crate) fn set_base(&mut self, heads: Vec<EventId>, stubs: Vec<UnitStub>) {
        // What the log placed before is checked against the base it was
        // placed under: a unit it holds already is not placed beside a stub
        // of the new base.
        self.check_base_stubs(Vec::new(), &mut BTreeSet::new());
        self.wants_snapshot = false;
        self.snapshot_missing = false;
        self.base_unchecked = false;
        self.stood_in.clear();
        self.base.get_or_insert_with(Base::default).heads = heads;
        for stub in stubs {
            // A stub of an event the replica holds as another kind is
            // false: it is reported, and the base does not take it
            // (units.md, 3.9 "A base").
            if self
                .held_kind(stub.id)
                .is_some_and(|kind| kind != stub.kind)
            {
                self.contradicted_base.insert(stub.id);
                continue;
            }
            if let Some(log) = &mut self.log {
                log.add_stub(stub.event_stub());
            }
            if let Some(base) = &mut self.base {
                base.stubs.insert(stub.id, stub);
            }
        }
    }

    /// The kind of an event this replica holds in full, placed, pending,
    /// staged before its genesis or not yet in or out of its frame.
    fn held_kind(&self, id: EventId) -> Option<u8> {
        self.log
            .as_ref()
            .and_then(|log| log.event(id).or_else(|| log.pending_event(id)))
            .or_else(|| self.staged.get(&id))
            .or_else(|| self.undecided.iter().find(|e| e.id() == id))
            .map(Event::kind)
    }

    /// Whether a stub of a unit in this replica's base names `id`, and the
    /// replica neither holds that event in full nor dropped it: an event of
    /// another kind with that ID shows the stub false, and is taken
    /// (units.md, 3.9 "A base").
    pub(crate) fn base_stub_belied(&self, id: EventId) -> bool {
        self.base
            .as_ref()
            .and_then(|base| base.stubs.get(&id))
            .is_some_and(|stub| stub.kind == kind::UNIT)
            && self.held_kind(id).is_none()
            && !self.log.as_ref().is_some_and(|log| log.is_dropped(id))
    }

    /// Voids a base stub that an event of another kind showed false: it
    /// leaves the base and the log, what was placed on it waits again for
    /// the event, and it is reported as the snapshot sender's `BadStub`.
    fn void_base_stub(&mut self, id: EventId) {
        if let Some(base) = &mut self.base {
            base.stubs.remove(&id);
        }
        self.contradicted_base.insert(id);
        self.base_voided.insert(id);
        self.retract_base_stubs([id]);
    }

    /// The base stubs voided since the last call: the device then stores
    /// its base's stubs again, without them.
    pub(crate) fn take_base_voided(&mut self) -> BTreeSet<EventId> {
        std::mem::take(&mut self.base_voided)
    }

    /// Whether the merged view gives this device, or its person, a grant
    /// in force "with history" (units.md, 3.9 "A base", "Entitled to the
    /// past"). A grant that waits, a member removed and a grant "from now
    /// on" give none; concurrent states are "with history" only if each
    /// is (roster.md, "The roster at a place").
    fn sees_entitled_to_past(&self, me: &Me) -> bool {
        if self.level_of(&me.device).is_none() {
            return false;
        }
        [
            Some(MemberRef::device(me.device)),
            me.person.map(MemberRef::person),
        ]
        .into_iter()
        .flatten()
        .any(|member| {
            self.roster
                .state(&member)
                .is_some_and(|state| state.history == frasil_space::HistoryMode::WithHistory)
        })
    }

    /// Whether the device is entitled to the space's past in the view the
    /// last refresh resolved: a stub of its base then gives way to its
    /// unit as the unit is placed ([`Self::release_base_stubs`]).
    pub(crate) fn entitled_to_past(&self) -> bool {
        self.entitled_to_past
    }

    /// Stands the stub in again for each unit of `placed` that a stub of
    /// the base stands for and that must not take the stub's place: a
    /// unit that waited for its past is placed by the log once that past
    /// arrives, and the device may by then be entitled no more, or a unit
    /// of that past may have been placed that it holds no key for, which
    /// is placed as at a replica without a base. The unit is checked as one
    /// that arrives is ([`Self::place`]): kept back, it is not kept, its
    /// record is deleted, and what was placed on it stays placed, on the
    /// stub. Returns the units kept back (units.md, 3.9 "A base",
    /// "Entitled to the past").
    fn keep_back_base_stubs(
        &mut self,
        placed: &[EventId],
        opening: &mut BTreeSet<EventId>,
    ) -> BTreeSet<EventId> {
        let mut kept_back = BTreeSet::new();
        let placed: Vec<Event> = match (&self.base, &self.log) {
            (Some(base), Some(log)) => placed
                .iter()
                .filter(|id| {
                    base.stubs
                        .get(*id)
                        .is_some_and(|stub| stub.kind == kind::UNIT)
                })
                .filter_map(|id| log.event(*id).cloned())
                .collect(),
            _ => return kept_back,
        };
        for unit in placed {
            let id = unit.id();
            let released = self.entitled_to_past && !self.before_kept_checkpoint(&id);
            let keyless = if released {
                self.lacks_key_within(&unit, opening)
            } else {
                None
            };
            if released && keyless.is_none() {
                continue;
            }
            let (Some(base), Some(log)) = (&self.base, &mut self.log) else {
                break;
            };
            let Some(stub) = base.stubs.get(&id) else {
                continue;
            };
            if log.stand_in(stub.event_stub()).is_none() {
                continue;
            }
            self.statuses.remove(&id);
            self.dropped_pending.push(id);
            if let Some(keyless) = keyless {
                self.stubs_keyless.insert(id, keyless);
            }
            self.appendable = None;
            self.citable = None;
            self.walked = None;
            kept_back.insert(id);
        }
        kept_back
    }

    /// Checks against the stubs of the base every unit the log placed
    /// beside its stub since the last check, whichever call placed it: as
    /// it arrived, once its past arrived, from a witness at a partial
    /// replica, by a `Path`, on a carried stub or a dropped parent. The log
    /// notes each one as it places it ([`Log::take_placed_beside_stubs`]),
    /// so the check needs no caller to say what it placed. A unit keeps its
    /// stub unless the device is entitled to the space's past and holds a
    /// key that opens it and each unit placed in its past
    /// ([`Self::keep_back_base_stubs`]), and takes the stub's place
    /// otherwise ([`Self::release_base_stubs`]). It runs before each
    /// judgement ([`Self::refresh_once`]), so no unit is judged beside its
    /// stub unchecked, and at the end of each call that returns what it
    /// placed, so that `placed`, returned without the units kept back,
    /// names only what the log holds (units.md, 3.9 "A base", "Entitled to
    /// the past").
    fn check_base_stubs(
        &mut self,
        mut placed: Vec<EventId>,
        opening: &mut BTreeSet<EventId>,
    ) -> Vec<EventId> {
        let mut kept_back = BTreeSet::new();
        // A unit stood in again takes back what rests on it, and places
        // again what lacks nothing: another unit among those is checked in
        // turn.
        while let Some(log) = self.log.as_mut() {
            let beside = log.take_placed_beside_stubs();
            if beside.is_empty() || self.base.is_none() {
                break;
            }
            kept_back.extend(self.keep_back_base_stubs(&beside, opening));
        }
        if !kept_back.is_empty() {
            placed.retain(|id| !kept_back.contains(id));
        }
        self.release_base_stubs();
        placed
    }

    /// Drops from the base each stub whose unit is now placed, at a device
    /// entitled to the space's past: the unit takes the stub's place, and
    /// the log keeps the unit alone, as a replica that never held the stub
    /// does (units.md, 3.9 "A base", "Entitled to the past"). So does a
    /// stub something contradicted, a unit that differs from it or another
    /// signer's stub: the unit settles what the event is, and the stub
    /// stays reported ([`Self::contradicted_base`]).
    fn release_base_stubs(&mut self) {
        if !self.entitled_to_past {
            return;
        }
        let (Some(base), Some(log)) = (&mut self.base, &mut self.log) else {
            return;
        };
        let released: Vec<EventId> = base
            .stubs
            .values()
            .filter(|stub| log.event(stub.id).is_some())
            .map(|stub| stub.id)
            .collect();
        if released.is_empty() {
            return;
        }
        for id in &released {
            base.stubs.remove(id);
            self.stubs_shown.remove(id);
            self.stubs_named.remove(id);
            self.stubs_keyless.remove(id);
            self.stood_in.remove(id);
        }
        log.retract_stubs(released.iter().copied());
        self.base_released.extend(released);
        // A view on the units in place of their stubs: nothing kept of the
        // last resolution applies.
        self.appendable = None;
        self.citable = None;
        self.walked = None;
    }

    /// The base stubs released since the last call: the device then stores
    /// its base's stubs again, without them.
    pub(crate) fn take_base_released(&mut self) -> BTreeSet<EventId> {
        std::mem::take(&mut self.base_released)
    }

    /// The stubs of this replica's base that a notice's principal does not
    /// count: those whose unit the replica has not seen since it opened,
    /// and those a signed source contradicted (keys.md, 3.4 Notices and
    /// space principals; units.md, 3.9 "A base").
    pub(crate) fn unshown_base_stubs(&self) -> BTreeSet<EventId> {
        let mut out: BTreeSet<EventId> = self
            .base
            .iter()
            .flat_map(|base| base.stubs.keys())
            .filter(|id| !self.stubs_shown.contains(id))
            .copied()
            .collect();
        out.extend(self.contradicted_base.iter().copied());
        out
    }

    /// Notes the events of this log that events of other logs the device
    /// holds name in their sealed refs: those of them that stubs of the
    /// base stand for, the replica asks for ([`Self::stubs_asked`]).
    pub(crate) fn set_named_elsewhere(&mut self, named: &BTreeSet<EventId>) {
        let Some(base) = &self.base else {
            self.stubs_named.clear();
            return;
        };
        self.stubs_named = named
            .iter()
            .filter(|id| base.stubs.contains_key(id))
            .copied()
            .collect();
    }

    /// The stubs of the base that an event of another log names and that
    /// the replica asks for (units.md, 3.9 "A base", "Named elsewhere"):
    /// stubs of units, whose event it does not hold in full and did not
    /// forget, whose unit it has not seen, and that no signed source
    /// contradicted. At a device entitled to the space's past, every stub
    /// of a unit it does not hold in full and did not forget, seen or not,
    /// contradicted or not ("Entitled to the past").
    pub fn stubs_asked(&self) -> Vec<EventId> {
        let mut asked: Vec<EventId> = self
            .stubs_named
            .iter()
            .filter(|id| self.asks_for(id))
            .copied()
            .collect();
        // At a device entitled to the space's past, every unit a stub of
        // the base stands for (units.md, 3.9 "A base", "Entitled to the
        // past").
        if self.entitled_to_past
            && let Some(base) = &self.base
        {
            asked.extend(
                base.stubs
                    .keys()
                    .filter(|id| !self.stubs_named.contains(id) && self.asks_released(id)),
            );
        }
        asked
    }

    /// Whether the replica asks for this event although a stub of its base
    /// stands for it ([`Self::stubs_asked`]).
    pub(crate) fn asks_for(&self, id: &EventId) -> bool {
        self.asks_released(id)
            || self.stubs_named.contains(id)
                && self.stub_unheld(id)
                && !self.stubs_shown.contains(id)
                && !self.contradicted_base.contains(id)
    }

    /// Whether the replica asks for a unit a stub of its base stands for
    /// because the device is entitled to the space's past: one it does not
    /// hold in full and did not forget. A unit seen before, while the
    /// device was not entitled, was not kept, and is asked for again; so
    /// is one whose stub something contradicted, which the unit settles.
    /// A unit that reached the device while it held no key for it, or for
    /// a unit in its past, is asked for again only once the device holds a
    /// key for that unit that it did not hold then, and a unit before the
    /// kept checkpoint is not asked for.
    fn asks_released(&self, id: &EventId) -> bool {
        self.entitled_to_past
            && self.stub_unheld(id)
            && !self.before_kept_checkpoint(id)
            && self
                .stubs_keyless
                .get(id)
                .is_none_or(|(unit, key, then)| self.holds_new_key_for(unit, key, *then))
    }

    /// Checks `event`, a unit of this space, against the stub of its base
    /// that names it, if one does: a stub whose author, `seq`, kind or cuts
    /// differ from the unit's is reported as the snapshot sender's
    /// `BadStub` ([`Self::contradicted_base`]), and one that matches is
    /// shown true, so a notice's principal counts it from then on (keys.md,
    /// 3.4). The base keeps the stub either way, and nothing is placed
    /// (units.md, 3.9 "A base", "Provisional"). Returns whether the check
    /// changed what the replica holds of its base, so the space must be
    /// judged again.
    pub(crate) fn check_base_stub(&mut self, event: &Event) -> bool {
        let Some(stub) = self
            .base
            .as_ref()
            .and_then(|base| base.stubs.get(&event.id()))
        else {
            return false;
        };
        let changed = if stub_differs(stub, event) {
            self.contradicted_base.insert(event.id())
        } else {
            self.stubs_shown.insert(event.id())
        };
        if changed {
            self.appendable = None;
        }
        changed
    }

    /// Whether a stub of the base stands for a unit whose event the
    /// replica does not hold in full, did not forget and, at a partial
    /// replica, does not hold as a witness: a witnessed unit is here, and
    /// is placed from the witness once the replica opens its stream
    /// (units.md, 3.15 Partial replicas). Such a unit that reaches the
    /// replica is checked against the stub, asked for or not
    /// ([`Self::check_base_stub`]).
    pub(crate) fn stub_unheld(&self, id: &EventId) -> bool {
        self.base
            .as_ref()
            .and_then(|base| base.stubs.get(id))
            .is_some_and(|stub| stub.kind == kind::UNIT)
            && self.held_kind(*id).is_none()
            && !self
                .log
                .as_ref()
                .is_some_and(|log| log.is_dropped(*id) || log.witnessed(*id).is_some())
    }

    /// Whether the unit a stub of the base stands for lies before the
    /// checkpoint this replica keeps (roster.md, 3.15.6): the replica
    /// forgot that past, or started after it, and asks for nothing of it.
    /// Read from the stub as [`Self::placed_in_forgotten_past`] reads a
    /// unit from its parents: the kept checkpoint's record places the
    /// author at that `seq`, and the kept checkpoint's cuts reach every cut
    /// the stub carries, which are those the unit's parents gave it
    /// (units.md, 2.10 Stubs). The log's own order cannot tell it, where
    /// the replica holds none of the events that cite the unit.
    fn before_kept_checkpoint(&self, id: &EventId) -> bool {
        let (Some(log), Some(kept)) = (self.log.as_ref(), self.kept_checkpoint_id()) else {
            return false;
        };
        let Some(stub) = self.base.as_ref().and_then(|base| base.stubs.get(id)) else {
            return false;
        };
        let Some(record) = self.checkpoints.records.get(&kept) else {
            return false;
        };
        record.places(&stub.author, stub.seq)
            && log
                .cuts_reach(kept)
                .is_ok_and(|reached| stub.cuts.iter().all(|cut| reached.contains(cut)))
    }

    /// Whether the device holds a key that opens the sealed part of unit
    /// `id`, whose key reference is `key`: the content key of the state it
    /// names, or in a restricted space the key of its own state and its
    /// parent's (ext-restricted-spaces.md, 2.2), or the unit's body key
    /// handed over.
    fn holds_key_for(&self, id: &EventId, key: &[u8]) -> bool {
        self.object_key(key).is_some() || self.body_key(id).is_some()
    }

    /// The keys the device holds for unit `id`, whose key reference is
    /// `key` ([`Self::holds_key_for`]): which content key of the state the
    /// reference names, and how many body keys of the unit.
    fn keys_for(&self, id: &EventId, key: &[u8]) -> KeysFor {
        let state = match self.object_key(key) {
            None => 0,
            Some((_, true)) => 1,
            Some((_, false)) => 2,
        };
        let bodies = self.bodies.get(id).map_or(0, Vec::len)
            + usize::from(self.opened_bodies.contains_key(id))
            + usize::from(self.top_up_keys.contains_key(id));
        (state, bodies)
    }

    /// Whether the device holds a key for unit `id` that it did not hold
    /// when it held `then`: a content key of the state where it held none,
    /// one it derived where it held one received whole, or one more body
    /// key of the unit.
    fn holds_new_key_for(&self, id: &EventId, key: &[u8], then: KeysFor) -> bool {
        let (state, bodies) = self.keys_for(id, key);
        state > then.0 || bodies > then.1
    }

    /// A unit's key reference, when no key the device holds opens the
    /// unit's seal, so that the unit, placed, would be held (keys.md, 3.15
    /// Reading a unit's key reference; units.md, 3.2 A unit, at a member,
    /// steps 12 and 13): it holds no key of the state the reference names,
    /// or a provisional one under which the seal does not open, and no
    /// body key handed over that the seal commits to. `None` for a unit
    /// that does not read, or that a key the device holds refuses for
    /// good, which is judged as it stands.
    fn lacks_key_of(&self, event: &Event) -> Option<Vec<u8>> {
        let unit = Unit::from_event(event.clone()).ok()?;
        let system = self.system_stream.as_ref();
        let sealed = |opened: Result<frasil_units::Inner, UnitError>| {
            opened.is_err_and(|class| class.shared() == Some(ErrorClass::Sealed))
        };
        let under_state = self
            .object_key(&unit.body.key)
            .is_none_or(|(key, provisional)| sealed(unit.open_with(&key, provisional, system)));
        let handed = self.bodies.get(&event.id()).map_or(&[][..], Vec::as_slice);
        (under_state && sealed(unit.open_handed(handed, system))).then_some(unit.body.key)
    }

    /// The unit the device holds no key for, with its key reference: the
    /// unit `event` itself, or a unit placed in its past. Only events not
    /// judged valid are walked, since an event with such a unit in its past
    /// is held (roster.md, 3.9 Space events a replica cannot open). Nor are
    /// the placed events of `opening`, which an earlier walk of the same
    /// call to [`Self::place`] found to have no such unit; a walk that finds
    /// none adds the placed events it read.
    fn lacks_key_within(&self, event: &Event, opening: &mut BTreeSet<EventId>) -> Option<Keyless> {
        if let Some(key) = self.lacks_key_of(event) {
            let keys = self.keys_for(&event.id(), &key);
            return Some((event.id(), key, keys));
        }
        let log = self.log.as_ref()?;
        let mut seen = BTreeSet::new();
        let mut walked = Vec::new();
        let mut next: Vec<EventId> = event.parents().to_vec();
        while let Some(id) = next.pop() {
            if opening.contains(&id)
                || !seen.insert(id)
                || matches!(self.statuses.get(&id), Some(Status::Valid(_)))
            {
                continue;
            }
            let Some(parent) = log.event(id) else {
                continue;
            };
            if parent.kind() == kind::UNIT
                && let Some(key) = self.lacks_key_of(parent)
            {
                let keys = self.keys_for(&id, &key);
                return Some((id, key, keys));
            }
            walked.push(id);
            next.extend(parent.parents().iter().copied());
        }
        // Each is placed, so nothing more enters its past in this call.
        opening.extend(walked);
        if log.contains(event.id()) {
            opening.insert(event.id());
        }
        None
    }

    /// Counts the snapshot's list events at its base.
    pub(crate) fn set_base_lists(&mut self, placed: &[EventId]) {
        if let Some(base) = &mut self.base {
            base.lists = placed.iter().copied().collect();
        }
    }

    /// A device's administrator slot in the merged view.
    pub(crate) fn slot_of(&self, device: &DeviceId) -> Option<&crate::skeleton::SlotInfo> {
        self.slots.by_device.get(device)
    }

    /// The device whose administrator slot `slot` is in the merged view.
    pub(crate) fn slot_device(&self, slot: frasil_peers::body::SlotId) -> Option<DeviceId> {
        self.slots
            .by_device
            .iter()
            .find(|(_, info)| info.slot == slot)
            .map(|(device, _)| *device)
    }

    /// The pseudonym enrolled in a slot, if any.
    pub(crate) fn enrolled(&self, slot: &frasil_peers::body::SlotId) -> Option<DeviceId> {
        self.slots.enrolled.get(slot).copied()
    }

    pub(crate) fn slot_holder(&self, pseudonym: &DeviceId) -> Option<(EventId, Option<DeviceId>)> {
        self.slots.holders.get(pseudonym).copied()
    }

    /// The skeleton heads of the view this device may cite.
    /// The skeleton's heads a pseudonym whose previous event is `prev`
    /// cites: among them, the checkpoint the device follows and the events
    /// after it, and `prev` whatever it is; the checkpoint itself when none
    /// reaches it (roster.md, 3.15.7, "Following"). Never a late event but
    /// through `prev`, nor an event after a checkpoint the device builds on
    /// no event of ([`Self::skeleton_heads`]).
    pub(crate) fn skeleton_heads_after(&self, prev: Option<EventId>) -> Vec<EventId> {
        let heads = self.skeleton_heads();
        match &self.log {
            Some(log) => {
                crate::checkpoints::fence(log, self.checkpoints.facts.following, prev, heads)
            }
            None => heads,
        }
    }

    /// The skeleton events maximal among those the device may cite and
    /// that reach no checkpoint it builds on no event of: a pseudonym's
    /// event votes as its device's does (peers.md, "The administrator's
    /// duties"), and a twin's parents hold every skeleton event of its
    /// roster event's past (peers.md, "The twin"), which reaches none.
    pub(crate) fn skeleton_heads(&self) -> Vec<EventId> {
        let Some(log) = &self.log else {
            return Vec::new();
        };
        let citable = self.citable_view(log).0;
        let avoided = self.checkpoints.facts.avoided();
        crate::skeleton::skeleton_heads(log, &citable, |id| self.clear(log, &avoided, id))
    }

    /// Sets the system stream from a signed source before the genesis
    /// opens: a space snapshot.
    pub(crate) fn set_system_stream(&mut self, stream: StreamId) {
        self.system_stream.get_or_insert(stream);
    }

    /// The object a locator names: located, or in the store by its ID with
    /// its locator not yet known.
    fn held_object(&self, locator: &Locator) -> Option<&HeldObject> {
        self.objects
            .get(locator)
            .or_else(|| self.unlocated.get(&object_id(locator)))
    }

    /// The object a locator names, for a change: one in the store by its
    /// ID moves under the locator.
    fn held_object_mut(&mut self, locator: Locator) -> &mut HeldObject {
        if !self.objects.contains_key(&locator)
            && let Some(object) = self.unlocated.remove(&object_id(&locator))
        {
            self.objects.insert(locator, object);
        }
        self.objects.entry(locator).or_default()
    }

    /// Keeps part of an object: its header, or a chunk. A chunk the store
    /// holds is noted, and its bytes stay there.
    pub(crate) fn keep_object(
        &mut self,
        locator: Locator,
        header: Option<Vec<u8>>,
        chunk: Option<(u64, Vec<u8>)>,
    ) {
        let at_rest = self.chunks_at_rest;
        let held = self.held_object_mut(locator);
        if header.is_some() {
            held.header = header;
        }
        if let Some((index, bytes)) = chunk {
            if at_rest {
                held.stored.insert(index);
            } else {
                held.chunks.insert(index, bytes);
            }
            held.checked = false;
        }
    }

    /// [`keep_object`](Self::keep_object) for a part as sync or a writer
    /// hands it over: a chunk the store holds is only noted, and not
    /// copied.
    pub(crate) fn keep_part(&mut self, part: &crate::snapshots::ObjectPart) {
        let at_rest = self.chunks_at_rest;
        let held = self.held_object_mut(part.locator);
        if let Some(header) = &part.header {
            held.header = Some(header.clone());
        }
        if at_rest {
            held.stored.insert(part.index);
        } else {
            held.chunks.insert(part.index, part.chunk.clone());
        }
        held.checked = false;
    }

    /// Whether bytes held as an object hash to its locator (units.md,
    /// "Reading an object", step 0). Bytes that do not were sent by a party
    /// that is not the object's writer: the replica forgets them, so that
    /// the object is missing and fetched again, and the device deletes
    /// their records ([`take_forgotten_objects`](Self::take_forgotten_objects)).
    fn is_object(&mut self, locator: &Locator, bytes: &[u8]) -> bool {
        if frasil_crypto::primitives::sha256(&[bytes]) == locator[32..] {
            return true;
        }
        if let Some(stored) = self.forget_object(locator) {
            self.forgotten_objects.push((*locator, stored));
        }
        false
    }

    /// The objects the replica forgot because their bytes did not hash to
    /// their locators, or because they were fresh states that did not
    /// load, with the indices of the chunks the store held.
    pub(crate) fn take_forgotten_objects(&mut self) -> Vec<(Locator, BTreeSet<u64>)> {
        std::mem::take(&mut self.forgotten_objects)
    }

    /// The header bytes held of an object, by its locator or its ID.
    pub(crate) fn object_header(&self, locator: &Locator) -> Option<&[u8]> {
        self.held_object(locator)?.header.as_deref()
    }

    /// Forgets what the replica holds of an object, header and chunks, by
    /// its locator and its ID: the object is missing again. Returns the
    /// indices of its chunks the store held, whose records the device
    /// deletes, or `None` when it held nothing of it.
    pub(crate) fn forget_object(&mut self, locator: &Locator) -> Option<BTreeSet<u64>> {
        let located = self.objects.remove(locator);
        let unlocated = self.unlocated.remove(&object_id(locator));
        if located.is_none() && unlocated.is_none() {
            return None;
        }
        Some(
            located
                .into_iter()
                .chain(unlocated)
                .flat_map(|object| object.stored)
                .collect(),
        )
    }

    /// The indices of an object's chunks the store holds, by its locator
    /// and its ID, as [`forget_object`](Self::forget_object) returns them,
    /// with nothing forgotten: `None` when the replica holds nothing of
    /// it.
    pub(crate) fn object_stored(&self, locator: &Locator) -> Option<BTreeSet<u64>> {
        let located = self.objects.get(locator);
        let unlocated = self.unlocated.get(&object_id(locator));
        if located.is_none() && unlocated.is_none() {
            return None;
        }
        Some(
            located
                .into_iter()
                .chain(unlocated)
                .flat_map(|object| object.stored.iter().copied())
                .collect(),
        )
    }

    /// Notes that an object's stored bytes hash to its locator.
    pub(crate) fn mark_checked(&mut self, locator: &Locator) {
        if let Some(object) = self.objects.get_mut(locator) {
            object.checked = true;
        }
    }

    /// Whether an object's stored bytes were found to hash to its locator
    /// since a part was last kept.
    pub(crate) fn is_checked(&self, locator: &Locator) -> bool {
        self.objects
            .get(locator)
            .is_some_and(|object| object.checked)
    }

    /// Keeps an object the store holds, read at load: its header and the
    /// indices of its chunks there, under its ID until its locator is
    /// needed.
    pub(crate) fn keep_stored_object(
        &mut self,
        id: [u8; 32],
        header: Vec<u8>,
        stored: BTreeSet<u64>,
    ) {
        self.unlocated.insert(
            id,
            HeldObject {
                header: Some(header),
                stored,
                ..HeldObject::default()
            },
        );
    }

    /// Whether chunks stay in the store once kept: `false` for a log kept
    /// in memory only, whose chunks the device reads back first.
    pub(crate) fn set_chunks_at_rest(&mut self, at_rest: bool) {
        self.chunks_at_rest = at_rest;
    }

    /// An object's stored bytes, if every part is held here in memory. An
    /// object whose locator is not yet known answers only if its bytes hash
    /// to this one.
    pub(crate) fn object(&self, locator: &Locator) -> Option<Vec<u8>> {
        if let Some(object) = self.objects.get(locator) {
            return object.bytes();
        }
        let bytes = self.unlocated.get(&object_id(locator))?.bytes()?;
        (frasil_crypto::primitives::sha256(&[&bytes])[..] == locator[32..]).then_some(bytes)
    }

    /// Whether [`object`](Self::object) reads an object's bytes, without
    /// copying those of an object held under its locator.
    fn object_in_memory(&self, locator: &Locator) -> bool {
        match self.objects.get(locator) {
            Some(object) => object.in_memory(),
            None => self.object(locator).is_some(),
        }
    }

    /// [`object`](Self::object), for a refresh: an object whole in the
    /// store is noted, for the device to read back.
    fn object_or_want(&mut self, locator: &Locator) -> Option<Vec<u8>> {
        let bytes = self.object(locator);
        if bytes.is_none() && self.holds_object(locator) && !self.is_held(locator) {
            self.wanted_at_rest.insert(*locator);
        }
        bytes
    }

    /// Reads the record objects of the checkpoints the last judgement
    /// found, from what the replica holds; one whose chunks are in the store
    /// is noted for the device to read back. Returns whether one was read
    /// that was not before.
    fn gather_records(&mut self) -> bool {
        let wanted: Vec<_> = self
            .checkpoints
            .facts
            .every_part()
            .filter(|(id, part)| self.needs_record_read(**id, part))
            .map(|(id, part)| (*id, part.clone()))
            .collect();
        let mut read = false;
        for (id, part) in wanted {
            let Some(request) = self.record_request(id, &part) else {
                continue;
            };
            // A summary can be upgraded only from the stored object.
            if self
                .checkpoints
                .record_reads
                .get(&id)
                .is_some_and(|read| matches!(read.outcome, frasil_space::RecordObject::Summary(_)))
            {
                self.wanted_at_rest.insert(part.locator);
                continue;
            }
            let Some(object) = self.held_object(&part.locator) else {
                continue;
            };
            let Some(header) = object.header.as_deref() else {
                continue;
            };
            let mut reader = frasil_units::record_reader::RecordObjectReader::new(
                header,
                &self.space,
                request.key(),
                &request.binding,
            );
            let mut sink = frasil_space::RecordStream::new(request.mode);
            let count = reader.chunk_count().unwrap_or(0);
            if (0..count).any(|i| !object.chunks.contains_key(&i)) {
                if self.holds_object(&part.locator) {
                    self.wanted_at_rest.insert(part.locator);
                }
                continue;
            }
            for (&index, sealed) in &object.chunks {
                reader.feed(index, sealed, &mut sink);
            }
            let result =
                frasil_units::record::RecordRead::finish(reader, sink, &part, request.handed);
            let opened = !matches!(result.outcome, frasil_space::RecordObject::Missing);
            self.keep_record_read(id, result);
            read |= opened;
        }
        read
    }

    /// Prepares a record read without giving provisional plaintext to judgement.
    pub(crate) fn record_request(
        &self,
        id: EventId,
        part: &frasil_space::CheckpointPart,
    ) -> Option<RecordRequest> {
        let event = self
            .log
            .as_ref()?
            .event(id)
            .or_else(|| self.checkpoints.envelopes.iter().find(|e| e.id() == id))?;
        let key = self.secrets.get(&id).and_then(|s| s.content.clone());
        let handed = key.is_none() && self.checkpoints.object_keys.contains_key(&id);
        let key = key.or_else(|| self.checkpoints.object_keys.get(&id).cloned());
        let log = self.log.as_ref()?;
        let complete = log.past(id).iter().chain([&id]).all(|id| {
            log.event(*id)
                .is_some_and(|event| event.parents().iter().all(|p| log.contains(*p)))
        });
        let follows_kept = self.checkpoints.kept.as_ref().is_some_and(|kept| {
            if id == kept.checkpoint || log.follows(id, kept.checkpoint) != Ok(true) {
                return false;
            }
            let mut pending = vec![id];
            let mut seen = BTreeSet::new();
            while let Some(id) = pending.pop() {
                if id == kept.checkpoint || !seen.insert(id) {
                    continue;
                }
                let Some(event) = log.event(id) else {
                    return false;
                };
                pending.extend(event.parents());
            }
            true
        });
        let build = self.checkpoints.kept_id == Some(id) || !(complete || follows_kept);
        Some(RecordRequest {
            id,
            part: part.clone(),
            binding: frasil_units::record::RecordBinding {
                checkpoint: frasil_keys::SelfRef::new(*event.author(), event.seq()),
                locator: part.locator,
                size: part.size,
                digest: part.digest,
            },
            key,
            handed,
            store_only: self
                .checkpoints
                .record_reads
                .get(&id)
                .is_some_and(|read| matches!(read.outcome, frasil_space::RecordObject::Summary(_))),
            mode: if build {
                frasil_space::RecordMode::Build
            } else {
                frasil_space::RecordMode::Summary
            },
        })
    }

    /// Record reads needed from one stored object.
    pub(crate) fn stored_record_requests(&self, locator: &Locator) -> Vec<RecordRequest> {
        self.checkpoints
            .facts
            .every_part()
            .filter(|(id, part)| part.locator == *locator && self.needs_record_read(**id, part))
            .filter_map(|(id, part)| self.record_request(*id, part))
            .collect()
    }

    fn needs_record_read(&self, id: EventId, part: &frasil_space::CheckpointPart) -> bool {
        let Some(read) = self.checkpoints.record_reads.get(&id) else {
            return true;
        };
        read.part != *part
            || matches!(read.outcome, frasil_space::RecordObject::Missing)
            || (matches!(read.outcome, frasil_space::RecordObject::Summary(_))
                && !self.checkpoints.records.contains_key(&id)
                && self
                    .record_request(id, part)
                    .is_some_and(|request| matches!(request.mode, frasil_space::RecordMode::Build)))
    }

    /// Publishes only a finished read.
    pub(crate) fn keep_record_read(&mut self, id: EventId, read: frasil_units::record::RecordRead) {
        if read.object_outcome == frasil_units::RecordObjectOutcome::NotTheObject
            && let Some(stored) = self.forget_object(&read.part.locator)
        {
            self.forgotten_objects.push((read.part.locator, stored));
        }
        if matches!(
            read.outcome,
            frasil_space::RecordObject::Read(_) | frasil_space::RecordObject::Summary(_)
        ) {
            self.locate(read.part.locator);
            self.mark_checked(&read.part.locator);
        }
        if matches!(read.outcome, frasil_space::RecordObject::Missing) {
            self.checkpoints.record_reads.remove(&id);
        } else {
            self.checkpoints.record_reads.insert(id, read);
        }
    }

    /// Whether a record object the last judgement lacked is held now, so
    /// that the view is judged again with it.
    fn records_arrived(&mut self) -> bool {
        let arrived = self.checkpoints.facts.active && self.gather_records();
        if arrived {
            self.appendable = None;
        }
        arrived
    }

    /// The objects a refresh needed whose chunks are in the store.
    pub(crate) fn take_wanted_at_rest(&mut self) -> BTreeSet<Locator> {
        std::mem::take(&mut self.wanted_at_rest)
    }

    /// The header and the chunk indices the store holds of an object whole
    /// there, by its locator or its ID.
    pub(crate) fn stored_parts(&self, locator: &Locator) -> Option<(Vec<u8>, Vec<u64>)> {
        let object = self.held_object(locator)?;
        if object.held || !object.is_whole() {
            return None;
        }
        let header = object.header.clone()?;
        Some((header, object.stored.iter().copied().collect()))
    }

    /// Whether the replica holds an object's header, and not yet the key of
    /// the state the header names: the object opens once that key arrives.
    #[cfg(feature = "adapter-blobs")]
    pub(crate) fn object_awaits_key(&self, locator: &Locator) -> bool {
        self.held_object(locator)
            .and_then(|object| object.header.as_deref())
            .and_then(|header| frasil_units::objects::Header::read(header).ok())
            .is_some_and(|read| self.object_key(&read.key_reference).is_none())
    }

    /// Whether the replica holds a unit of the stream that it cannot open
    /// until a key arrives (`Sealed`).
    #[cfg(feature = "adapter-blobs")]
    pub(crate) fn stream_awaits_keys(&self, stream: &StreamId) -> bool {
        self.statuses.iter().any(|(id, status)| {
            matches!(status, Status::Void { class, .. } if class.name() == "Sealed")
                && self.unit_stream(id).as_ref() == Some(stream)
        })
    }

    /// Borrows a single sealed chunk without collecting the object.
    pub(crate) fn record_chunk(&self, locator: &Locator, index: u64) -> Option<&[u8]> {
        self.held_object(locator)?
            .chunks
            .get(&index)
            .map(Vec::as_slice)
    }

    /// The indices of parts to stream, including any extra stored parts.
    pub(crate) fn record_indices(&self, locator: &Locator, store_only: bool) -> Vec<u64> {
        let Some(object) = self.held_object(locator) else {
            return Vec::new();
        };
        let mut indices = object.stored.clone();
        if !store_only {
            indices.extend(object.chunks.keys());
        }
        indices.into_iter().collect()
    }

    /// The chunks held in memory of an object, by index.
    pub(crate) fn chunks_in_memory(&self, locator: &Locator) -> BTreeMap<u64, Vec<u8>> {
        self.held_object(locator)
            .map(|object| object.chunks.clone())
            .unwrap_or_default()
    }

    /// [`chunks_in_memory`](Self::chunks_in_memory) in a range of indices
    /// alone, copying no other.
    pub(crate) fn chunks_in_memory_in(
        &self,
        locator: &Locator,
        range: core::ops::Range<u64>,
    ) -> BTreeMap<u64, Vec<u8>> {
        self.held_object(locator)
            .map(|object| {
                object
                    .chunks
                    .range(range)
                    .map(|(index, chunk)| (*index, chunk.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Takes chunks read back from the store into memory, for a refresh
    /// that needs the object.
    pub(crate) fn fill_chunks(&mut self, locator: &Locator, chunks: BTreeMap<u64, Vec<u8>>) {
        let object = match self.objects.get_mut(locator) {
            Some(object) => Some(object),
            None => self.unlocated.get_mut(&object_id(locator)),
        };
        if let Some(object) = object {
            object.chunks.extend(chunks);
        }
    }

    /// Every object with chunks in the store: its locator, or its ID
    /// followed by zeros while the locator is not known, with the indices.
    #[cfg_attr(not(feature = "ext-guests"), allow(dead_code))]
    pub(crate) fn stored_chunks(&self) -> Vec<(Locator, Vec<u64>)> {
        let located = self
            .objects
            .iter()
            .map(|(locator, object)| (*locator, object));
        let unlocated = self.unlocated.iter().map(|(id, object)| {
            let mut locator = [0; 64];
            locator[..32].copy_from_slice(id);
            (locator, object)
        });
        located
            .chain(unlocated)
            .filter(|(_, object)| !object.stored.is_empty())
            .map(|(locator, object)| (locator, object.stored.iter().copied().collect()))
            .collect()
    }

    /// Drops the chunks in memory that the store holds too.
    pub(crate) fn release_chunks(&mut self) {
        for object in self.objects.values_mut().chain(self.unlocated.values_mut()) {
            let stored = &object.stored;
            object.chunks.retain(|index, _| !stored.contains(index));
        }
    }

    /// Stops noting chunks as stored: the log is kept in memory only from
    /// now on, with the chunks read back.
    #[cfg_attr(not(feature = "ext-guests"), allow(dead_code))]
    pub(crate) fn unstore_chunks(&mut self) {
        for object in self.objects.values_mut().chain(self.unlocated.values_mut()) {
            object.stored.clear();
        }
        self.chunks_at_rest = false;
    }

    /// The objects the store holds whose locator is not yet known, by ID.
    pub(crate) fn unlocated(&self) -> Vec<[u8; 32]> {
        self.unlocated.keys().copied().collect()
    }

    /// Gives an object found in the store its locator, once its bytes were
    /// read and hashed.
    pub(crate) fn locate(&mut self, locator: Locator) {
        if let Some(object) = self.unlocated.remove(&object_id(&locator)) {
            self.objects.entry(locator).or_insert(object);
        }
    }

    /// Whether an object's locator is known.
    pub(crate) fn is_located(&self, locator: &Locator) -> bool {
        self.objects.contains_key(locator)
    }

    /// Whether the replica holds anything of an object of this ID, under
    /// any locator: its header or a chunk, in memory or in the store.
    pub(crate) fn knows_object_id(&self, id: &[u8; 32]) -> bool {
        self.unlocated.contains_key(id)
            || self.objects.keys().any(|locator| locator[..32] == id[..])
    }

    /// Marks an object as one the application holds, or no longer holds
    /// (at-rest.md, "Held objects").
    pub(crate) fn mark_held(&mut self, locator: Locator, held: bool) {
        self.held_object_mut(locator).held = held;
    }

    /// Whether the application holds an object's plaintext (at-rest.md,
    /// "Held objects").
    pub fn is_held(&self, locator: &Locator) -> bool {
        self.held_object(locator).is_some_and(|object| object.held)
    }

    /// Drops an object's chunks held here, keeping its header: the
    /// application holds the plaintext now.
    pub(crate) fn drop_chunks(&mut self, locator: &Locator) {
        if let Some(object) = self.objects.get_mut(locator) {
            object.chunks.clear();
            object.stored.clear();
        }
        if let Some(object) = self.unlocated.get_mut(&object_id(locator)) {
            object.chunks.clear();
            object.stored.clear();
        }
    }

    /// Whether the device holds an object whole: every chunk here, or the
    /// plaintext with the application (at-rest.md, "Held objects"). An
    /// object in the store whose locator is not yet known counts by its ID.
    pub fn holds_object(&self, locator: &Locator) -> bool {
        self.held_object(locator).is_some_and(HeldObject::is_whole)
    }

    /// Whether the device holds a chunk of an object, in memory or in the
    /// store, or the plaintext with the application.
    pub fn holds_chunk(&self, locator: &Locator, index: u64) -> bool {
        self.held_object(locator)
            .is_some_and(|object| object.has_chunk(index) || object.is_whole())
    }

    /// Whether the device holds a chunk of an object sealed, in memory or
    /// in the store.
    pub(crate) fn holds_sealed_chunk(&self, locator: &Locator, index: u64) -> bool {
        self.held_object(locator)
            .is_some_and(|object| !object.held && object.has_chunk(index))
    }

    /// A chunk of an object the device holds sealed, in memory or in the
    /// store, if it holds any: the last.
    pub(crate) fn a_sealed_chunk(&self, locator: &Locator) -> Option<u64> {
        let object = self.held_object(locator).filter(|object| !object.held)?;
        let stored = object.stored.iter().next_back().copied();
        let memory = object.chunks.keys().next_back().copied();
        stored.max(memory)
    }

    /// Whether the device holds any chunk of an object sealed, in memory
    /// or in the store.
    pub(crate) fn holds_chunks(&self, locator: &Locator) -> bool {
        self.held_object(locator)
            .is_some_and(|object| object.chunks_held() > 0)
    }

    /// The objects the device holds whole whose locators it knows, in
    /// ascending order; [`unlocated`](Self::unlocated) names the others.
    pub fn whole_objects(&self) -> Vec<Locator> {
        self.objects
            .iter()
            .filter(|(_, object)| object.is_whole())
            .map(|(locator, _)| *locator)
            .collect()
    }

    /// How much of an object the device holds: the chunks held, and their
    /// count once the header is held.
    #[cfg_attr(
        not(all(
            any(feature = "server", feature = "iroh", feature = "server-socket"),
            feature = "adapter-blobs"
        )),
        allow(dead_code)
    )]
    pub(crate) fn object_progress(&self, locator: &Locator) -> Option<(u64, Option<u64>)> {
        let object = self.held_object(locator)?;
        if object.held && object.header.is_some() {
            let count = object.chunk_count();
            return Some((count.unwrap_or(0), count));
        }
        Some((object.chunks_held(), object.chunk_count()))
    }

    /// An object's chunk count, once the replica holds its header.
    pub(crate) fn object_chunk_count(&self, locator: &Locator) -> Option<u64> {
        self.held_object(locator)?.chunk_count()
    }

    /// The first chunk among `chunks` the replica holds no copy of, in
    /// memory or in the store, below the chunk count once the header is
    /// held: `None` when it holds each.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn first_missing_chunk(
        &self,
        locator: &Locator,
        chunks: core::ops::Range<u64>,
    ) -> Option<u64> {
        let Some(object) = self.held_object(locator) else {
            return (!chunks.is_empty()).then_some(chunks.start);
        };
        let end = object
            .chunk_count()
            .map_or(chunks.end, |count| chunks.end.min(count));
        (chunks.start..end).find(|index| !object.has_chunk(*index))
    }

    /// How much of an object the device holds, in stored bytes (units.md,
    /// "Objects"): the header with its length and each sealed chunk held,
    /// and the object's stored length, once the header is held.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn object_bytes_held(&self, locator: &Locator) -> Option<(u64, Option<u64>)> {
        let object = self.held_object(locator)?;
        let Some(header) = object.header.as_ref() else {
            return Some((0, None));
        };
        let Ok(read) = frasil_units::objects::Header::read(header) else {
            return Some((0, None));
        };
        let chunk = frasil_units::limits::CHUNK_BYTES as u64;
        let sealed = frasil_units::limits::SEALED_CHUNK_BYTES as u64;
        let count = frasil_units::objects::chunk_count(read.size, chunk);
        let prefix = 4 + header.len() as u64;
        let total = prefix
            .saturating_add(read.size)
            .saturating_add(count.saturating_mul(sealed - chunk));
        if object.held {
            return Some((total, Some(total)));
        }
        // Every chunk but the last is one sealed chunk long.
        let last = count.saturating_sub(1);
        let last_length = total
            .saturating_sub(prefix)
            .saturating_sub(last.saturating_mul(sealed));
        let held = object.chunks_held();
        let whole = if object.has_chunk(last) {
            held.saturating_sub(1)
                .saturating_mul(sealed)
                .saturating_add(last_length)
        } else {
            held.saturating_mul(sealed)
        };
        Some((prefix.saturating_add(whole).min(total), Some(total)))
    }

    /// The locators under which the replica holds something of an object,
    /// by its ID: those it knows, or the ID followed by zeros for an object
    /// found in the store whose locator is not known yet.
    pub(crate) fn object_locators(&self, id: &[u8; 32]) -> Vec<Locator> {
        let mut from = [0; 64];
        from[..32].copy_from_slice(id);
        let mut out: Vec<Locator> = self
            .objects
            .range(from..)
            .take_while(|(locator, _)| locator[..32] == id[..])
            .map(|(locator, _)| *locator)
            .collect();
        if out.is_empty() && self.unlocated.contains_key(id) {
            out.push(from);
        }
        out
    }

    /// The stored bytes the replica holds of an object, by its ID, sealed:
    /// its header and chunks, in memory or in the store. Nothing for an
    /// object whose plaintext the application holds.
    pub(crate) fn object_bytes_stored(&self, id: &[u8; 32]) -> u64 {
        self.object_locators(id)
            .iter()
            .filter(|locator| !self.is_held(locator))
            .filter_map(|locator| self.object_bytes_held(locator))
            .map(|(held, _)| held)
            .sum()
    }

    /// Every object the replica holds sealed chunks of, by ID, with the
    /// stored bytes it holds of each.
    pub(crate) fn stored_object_bytes(&self) -> Vec<([u8; 32], u64)> {
        let located = self.objects.keys().map(object_id);
        let ids: BTreeSet<[u8; 32]> = located.chain(self.unlocated.keys().copied()).collect();
        ids.into_iter()
            .filter(|id| {
                self.object_locators(id)
                    .iter()
                    .any(|locator| self.holds_chunks(locator))
            })
            .map(|id| (id, self.object_bytes_stored(&id)))
            .collect()
    }

    /// Notes the space snapshot this replica adopted and stores, which it
    /// takes again at each open (units.md, "The space snapshot", "Using
    /// it", step 6).
    pub(crate) fn set_adopted_snapshot(&mut self, locator: Locator) {
        self.adopted_snapshot = Some(locator);
    }

    /// The space snapshot this replica adopted and stores for itself.
    pub(crate) fn adopted_snapshot(&self) -> Option<&Locator> {
        self.adopted_snapshot.as_ref()
    }

    /// Notes a space snapshot this replica took fresh stream states from
    /// and stores, which it takes them from again at each open.
    pub(crate) fn add_fresh_snapshot(&mut self, locator: Locator) {
        if !self.fresh_snapshots.contains(&locator) {
            self.fresh_snapshots.push(locator);
        }
    }

    /// The space snapshots this replica took fresh stream states from.
    pub(crate) fn fresh_snapshots(&self) -> &[Locator] {
        &self.fresh_snapshots
    }

    /// The documents whose state stands on a history-free export that
    /// cannot take in a unit the replica accepts: a concurrent branch
    /// wrote the unit before the export's cut, or the unit accepts a
    /// suggestion the export left out (units.md, 3.17 The adapter
    /// interface, item 5). The unit's content, and that of every unit
    /// written over it, waits (`Pending`) until the document loads a fresh
    /// history-free state that holds it (units.md, 3.8 Rebuilds, "A
    /// document behind its base"). Meanwhile the device signs no state of
    /// such a document: it neither compacts nor moves it, and makes no
    /// space snapshot for a newcomer.
    pub fn behind_their_base(&self) -> Vec<StreamId> {
        self.streams
            .iter()
            .filter(|(_, runtime)| !runtime.behind_base().is_empty())
            .map(|(stream, _)| *stream)
            .collect()
    }

    /// The documents behind their base that this replica asks a member for
    /// a fresh history-free state of (units.md, 3.8 Rebuilds, "A document
    /// behind its base"): it started from a space snapshot, its base is in
    /// use (the snapshot is attributed, its sender checked, and the view
    /// grants this device), and it does not miss that snapshot. Empty
    /// otherwise, as for a replica that holds the whole past, or one whose
    /// base may still give way to another snapshot.
    pub(crate) fn wants_fresh_states(&self, me: &DeviceId) -> Vec<StreamId> {
        #[cfg(test)]
        if WITHHOLD_FRESH_STATES.with(std::cell::Cell::get) {
            return Vec::new();
        }
        if self.base.is_none()
            || self.provisional_snapshot.is_some()
            || self.snapshot_sender.is_some()
            || self.snapshot_missing
            || self.level_of(me).is_none()
        {
            return Vec::new();
        }
        self.behind_their_base()
    }

    /// Keeps, of a member's space snapshot, the stream entries that are
    /// fresh states of the documents this replica asks for one of
    /// ([`wants_fresh_states`](Self::wants_fresh_states)): each entry whose
    /// cover, walked through the log, holds a unit the document cannot
    /// take in now. Each loads once its object and
    /// key are held, as [`StreamRuntime::take_fresh_state`] allows; of
    /// several for one document, each in turn, when it holds all the one
    /// before it gave and more. `offer` is the member's snapshot, stored
    /// once one of its entries loads; `None` for a snapshot the device
    /// stored, whose entries are taken again at open. Returns how many it
    /// kept.
    pub(crate) fn keep_fresh_entries(
        &mut self,
        me: &DeviceId,
        sender: &DeviceId,
        entries: Vec<StreamEntry>,
        offer: Option<FreshOffer>,
    ) -> usize {
        let wanted = self.wants_fresh_states(me);
        let again = offer.is_none();
        let number = self.next_fresh_offer;
        let mut kept = 0;
        for entry in entries {
            if !wanted.contains(&entry.stream) || self.fresh_entries.contains_key(&entry.object) {
                continue;
            }
            let Some(behind) = self.streams.get(&entry.stream).map(|r| r.behind_base()) else {
                continue;
            };
            let cover = self.fresh_cover(&entry);
            if !behind.iter().any(|id| cover.contains(id)) {
                continue;
            }
            let brought = !again && self.object_stored(&entry.object).is_none();
            self.fresh_entries.insert(
                entry.object,
                FreshEntry {
                    again,
                    brought,
                    sender: sender.0,
                    offer: (!again).then_some(number),
                },
            );
            self.pending_streams.push(entry);
            kept += 1;
        }
        if let Some(offer) = offer {
            if kept > 0 {
                self.fresh_offers.insert(number, offer);
                self.next_fresh_offer += 1;
            } else if offer.answer {
                self.fresh_refused.insert(offer.sender);
            }
        }
        kept
    }

    /// Whether this replica may ask a member for fresh states: no answer of
    /// that member was refused while the device runs.
    pub(crate) fn may_ask_fresh_states(&self, member: &[u8; 32]) -> bool {
        !self.fresh_refused.contains(member)
    }

    /// Notes that a member's answer to an ask for fresh states was refused
    /// before any of its entries was kept.
    pub(crate) fn refuse_fresh_answer(&mut self, member: [u8; 32]) {
        self.fresh_refused.insert(member);
    }

    /// The members' space snapshots of which an entry loaded, not stored
    /// yet.
    pub(crate) fn fresh_to_store(&self) -> &[Vec<u8>] {
        &self.fresh_to_store
    }

    /// The snapshots [`fresh_to_store`](Self::fresh_to_store) named are
    /// stored, at these locators.
    pub(crate) fn fresh_stored(&mut self, locators: Vec<Locator>) {
        self.fresh_to_store.clear();
        for locator in locators {
            self.add_fresh_snapshot(locator);
        }
    }

    /// Whether the view grants a device, or the log holds an event of its
    /// that the replica judges valid: it reached the space when it signed
    /// it. A space snapshot the device stored from such a sender is taken
    /// again at open after the sender left (units.md, 3.8 Rebuilds, "A
    /// document behind its base").
    pub(crate) fn reaches_or_reached(&self, device: &DeviceId) -> bool {
        self.level_of(device).is_some()
            || self.log.as_ref().is_some_and(|log| {
                log.events().any(|event| {
                    event.author() == device
                        && self.status(&event.id()).is_some_and(|s| s.is_valid())
                })
            })
    }

    /// The units a stream entry's cover holds, as the log walks it from its
    /// covers: a replica that holds units after its base holds some of them.
    fn fresh_cover(&self, entry: &StreamEntry) -> BTreeSet<[u8; 32]> {
        let mut cover: BTreeSet<[u8; 32]> = entry.covers.iter().map(|c| c.unit.0).collect();
        if let Some(log) = self.log.as_ref() {
            let of = |x: EventId| crate::compaction::stream_of(log, x);
            cover.extend(
                frasil_units::compaction::cover_set(log, of, &entry.covers, &entry.stream)
                    .into_iter()
                    .map(|x| x.0),
            );
        }
        cover
    }

    /// Keeps a space snapshot's stream entries, loaded once their objects
    /// and keys are held.
    pub(crate) fn keep_stream_entries(&mut self, entries: Vec<StreamEntry>) {
        self.pending_streams.extend(entries);
    }

    /// Whether the replica started from a space snapshot's base.
    pub(crate) fn has_base(&self) -> bool {
        self.base.is_some()
    }

    /// Whether the replica started from a snapshot taken at these heads.
    pub(crate) fn is_base(&self, heads: &[EventId]) -> bool {
        self.base.as_ref().is_some_and(|base| {
            base.heads.iter().collect::<BTreeSet<_>>() == heads.iter().collect()
        })
    }

    /// The space snapshot this replica started from was not found again
    /// at open, or did not open. The replica misses it only when what it
    /// handed is not held otherwise: when the base names by its stub a unit
    /// the log does not hold whole, whose content came in the snapshot
    /// alone. A base whose every stub's unit the log holds, or that has
    /// none, such as a log another space's snapshot carried along its
    /// grant path and that no unit was cited in, misses nothing.
    pub(crate) fn miss_snapshot(&mut self) {
        self.snapshot_missing = self.base.as_ref().is_some_and(|base| {
            base.stubs
                .keys()
                .any(|id| self.log.as_ref().is_none_or(|log| log.event(*id).is_none()))
        });
    }

    /// The space snapshot this replica started from was found again.
    pub(crate) fn found_snapshot(&mut self) {
        self.snapshot_missing = false;
    }

    /// How many of a space snapshot's stream entries the replica can load:
    /// each names a stream snapshot object the store holds whole, under a
    /// state whose key the replica holds.
    pub(crate) fn loadable_entries(&self, entries: &[StreamEntry]) -> usize {
        entries
            .iter()
            .filter(|entry| {
                self.stored_parts(&entry.object).is_some() && self.object_key(&entry.key).is_some()
            })
            .count()
    }

    /// How many keys the replica holds that open what it stores: content
    /// keys of rotations and of merged states, and for a restricted space
    /// its parent's as of the last refresh. It only grows while a store is
    /// opened, so the device refreshes again only while it grows.
    pub(crate) fn keys_held(&self) -> usize {
        let own = self
            .secrets
            .values()
            .filter(|secrets| secrets.content.is_some())
            .count()
            + self.states.len();
        #[cfg(feature = "ext-restricted-spaces")]
        let own = own
            + self.restricted.parent_keys.rotations.len()
            + self.restricted.parent_keys.states.len();
        own
    }

    /// Whether the replica started from a space snapshot that the device
    /// did not find again, or could not open, when it opened its store,
    /// while its base names units whose content only that snapshot
    /// carried. The documents whose state it handed are then incomplete:
    /// a Loro document that holds operations it cannot apply is neither
    /// read nor edited (`Error::Class("Missing")`), and the device
    /// compacts nothing, makes no snapshot for another newcomer, and admits
    /// no member "from now on", each of which would sign an incomplete
    /// state under its name.
    pub fn snapshot_missing(&self) -> bool {
        self.snapshot_missing
    }

    /// Keeps an adopted space snapshot until the device stores it.
    pub(crate) fn keep_snapshot_until_sealed(&mut self, signed: Vec<u8>) {
        self.snapshot_to_keep = Some(signed);
    }

    /// The adopted space snapshot not stored yet, if any.
    pub(crate) fn snapshot_to_keep(&self) -> Option<&[u8]> {
        self.snapshot_to_keep.as_deref()
    }

    /// The adopted space snapshot is stored.
    pub(crate) fn snapshot_kept(&mut self) {
        self.snapshot_to_keep = None;
    }

    /// The objects the store holds whole, sealed, with each one's
    /// plaintext size, smallest first: by locator, or by ID padded with
    /// zeros where the replica does not know the locator yet.
    pub(crate) fn stored_whole(&self) -> Vec<(Locator, u64)> {
        let unlocated = self.unlocated.iter().map(|(id, object)| {
            let mut locator = [0; 64];
            locator[..32].copy_from_slice(id);
            (locator, object)
        });
        let located = self
            .objects
            .iter()
            .map(|(locator, object)| (*locator, object));
        let mut out: Vec<(Locator, u64)> = unlocated
            .chain(located)
            .filter(|(_, object)| !object.held && object.is_whole())
            .filter_map(|(locator, object)| {
                let header = object.header.as_deref()?;
                let read = frasil_units::objects::Header::read(header).ok()?;
                Some((locator, read.size))
            })
            .collect();
        out.sort_unstable_by_key(|(locator, size)| (*size, *locator));
        out
    }

    /// The objects of the space snapshot's stream entries not yet loaded.
    pub(crate) fn pending_stream_objects(&self) -> impl Iterator<Item = &Locator> {
        self.pending_streams.iter().map(|entry| &entry.object)
    }

    /// The adapter type of the stream whose state an object holds, when it
    /// is a state object this replica may load: a pending stream entry's,
    /// or a snapshot unit's not yet used or refused.
    pub(crate) fn state_object_type(&self, locator: &Locator) -> Option<String> {
        if let Some(entry) = self.pending_streams.iter().find(|e| e.object == *locator) {
            return Some(entry.opening.type_.clone());
        }
        self.snapshot_candidates
            .iter()
            .chain(self.checked_snapshots.iter())
            .find(|(_, (_, compacts, _, _))| compacts.object == *locator)
            .and_then(|(_, (stream, _, _, _))| {
                self.streams
                    .get(stream)
                    .map(|runtime| runtime.adapter_type().to_owned())
                    .or_else(|| self.openings.get(stream).map(|o| o.type_.clone()))
            })
    }

    /// A state object whose header names a plaintext larger than its
    /// adapter loads: each snapshot unit that names it is `BadCompaction`
    /// (units.md, "Checking, using and settling a snapshot"), each stream
    /// entry that names it is dropped as one whose object does not read,
    /// and it is not fetched again.
    pub(crate) fn refuse_oversized_state(&mut self, locator: Locator) {
        self.oversized_states.insert(locator);
        let naming: Vec<EventId> = self
            .snapshot_candidates
            .iter()
            .chain(self.checked_snapshots.iter())
            .filter(|(_, (_, compacts, _, _))| compacts.object == locator)
            .map(|(id, _)| *id)
            .collect();
        for id in naming {
            self.snapshot_candidates.remove(&id);
            self.checked_snapshots.remove(&id);
            self.bad_compactions.insert(id);
        }
        self.pending_streams.retain(|entry| entry.object != locator);
    }

    /// Whether a state object was refused for its size.
    pub(crate) fn is_oversized_state(&self, locator: &Locator) -> bool {
        self.oversized_states.contains(locator)
    }

    /// Awaits the newcomer's snapshot at this locator: the device fetches
    /// it, and uses it before it places the space's events.
    #[cfg_attr(
        not(any(
            feature = "server",
            feature = "iroh",
            feature = "server-socket",
            feature = "ext-invite-links"
        )),
        allow(dead_code)
    )]
    pub(crate) fn await_snapshot(&mut self, locator: Locator) {
        if self.base.is_none() {
            self.awaited_snapshot = Some(locator);
        }
    }

    /// The newcomer's snapshot the device awaits, if any.
    pub(crate) fn awaited_snapshot(&self) -> Option<&Locator> {
        self.awaited_snapshot.as_ref()
    }

    /// Whether the replica waits for any member's snapshot (admission.md,
    /// "The newcomer's snapshot"): its newcomer's snapshot was never used.
    pub(crate) fn wants_snapshot(&self) -> bool {
        self.wants_snapshot
    }

    /// Whether this replica asks members for a space snapshot as a device
    /// the space reaches through a granted space that admitted it "from
    /// now on" (admission.md, 3.11 The newcomer's snapshot): it holds the
    /// log, started from no snapshot and awaits none, this device is not
    /// its founder, it cannot open the genesis, and it holds the content
    /// key of a rotation of the log that breaks. Such a rotation is a
    /// response that broke for the admission (keys.md, 3.10 Cascades), and
    /// the past before it opens only through the body keys a snapshot
    /// hands. A device that can open the log from its genesis never asks.
    /// Once a snapshot is used the replica asks instead while its base is
    /// [replaceable](Self::base_replaceable). It holds nothing back
    /// meanwhile: the replica places what arrives, as it did before it knew
    /// to ask.
    pub(crate) fn asks_snapshot(&self, me: &DeviceId) -> bool {
        let Some(log) = &self.log else {
            return false;
        };
        if self.base.is_some()
            || self.awaited_snapshot.is_some()
            || self.wants_snapshot
            || self.system_stream.is_some()
            || log.genesis().author() == me
        {
            return false;
        }
        self.secrets.iter().any(|(rotation, secrets)| {
            let Some(content) = &secrets.content else {
                return false;
            };
            let Some(event) = log.event(*rotation) else {
                return false;
            };
            visible(event)
                .filter(VisiblePart::rotates)
                .and_then(|part| {
                    part.open_with_secret(content, &self.space.0, event.author(), event.seq())
                        .ok()
                })
                .is_some_and(|inner| inner.is_break)
        })
    }

    /// The first valid event of the log, in canonical order, whose notice
    /// admits the space principal (`granted`, `rotation`) (keys.md, 3.4
    /// Notices and space principals), as this replica opened it.
    pub(crate) fn admitting_notice(&self, granted: EventId, rotation: EventId) -> Option<EventId> {
        let log = self.log.as_ref()?;
        log.canonical().into_iter().find(|id| {
            self.statuses.get(id).is_some_and(Status::is_valid)
                && log.event(*id).is_some_and(|event| {
                    let Some(key) = self.body_key(id) else {
                        return false;
                    };
                    visible(event)
                        .and_then(|part| {
                            part.open(&key, &self.space.0, event.author(), event.seq())
                                .ok()
                        })
                        .is_some_and(|inner| {
                            inner
                                .notices
                                .iter()
                                .any(|n| n.space == granted && n.rotation == rotation)
                        })
                })
        })
    }

    /// Holds the base's stubs in place of the units in its past that the
    /// log placed before the replica took the base, as if only the stubs
    /// had arrived (units.md, 3.9 Placing against stubs, "A base"): a
    /// device that held the log, and could open none of it, before it used
    /// a member's snapshot (admission.md, 3.11 The newcomer's snapshot).
    /// What was placed on such a unit stays placed, on its stub. A stub
    /// whose author, `seq`, kind or cuts differ from the unit's contradicts
    /// the base, as when the unit arrives after the base; a held event of
    /// another kind is kept, and contradicts it too. The units given way
    /// are kept in memory while the base may still be replaced. Returns
    /// whether any unit gave way.
    pub(crate) fn stand_in_base_stubs(&mut self) -> bool {
        let (Some(base), Some(log)) = (&self.base, &mut self.log) else {
            return false;
        };
        let mut stood = false;
        for stub in base.stubs.values() {
            if stub.kind != kind::UNIT || !log.contains(stub.id) {
                continue;
            }
            match log.stand_in(stub.event_stub()) {
                Some(unit) => {
                    stood = true;
                    self.statuses.remove(&stub.id);
                    if stub_differs(stub, &unit) {
                        self.contradicted_base.insert(stub.id);
                    } else {
                        // The unit the replica held shows the stub true,
                        // as one arriving after the base does.
                        self.stubs_shown.insert(stub.id);
                    }
                    self.stood_in.insert(stub.id, unit);
                }
                None => {
                    self.contradicted_base.insert(stub.id);
                }
            }
        }
        stood
    }

    /// Notes a base read back from the store as the device opens: until
    /// [`notice_unused_snapshot`](Self::notice_unused_snapshot) reads the
    /// view, it may still give way to another snapshot.
    pub(crate) fn note_stored_base(&mut self) {
        self.base_unchecked = true;
    }

    /// Whether the replica holds the content key of a rotation of the log.
    fn holds_a_state_key(&self) -> bool {
        self.secrets
            .values()
            .any(|secrets| secrets.content.is_some())
    }

    /// Whether the base this replica holds may still give way to another
    /// member's snapshot (admission.md, 3.11 The newcomer's snapshot): its
    /// sender is not yet checked, or, after a restart, it was not in use;
    /// the view does not grant this device; and the replica holds the
    /// content key of a rotation of the log, as a member that waits to read
    /// it does. Such a base is not in use (units.md, 3.13 "An
    /// acknowledgement from a base"). Once the view grants this device the
    /// sender is checked, and a base it keeps is in use until the device
    /// restarts.
    pub(crate) fn base_replaceable(&self, me: &DeviceId) -> bool {
        self.base.is_some()
            && (self.snapshot_sender.is_some() || self.base_unchecked)
            && self.level_of(me).is_none()
            && self.holds_a_state_key()
    }

    /// After a restart, whether this device was admitted "from now on" and
    /// never used its snapshot: no record keeps the wait at rest, so a
    /// replica that is not the founder's, has no base, holds events it
    /// cannot place, and whose view does not yet grant this device, waits
    /// for any member's snapshot. Its admitting event names units it holds
    /// no stub of, so it cannot place it without one.
    /// A base read back whose view does not grant this device is not in
    /// use, and may still give way to another snapshot, while the replica
    /// holds a state key of the log, also one that arrives later; a base
    /// whose view grants this device is in use.
    pub(crate) fn notice_unused_snapshot(&mut self, me: &DeviceId) {
        self.base_unchecked =
            self.base_unchecked && self.base.is_some() && self.level_of(me).is_none();
        if !self.base_unchecked && self.snapshot_sender.is_none() {
            self.stood_in.clear();
        }
        let Some(log) = &self.log else {
            return;
        };
        let granted = self.roster().state(&MemberRef::device(*me)).is_some();
        self.wants_snapshot = self.base.is_none()
            && log.genesis().author() != me
            && log.pending().next().is_some()
            && !granted;
    }

    /// The snapshot awaited is used, or given up.
    pub(crate) fn snapshot_taken(&mut self) {
        self.awaited_snapshot = None;
        self.wants_snapshot = false;
    }

    /// Whether a pending stream entry may load in this refresh: a partial
    /// replica holds its stream, and its object's bytes are here in memory
    /// ([`load_streams`](Self::load_streams)). Its key is not asked for: a
    /// refresh takes keys as it resolves, before the entries load.
    fn entry_loads_now(&self, entry: &StreamEntry) -> bool {
        self.partial
            .as_ref()
            .is_none_or(|held| held.contains(&entry.stream))
            && self.object_in_memory(&entry.object)
    }

    /// Loads each pending stream entry whose object and key are held
    /// (units.md, "The space snapshot", "Using it", step 6).
    fn load_streams(&mut self, registry: &AdapterRegistry) {
        let pending = std::mem::take(&mut self.pending_streams);
        for entry in pending {
            // A partial replica loads a stream once it opens it.
            if self
                .partial
                .as_ref()
                .is_some_and(|held| !held.contains(&entry.stream))
            {
                self.pending_streams.push(entry);
                continue;
            }
            let Some(bytes) = self.object_or_want(&entry.object) else {
                self.pending_streams.push(entry);
                continue;
            };
            // Bytes that are not the object the entry names: fetched again.
            if !self.is_object(&entry.object, &bytes) {
                self.pending_streams.push(entry);
                continue;
            }
            let Some((key, _)) = self.object_key(&entry.key) else {
                self.pending_streams.push(entry);
                continue;
            };
            let Ok(plaintext) =
                frasil_units::objects::read_object(&bytes, &self.space, Some(&key), &entry.object)
            else {
                continue;
            };
            let Ok(snapshot) = frasil_units::snapshot::StreamSnapshot::read(
                &plaintext,
                &entry.stream,
                &entry.opening.type_,
            ) else {
                continue;
            };
            if !snapshot.history_free {
                continue;
            }
            // A fresh state of a document behind its base loads in place
            // of the state it stands on, the units held after its cover
            // handed over again, only when that loses nothing the document
            // holds and brings in what it could not take (units.md, 3.8
            // Rebuilds); otherwise it is dropped and the document stays as
            // it was.
            // The snapshot an answer's entry came in is stored once the
            // entry loads; a refused entry's object goes, unless the
            // replica held it before the entry came.
            if let Some(fresh) = self.fresh_entries.remove(&entry.object) {
                let cover = self.fresh_cover(&entry);
                let excluded = entry.excluded.iter().map(|id| id.0).collect();
                if let Some(runtime) = self.streams.get_mut(&entry.stream)
                    && runtime.take_fresh_state(
                        snapshot.state,
                        cover,
                        excluded,
                        entry.supersedes.clone(),
                        fresh.again,
                    )
                {
                    self.bases.remove(&entry.stream);
                    self.snapshot_streams.insert(entry.stream);
                    self.fresh_refused.remove(&fresh.sender);
                    if let Some(offer) = fresh.offer.and_then(|n| self.fresh_offers.remove(&n)) {
                        self.fresh_to_store.push(offer.signed);
                    }
                } else if fresh.brought
                    && let Some(stored) = self.forget_object(&entry.object)
                {
                    self.forgotten_objects.push((entry.object, stored));
                }
                continue;
            }
            let Some(mut runtime) = registry.stream(&entry.opening.type_) else {
                continue;
            };
            self.openings
                .entry(entry.stream)
                .or_insert_with(|| entry.opening.clone());
            let cover: BTreeSet<[u8; 32]> = entry.covers.iter().map(|c| c.unit.0).collect();
            let excluded: BTreeSet<[u8; 32]> = entry.excluded.iter().map(|id| id.0).collect();
            // The newcomer holds no unit of the cover: the entry's key 7
            // is where the supersession set reaches it (ext-file-versions.md,
            // 3.3 The supersession set, Load).
            if runtime.use_entry(snapshot.state, cover, excluded, entry.supersedes.clone()) {
                // Units of the stream already held are handed over again
                // after the cover.
                if let Some(old) = self.streams.remove(&entry.stream) {
                    drop(old);
                    self.handed
                        .retain(|_, handed| handed.stream != entry.stream);
                }
                self.bases.remove(&entry.stream);
                self.streams.insert(entry.stream, runtime);
                self.snapshot_streams.insert(entry.stream);
            }
        }
        let pending: BTreeSet<Locator> = self.pending_streams.iter().map(|e| e.object).collect();
        self.fresh_entries
            .retain(|object, _| pending.contains(object));
        // An offer none of whose entries is left loaded nothing: dropped,
        // and a member whose answer it was is not asked again.
        let open: BTreeSet<u64> = self
            .fresh_entries
            .values()
            .filter_map(|e| e.offer)
            .collect();
        let refused = &mut self.fresh_refused;
        self.fresh_offers.retain(|number, offer| {
            let keep = open.contains(number);
            if !keep && offer.answer {
                refused.insert(offer.sender);
            }
            keep
        });
    }

    /// Runs the order of verification and takes keys until none is new,
    /// then hands units to their adapters. At a partial replica that learns
    /// the system stream here, the units that waited for it are then placed
    /// or witnessed, and the replica refreshed again. A replica that first
    /// opens the genesis here is refreshed again too, so that the units of
    /// its system stream (list copies, body keys, stubs) are read now: a
    /// device that recovers holds no key before the wraps it opens here.
    pub(crate) fn refresh(
        &mut self,
        me: &Me,
        registry: &AdapterRegistry,
        held: &Others<'_>,
    ) -> Refreshed {
        let knew_system = self.system_stream.is_some();
        self.me = Some(me.device);
        let mut refreshed = self.refresh_once(me, registry, held);
        self.was_member |= self.level_of(&me.device).is_some();
        let mut placed = self.place_undecided();
        let unshown = self.unshown_base_stubs();
        placed.extend(self.add_carried_stubs());
        let learned_system = !knew_system && self.system_stream.is_some();
        let mut again = !placed.is_empty() || learned_system;
        // A stub of the base another signer contradicted, or whose unit
        // arrived, changes what a notice's principal reads of it: what
        // other spaces read of this one is made again.
        if self.unshown_base_stubs() != unshown {
            self.appendable = None;
            again = true;
        }
        // Units placed on their own stubs are judged, and the view resolved
        // again with what they placed or without it. Each pass judges at
        // least one unit, which no later pass places again.
        again |= self.judge_own_stubs();
        // A checkpoint's record object held now: the view is judged again
        // with it.
        again |= self.records_arrived();
        while again {
            let more = self.refresh_once(me, registry, held);
            if refreshed.list_events.is_empty() {
                refreshed.list_events = more.list_events;
            }
            refreshed.bodies.extend(more.bodies);
            refreshed.taken.extend(more.taken);
            refreshed.states.extend(more.states);
            refreshed.changed.extend(more.changed);
            refreshed.copies.extend(more.copies);
            // The stubs of snapshot units found valid in this pass place
            // what waited for them.
            again = !self.add_carried_stubs().is_empty();
            again |= self.judge_own_stubs();
            again |= self.records_arrived();
        }
        self.keys_unstored.extend(refreshed.taken.iter().copied());
        self.note_never_placed(me);
        self.entitled_to_past = self.sees_entitled_to_past(me);
        #[cfg(debug_assertions)]
        if check_refreshes()
            && let Err(difference) = self.check_from_scratch(&me.device, held)
        {
            panic!("a refresh differs from one from scratch: {difference}");
        }
        refreshed
    }

    /// Resolves the view again from scratch, reading every unit and visible
    /// part anew with the keys held now, and compares: every event's status
    /// (or why the space does not resolve), and every sealed part the
    /// replica kept against the unit opened again. A difference is an error
    /// of what the replica keeps between refreshes.
    #[cfg(debug_assertions)]
    pub(crate) fn check_from_scratch(
        &self,
        me: &DeviceId,
        held: &Others<'_>,
    ) -> Result<(), String> {
        let Some(log) = self.log.as_ref() else {
            return Ok(());
        };
        // A refresh that held a rival's past whole stops judging from its
        // kept checkpoint once it is done (roster.md, 3.15.6): the next one
        // judges as a replica that kept everything, which a judgement from
        // scratch already does.
        if !self.checkpoints.facts.rivals.is_empty() {
            return Ok(());
        }
        // Every signature verified again, as a replica that remembers none.
        let log = &log.forgetting_verdicts();
        let parts = VisibleParts::default();
        let keyring = self.keyring();
        let rotations = Rotations {
            log,
            parts: &parts,
            kept: Some(&self.secrets),
        };
        #[cfg(feature = "ext-restricted-spaces")]
        let parent_parts = VisibleParts::default();
        #[cfg(feature = "ext-restricted-spaces")]
        let parent = self
            .restricted
            .parent
            .and_then(|p| held.replicas.get(&p))
            .and_then(|p| {
                p.log().map(|log| {
                    (
                        p,
                        Rotations {
                            log,
                            parts: &parent_parts,
                            kept: None,
                        },
                    )
                })
            });
        #[cfg(feature = "ext-restricted-spaces")]
        let parent_keyring = parent
            .as_ref()
            .map(|(p, _)| p.keyring())
            .unwrap_or_default();
        let unit_keys = {
            #[cfg(feature = "ext-restricted-spaces")]
            match (&parent, self.restricted.parent) {
                (Some((_, parent_log)), Some(parent_id)) => {
                    ReplicaKeys::Restricted(frasil_units::ext_restricted_spaces::RestrictedKeys {
                        parent: parent_id,
                        own: &keyring,
                        own_log: &rotations,
                        parent_keys: &parent_keyring,
                        parent_log,
                    })
                }
                _ => ReplicaKeys::Plain(KeyringKeys {
                    keyring: &keyring,
                    log: &rotations,
                }),
            }
            #[cfg(not(feature = "ext-restricted-spaces"))]
            ReplicaKeys::Plain(KeyringKeys {
                keyring: &keyring,
                log: &rotations,
            })
        };
        let scratch = UnitReads::default();
        let reader = CachedReader {
            log,
            base: self.base.as_ref(),
            forgotten: self
                .checkpoints
                .kept
                .as_ref()
                .map(|kept| kept.checkpoint)
                .or(self.checkpoints.kept_id),
            frozen: &self.frozen_content,
            reads: &scratch,
            keys: &unit_keys,
            system: self.system_stream,
            copies: std::sync::OnceLock::new(),
        };
        let mut others = OtherLogs::none().with_keys(held.keys);
        for list in held.lists.values() {
            #[cfg_attr(not(feature = "ext-recovery-agent"), allow(unused_mut))]
            let mut held_list = list.held();
            #[cfg(feature = "ext-recovery-agent")]
            if let Some(vouched) = self.vouched.get(&list.person_id()) {
                held_list.set_vouched(vouched.iter().map(|device| device.0).collect());
            }
            others = others.with_list(held_list);
        }
        for (id, facts) in held.spaces {
            if *id != self.space {
                others = others.with_space(*facts);
            }
        }
        let notices = GrantedNotices::new(&others);
        let options = Options {
            keys: &keyring,
            limits: Limits::PROTOCOL,
            others: &others,
            units: &reader,
            twins: Twins::Skeleton,
            key_checks: KeyEventChecks::Context,
            notices: Some(&notices),
        };
        let resolved =
            resolve_held_apart(log, options, self.partial.is_some(), &self.checkpoints, me).0;
        match resolved {
            Err(class) if self.unresolved != Some(class) => {
                return Err(format!(
                    "from scratch the space does not resolve ({class:?}); kept: {:?}",
                    self.unresolved
                ));
            }
            Err(_) => {}
            Ok(space) => {
                // A view judged with its checkpoints: the verdicts, the
                // chain, the electorate and whom each pending checkpoint
                // waits for, and the key world, as a judgement from scratch
                // gives them, with none of what the last one found taken as
                // known.
                let judged = match self.checkpoints.facts.active {
                    true => Some(self.check_checkpointed(log, options, &space, me)?),
                    false => None,
                };
                let (judged, frozen_authorship, waiting) = match judged {
                    Some((statuses, frozen, waiting)) => (Some(statuses), frozen, waiting),
                    None => (None, BTreeMap::new(), None),
                };
                let waited = waiting.is_some();
                let space = waiting.unwrap_or(space);
                for id in space.view() {
                    let fresh = match &judged {
                        Some(statuses) => statuses.get(id),
                        None => space.status(*id),
                    };
                    let kept = self.statuses.get(id);
                    if fresh != kept {
                        return Err(format!(
                            "event {id:?}: from scratch {fresh:?}, kept {kept:?}"
                        ));
                    }
                }
                // What a refresh after placed units only derives anew for
                // them: the valid events, who wrote each unit, whether any
                // event is held back, and the facts other spaces read.
                let valid: BTreeSet<EventId> = match &judged {
                    Some(statuses) => statuses
                        .iter()
                        .filter(|(_, status)| status.is_valid())
                        .map(|(id, _)| *id)
                        .collect(),
                    None => space.valid().into_iter().collect(),
                };
                if valid != self.valid {
                    return Err(format!(
                        "valid events: from scratch {}, kept {}",
                        valid.len(),
                        self.valid.len()
                    ));
                }
                // A kept unit with what was frozen of it, as the refresh
                // attributes it when the view reads no world.
                let mut frozen_authorship = frozen_authorship;
                {
                    for &id in space.view() {
                        if frozen_authorship.contains_key(&id) {
                            continue;
                        }
                        if self.kept_frozen(log, &id)
                            && let Some(frozen) = self.frozen_content.get(&id)
                            && let Some(found) = crate::frozen::authorship(frozen)
                        {
                            frozen_authorship.insert(id, Some(found));
                        }
                    }
                }
                let mut authorship = authorship(
                    &space,
                    space
                        .view()
                        .iter()
                        .copied()
                        .filter(|id| !frozen_authorship.contains_key(id))
                        // A kept unit with what was frozen of it is
                        // attributed by that alone, or not at all.
                        .filter(|id| {
                            !(self.frozen_content.contains_key(id) && self.kept_frozen(log, id))
                        }),
                );
                authorship.extend(
                    frozen_authorship
                        .into_iter()
                        .filter_map(|(id, found)| Some((id, found?))),
                );
                if authorship != self.authorship {
                    return Err("who wrote each unit differs from scratch".into());
                }
                let holds_back = self.statuses.values().any(|status| {
                    status
                        .class()
                        .is_some_and(|class| class.sort() != Sort::Final)
                });
                if holds_back != self.holds_back {
                    return Err(format!(
                        "held back: from scratch {holds_back}, kept {}",
                        self.holds_back
                    ));
                }
                if let Some((citable, heads)) = &self.citable
                    && self.citable_at == (log.placed_count(), log.revision())
                {
                    let fresh = self.citable_view(log).0;
                    let fresh_heads: BTreeSet<EventId> = log.heads_in(&fresh).into_iter().collect();
                    if fresh != *citable || fresh_heads != *heads {
                        return Err("the citable events differ from scratch".into());
                    }
                    // The walk kept beside them is made for the checkpoints
                    // avoided now, and cites what a walk from scratch does.
                    match (&self.walked, self.walk()) {
                        (None, None) => {}
                        (Some(walked), Some(fresh))
                            if walked.avoid == fresh.avoid
                                && walked.concurrent == fresh.concurrent
                                && walked.space == fresh.space =>
                        {
                            let cites =
                                |kept| crate::checkpoints::avoiding(log, kept, &fresh.space, None);
                            if cites(&walked.kept) != cites(&fresh.kept) {
                                return Err(
                                    "the walk avoiding checkpoints differs from scratch".into()
                                );
                            }
                        }
                        _ => {
                            return Err(
                                "the walk avoiding checkpoints is not made for those avoided now"
                                    .into(),
                            );
                        }
                    }
                }
                if let Some(kept) = &self.facts
                    && (judged.is_none() || waited)
                {
                    let mut fresh = crate::granted::GrantedFacts::of(&space, log, None);
                    fresh.leave_out_stubs(&self.unshown_base_stubs());
                    fresh.set_reads_forgotten(kept.reads_forgotten());
                    fresh.set_kept(self.checkpoints.kept_id);
                    if let Some(fence) =
                        Self::fence_of(&self.checkpoints.facts, &self.statuses).filter(|_| waited)
                    {
                        let reads = &self.unit_reads;
                        let history = SpaceHistory::with_units(&space, |event| {
                            match &reads.unit(event).ok()?.body.reference {
                                KeyReference::Set(state)
                                | KeyReference::Restricted { own: state, .. } => {
                                    Some(state.clone())
                                }
                            }
                        });
                        let graph = history.key_graph();
                        fresh.reached_only(&crate::healing::grant_reached(
                            &space, log, &graph, &fence,
                        ));
                    }
                    if !fresh.reads_as(kept) || !fresh.holds_same(kept) {
                        return Err("the facts other spaces read differ from scratch".into());
                    }
                }
                // The levels, read from the view the roster comes from.
                if waited && space.effective_at(space.valid_roster(), 0, &[]) != self.effective {
                    return Err("the levels differ from scratch".into());
                }
            }
        }
        for (id, inner) in self.unit_reads.opened() {
            let Some(event) = log.event(id) else {
                continue;
            };
            // A unit of the past a replica forgot opens under content keys
            // it kept of states whose rotations it dropped (roster.md,
            // 3.15.6, "What must be kept"), which a resolution from
            // scratch over what it holds cannot derive again.
            if self.kept_frozen(log, &id) {
                continue;
            }
            let mut fresh = Unit::from_event(event.clone())
                .and_then(|unit| unit.open_at_member(&unit_keys, self.system_stream.as_ref()));
            if self.unit_reads.is_released(&id)
                && let Ok(fresh) = &mut fresh
            {
                fresh.content = Vec::new();
            }
            if fresh.as_ref().ok() != Some(&*inner) {
                return Err(format!(
                    "unit {id:?}: from scratch {:?}, kept its sealed part",
                    fresh.err()
                ));
            }
        }
        Ok(())
    }

    /// The checkpoint half of [`Self::check_from_scratch`]: judges `plain`,
    /// the view resolved from scratch, with its checkpoints from scratch,
    /// compares the chain, every pending checkpoint's electorate and whom it
    /// waits for, the roster and the key world's current states with what
    /// the replica keeps, and gives every event's verdict from scratch.
    #[cfg(debug_assertions)]
    fn check_checkpointed<'a>(
        &self,
        log: &'a Log,
        options: Options<'a>,
        plain: &Space<'a>,
        me: &DeviceId,
    ) -> Result<CheckedFromScratch<'a>, String> {
        let mut fresh = self.checkpoints.clone();
        fresh.before = None;
        fresh.past_units = None;
        fresh.facts.stable_seed.clear();
        fresh.facts.validity_seed = crate::checkpoints::ValiditySeed::default();
        fresh.records.clear();
        fresh.earlier_key.clear();
        let Some(mut judgement) = crate::checkpoints::judge(log, options, plain, &fresh, me) else {
            return Err("from scratch the view is not judged with checkpoints".into());
        };
        let view = judgement
            .waiting
            .take()
            .and_then(|waiting| crate::checkpoints::resolve_waiting(waiting, plain, log, options));
        let following = judgement
            .following_world
            .take()
            .map(crate::checkpoints::FollowingWorld::into_parts);
        let kept = &self.checkpoints.facts;
        if judgement.facts.chain != kept.chain {
            return Err(format!(
                "the chain: from scratch {:?}, kept {:?}",
                judgement.facts.chain, kept.chain
            ));
        }
        let waiting = |facts: &crate::checkpoints::Facts| -> Vec<(EventId, Vec<DeviceId>)> {
            facts
                .pending
                .iter()
                .map(|p| (p.checkpoint, p.waiting.iter().map(|w| w.device).collect()))
                .collect()
        };
        if waiting(&judgement.facts) != waiting(kept) {
            return Err(
                "the pending checkpoints, or whom they wait for, differ from scratch".into(),
            );
        }
        if judgement.roster != self.roster {
            return Err("the roster differs from scratch".into());
        }
        let world = crate::checkpoints::resolve_world(&judgement, log, options);
        let mut statuses = BTreeMap::new();
        let mut frozen_authorship = BTreeMap::new();
        // The state the device seals under, from the key graph of the view
        // it derives its keys from: the last world in effect, or the view
        // with each checkpoint's own verdict while none is in effect.
        let mut following = following;
        if let Some(view) = &view {
            let reads = &self.unit_reads;
            let history = SpaceHistory::with_units(view, |event| {
                match &reads.unit(event).ok()?.body.reference {
                    KeyReference::Set(state) | KeyReference::Restricted { own: state, .. } => {
                        Some(state.clone())
                    }
                }
            });
            let graph = history.key_graph();
            let view_grant = graph.current(Kind::Grant);
            let (plain_grant, world_grant) = match &view_grant {
                Some(state) if state.ids().len() > 1 => self.other_grants(
                    &judgement.facts,
                    following.as_ref(),
                    Some(plain),
                    log,
                    options,
                ),
                _ => (None, None),
            };
            if world_grant != self.world_grant {
                return Err("the followed world's grant state differs from scratch".into());
            }
            let others: Vec<RotationSet> = plain_grant.into_iter().chain(world_grant).collect();
            let fence = Self::fence_of(&judgement.facts, &judgement.statuses);
            let granting =
                crate::healing::granting(view, log, &graph, fence.as_ref(), view_grant, others);
            if granting != self.grant_current {
                return Err("the current grant state differs from scratch".into());
            }
            let current = self.sealing_current(
                graph.current(Kind::Content),
                &judgement.facts,
                following.take(),
                Some(plain),
                log,
                options,
                None,
            );
            if current != self.current {
                return Err("the current content state differs from scratch".into());
            }
        }
        if let Some(world) = &world {
            let frozen: Vec<EventId> = plain
                .view()
                .iter()
                .copied()
                .filter(|id| self.kept_frozen(log, id))
                .collect();
            // What forgetting froze is an input, as frozen verdicts are; a
            // unit of the forgotten past with nothing frozen of it has no
            // place left to read its attribution at.
            for id in frozen {
                if let Some(found) = self
                    .frozen_content
                    .get(&id)
                    .and_then(crate::frozen::authorship)
                {
                    frozen_authorship.insert(id, Some(found));
                }
            }
            for id in world.view() {
                if let Some(status) = world.status(*id) {
                    statuses.insert(*id, *status);
                }
                if !self.kept_frozen(log, id) {
                    let found = world.attribution(*id).map(|paths| Authorship { paths });
                    frozen_authorship.insert(*id, found);
                }
            }
            // A unit of the past of the checkpoint in effect, attributed in
            // the view that judged it.
            for (id, unit) in past_units_read(Some(&judgement))
                .iter()
                .flat_map(|units| units.iter())
            {
                if unit.reach.is_none() || self.kept_frozen(log, id) {
                    continue;
                }
                let found = unit.attribution.clone().map(|paths| Authorship { paths });
                frozen_authorship.insert(*id, found);
            }
            // The key world: the states its graph holds current.
            let reads = &self.unit_reads;
            let history = SpaceHistory::with_units(world, |event| {
                match &reads.unit(event).ok()?.body.reference {
                    KeyReference::Set(state) | KeyReference::Restricted { own: state, .. } => {
                        Some(state.clone())
                    }
                }
            });
            let graph = history.key_graph();
            if graph.current(Kind::Grant) != self.grant_current {
                return Err("the key world's current grant state differs from scratch".into());
            }
            let current = self.sealing_current(
                graph.current(Kind::Content),
                &judgement.facts,
                following.take(),
                None,
                log,
                options,
                None,
            );
            if current != self.current {
                return Err("the key world's current content state differs from scratch".into());
            }
            // What other spaces read of this one, every stretch of the
            // chain judged again.
            if let Some(kept) = &self.facts {
                let mut fresh = crate::checkpoints::granted_facts(
                    &judgement,
                    world,
                    &graph,
                    plain,
                    log,
                    options,
                    &mut None,
                    &|event| self.unit_reads.key_state(event),
                    None,
                );
                fresh.leave_out_stubs(&self.unshown_base_stubs());
                fresh.set_kept(
                    judgement
                        .kept
                        .as_ref()
                        .map(|kept| kept.checkpoint)
                        .or(self.checkpoints.kept_id),
                );
                fresh.set_reads_forgotten(kept.reads_forgotten());
                if !fresh.reads_as(kept) || !fresh.holds_same(kept) {
                    return Err("the facts other spaces read differ from scratch".into());
                }
            }
        }
        statuses.extend(judgement.statuses);
        Ok((statuses, frozen_authorship, view))
    }

    fn refresh_once(
        &mut self,
        me: &Me,
        registry: &AdapterRegistry,
        held: &Others<'_>,
    ) -> Refreshed {
        let mut refreshed = Refreshed::default();
        // Every unit placed beside its stub since the last check, by any
        // call, is checked before anything is judged (units.md, 3.9 "A
        // base", "Entitled to the past").
        self.check_base_stubs(Vec::new(), &mut BTreeSet::new());
        self.gather_records();
        let Some(log) = self.log.as_ref() else {
            return refreshed;
        };
        let mut units = Vec::new();
        // Whom this replica vouches for, under the policy of its view.
        #[cfg(feature = "ext-recovery-agent")]
        if let Some(agents) = &held.agents {
            self.vouched = agents.decide(held.lists, &self.policy);
        }
        // What the resolution reads besides the log; when only content
        // units were placed since the last one, under the same, the space
        // is resolved from it.
        let inputs = self.refresh_inputs(me, held);
        // A view judged with its checkpoints is resolved in full each time.
        // Placed units alone would be sound to take on their own only when
        // no checkpoint waits for votes (an administrator's unit after one
        // is a vote, which may put it in effect and change every verdict),
        // no rival is held, and each unit follows the last checkpoint in
        // effect (else it is late, which reads the chain). Even then its
        // verdict is the world's: the world's log (`WorldLog`) is built
        // afresh by each judgement and takes no event once built, and
        // `Space::resolve_appended` resumes a plain resolution without the
        // verdicts the world presets (a unit's `BadCuts`, the holds of a
        // record not read), which only `Checkpointed` derives. So the whole
        // view is judged again.
        // With a checkpoint in effect and nothing else to judge, the world
        // is resumed instead: no checkpoint waits for votes, no rival is
        // held and no proposal asks for a record, so each unit after the
        // checkpoint leaves the chain, the electorate and every other
        // verdict as they were, and is judged in the world as a resolution
        // from scratch judges it.
        let facts = &self.checkpoints.facts;
        let world_resumable = facts.active
            && self.checkpoints.propose.is_none()
            && facts.pending.is_empty()
            && facts.rivals.is_empty()
            && facts.rival_wanted.is_empty()
            && facts.last().is_some();
        if self
            .appendable
            .as_ref()
            .is_some_and(|kept| match &kept.world {
                Some(world) => !world_resumable || facts.last() != Some(world.checkpoint),
                None => facts.active || self.checkpoints.propose.is_some(),
            })
        {
            self.appendable = None;
        }
        // A stream about to load from a space snapshot's entry takes the
        // history-free state, then every unit of it held after the covers
        // (units.md, 3.10 The space snapshot, "Using it", step 6): the units
        // handed to it before it loads are handed again, which only a
        // resolution of the whole view reads. Placed units alone hand only
        // themselves. An entry that cannot load in this refresh, its object
        // not here or its stream not held, leaves the stream as it is.
        if self
            .pending_streams
            .iter()
            .any(|entry| self.entry_loads_now(entry))
        {
            self.appendable = None;
        }
        let mut appended = self.appendable.take().and_then(|kept| {
            let (added, frontier) = self.appended_units(log, &kept, &inputs)?;
            if let Some(world) = &kept.world {
                if world.inputs != self.checkpoint_inputs() {
                    return None;
                }
                for id in &added {
                    let event = log.event(*id)?;
                    // An event the world held till now only as a stub,
                    // which events of it rest on: it raises the heights
                    // above it, which seniority reads (roster.md, 3.15.5,
                    // "Heights"), so the world is judged again.
                    if world.log.log().stub(*id).is_some() {
                        return None;
                    }
                    // An event held as void that declares this one in its
                    // cuts: whether it follows the checkpoint in effect is
                    // read through the event that arrived, so which void it
                    // is named is read again (events.md, 3.11 Cuts).
                    if self.void_cuts.get(id).is_some_and(|declaring| {
                        declaring.iter().any(|held| {
                            self.statuses
                                .get(held)
                                .is_some_and(|status| !status.is_valid())
                        })
                    }) {
                        return None;
                    }
                    if world
                        .tips
                        .get(event.author())
                        .is_some_and(|&(tip, _)| event.seq() <= tip)
                    {
                        return None;
                    }
                }
            }
            Some((kept, added, frontier))
        });
        if let Some((_, _, frontier)) = &mut appended
            && let Some(frontier) = frontier.take()
        {
            self.break_frontier = Some(frontier);
        }
        let mut appended = appended.map(|(kept, added, _)| (kept, added));
        let mut fast: Option<Vec<EventId>> = appended.as_ref().map(|(_, added)| added.clone());
        let mut previous = if fast.is_some() {
            BTreeMap::new()
        } else {
            self.void_cuts.clear();
            std::mem::take(&mut self.statuses)
        };
        let mut carried_on: Option<Appendable> = None;
        // No bound: the view is resolved again until it settles, and it
        // does settle. The log does not change during a refresh, so the
        // keys its events can hand over are finitely many: three slots of
        // each rotation, the key of each state a delivery names, and the
        // body key each event or unit can hand over. Each pass that does
        // not end the refresh either adds one of those that this device
        // lacked, to holdings that only grow (`Taken::drop_held`, and the
        // checks on body keys and removal wraps below), or does what can
        // happen once in a refresh: it gives up resuming the world, whose
        // place is taken, or learns the restricted parent from the
        // genesis, which does not change. So passes are at most two more
        // than the keys the log can hand over. A bound would leave every
        // event without a verdict once it is reached, and a device can
        // need many passes: a newcomer "with history" given only the
        // current state takes one link back per pass, since a rotation's
        // link back is in its sealed part, which the view opens only once
        // it holds that rotation's key.
        loop {
            let keyring = self.keyring();
            let rotations = Rotations {
                log,
                parts: &self.visible_parts,
                kept: Some(&self.secrets),
            };
            // A restricted space's units read through its parent's keys.
            #[cfg(feature = "ext-restricted-spaces")]
            let parent = self
                .restricted
                .parent
                .and_then(|p| held.replicas.get(&p))
                .and_then(|p| {
                    p.log().map(|log| {
                        (
                            p,
                            Rotations {
                                log,
                                parts: &p.visible_parts,
                                kept: None,
                            },
                        )
                    })
                });
            #[cfg(feature = "ext-restricted-spaces")]
            let parent_keyring = parent
                .as_ref()
                .map(|(p, _)| p.keyring())
                .unwrap_or_default();
            let unit_keys = {
                #[cfg(feature = "ext-restricted-spaces")]
                match (&parent, self.restricted.parent) {
                    (Some((_, parent_log)), Some(parent_id)) => ReplicaKeys::Restricted(
                        frasil_units::ext_restricted_spaces::RestrictedKeys {
                            parent: parent_id,
                            own: &keyring,
                            own_log: &rotations,
                            parent_keys: &parent_keyring,
                            parent_log,
                        },
                    ),
                    _ => ReplicaKeys::Plain(KeyringKeys {
                        keyring: &keyring,
                        log: &rotations,
                    }),
                }
                #[cfg(not(feature = "ext-restricted-spaces"))]
                ReplicaKeys::Plain(KeyringKeys {
                    keyring: &keyring,
                    log: &rotations,
                })
            };
            let reader = CachedReader {
                log,
                base: self.base.as_ref(),
                forgotten: self
                    .checkpoints
                    .kept
                    .as_ref()
                    .map(|kept| kept.checkpoint)
                    .or(self.checkpoints.kept_id),
                frozen: &self.frozen_content,
                reads: &self.unit_reads,
                keys: &unit_keys,
                system: self.system_stream,
                copies: std::sync::OnceLock::new(),
            };
            let mut others = OtherLogs::none().with_keys(held.keys);
            for list in held.lists.values() {
                #[cfg_attr(not(feature = "ext-recovery-agent"), allow(unused_mut))]
                let mut held_list = list.held();
                #[cfg(feature = "ext-recovery-agent")]
                if let Some(vouched) = self.vouched.get(&list.person_id()) {
                    held_list.set_vouched(vouched.iter().map(|device| device.0).collect());
                }
                others = others.with_list(held_list);
            }
            for (id, facts) in held.spaces {
                if *id != self.space {
                    others = others.with_space(*facts);
                }
            }
            let notices = GrantedNotices::new(&others);
            let options = Options {
                keys: &keyring,
                limits: Limits::PROTOCOL,
                others: &others,
                units: &reader,
                twins: Twins::Skeleton,
                key_checks: KeyEventChecks::Context,
                notices: Some(&notices),
            };
            if appended
                .as_ref()
                .is_some_and(|(kept, _)| kept.world.is_some())
                && let Some((
                    Appendable {
                        resolved: prior_resolved,
                        copies: prior_copies,
                        world: Some(world),
                        ..
                    },
                    added,
                )) = appended.take()
            {
                let mut world = world;
                let c = world.checkpoint;
                let Some(presets) = crate::checkpoints::presets_after(
                    log,
                    options,
                    &self.checkpoints,
                    c,
                    &mut world.log,
                    &world.unreadable,
                    &added,
                ) else {
                    // Not to be resumed: the view is judged again whole.
                    fast = None;
                    self.void_cuts.clear();
                    previous = std::mem::take(&mut self.statuses);
                    continue;
                };
                #[cfg(test)]
                WORLD_RESUMED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let plain = Space::resolve_appended(log, options, prior_resolved, &added);
                let judged = Space::resolve_appended_world(
                    world.log.log(),
                    log,
                    options,
                    world.judged,
                    &added,
                    &presets,
                );
                // The key world takes each verdict that is not valid from
                // the judgement, as one resolved from scratch does
                // (`crate::checkpoints::resolve_world`): a unit after an
                // event the judgement holds is held there too (roster.md,
                // 3.10 The write rule, step 0), though the key world, which
                // took that event's verdict as decided, counts nothing as
                // after it.
                let mut key_presets = presets.clone();
                for id in &added {
                    if let Some(status) = judged.status(*id)
                        && !status.is_valid()
                    {
                        key_presets.insert(*id, *status);
                    }
                }
                let space = Space::resolve_appended_world(
                    world.log.log(),
                    log,
                    options,
                    world.keys,
                    &added,
                    &key_presets,
                );
                // The verdicts are the judgement's, in the world; the rest,
                // who wrote each unit included, reads the world as the key
                // graph does.
                for id in &added {
                    if let Some(status) = judged.status(*id) {
                        note_void_cuts(&mut self.void_cuts, log.event(*id), status);
                        self.statuses.insert(*id, *status);
                        if status.is_valid() {
                            self.valid.insert(*id);
                        }
                    }
                    if let Some(verified) = space
                        .screened()
                        .verified(*id)
                        .or_else(|| plain.screened().verified(*id))
                        .or_else(|| log.verified(*id))
                    {
                        self.verified.insert(*id, verified.clone());
                    }
                }
                self.authorship
                    .extend(authorship(&space, added.iter().copied()));
                self.voiders
                    .extend(unit_voiders(&space, added.iter().copied()));
                if let Some(facts) = &mut self.facts {
                    facts.add_events(log, &added);
                }
                let pending: Vec<EventId> = self
                    .checked_snapshots
                    .keys()
                    .chain(self.snapshot_candidates.keys())
                    .chain(self.used_snapshots.iter())
                    .copied()
                    .filter(|id| !self.stable_snapshots.contains(id))
                    .collect();
                for id in pending {
                    if space.stable(&[id]) {
                        self.stable_snapshots.insert(id);
                    }
                }
                let (checked, candidates, used) = (
                    &self.checked_snapshots,
                    &self.snapshot_candidates,
                    &self.used_snapshots,
                );
                self.stable_snapshots.retain(|id| {
                    checked.contains_key(id) || candidates.contains_key(id) || used.contains(id)
                });
                #[cfg(feature = "ext-guests")]
                if space.policy().bounded_window.is_some() {
                    self.guests = crate::guests::facts(&space, &me.device, &self.first_sight);
                }
                units = self.units_of(&space, log, &unit_keys, Some(&added), None, None);
                stable_snapshot_units(&space, &units, &mut self.stable_snapshots);
                let kept = (
                    plain.into_resolved(),
                    judged.into_resolved_world(),
                    space.into_resolved_world(),
                );
                carried_on = match kept {
                    (Some(resolved), Some(judged), Some(keys)) => Some(Appendable {
                        resolved,
                        placed: log.placed_count(),
                        revision: log.revision(),
                        inputs: inputs.clone(),
                        copies: prior_copies,
                        world: Some(Box::new(WorldParts {
                            checkpoint: c,
                            log: world.log,
                            judged,
                            keys,
                            unreadable: world.unreadable,
                            tips: world.tips,
                            inputs: world.inputs,
                        })),
                    }),
                    _ => None,
                };
                break;
            }
            if let Some((prior, added)) = appended.take() {
                #[cfg(test)]
                APPENDED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let space = Space::resolve_appended(log, options, prior.resolved, &added);
                // What replicas derive, for the units added: the rest
                // reads space events, which are as they were.
                for id in &added {
                    if let Some(status) = space.status(*id) {
                        note_void_cuts(&mut self.void_cuts, log.event(*id), status);
                        self.statuses.insert(*id, *status);
                        if status.is_valid() {
                            self.valid.insert(*id);
                        }
                    }
                    if let Some(verified) =
                        space.screened().verified(*id).or_else(|| log.verified(*id))
                    {
                        self.verified.insert(*id, verified.clone());
                    }
                }
                self.authorship
                    .extend(authorship(&space, added.iter().copied()));
                self.voiders
                    .extend(unit_voiders(&space, added.iter().copied()));
                if let Some(facts) = &mut self.facts {
                    facts.add_events(log, &added);
                }
                // A snapshot not yet stable may be now; one that is stays so.
                let pending: Vec<EventId> = self
                    .checked_snapshots
                    .keys()
                    .chain(self.snapshot_candidates.keys())
                    .chain(self.used_snapshots.iter())
                    .copied()
                    .filter(|id| !self.stable_snapshots.contains(id))
                    .collect();
                for id in pending {
                    if space.stable(&[id]) {
                        self.stable_snapshots.insert(id);
                    }
                }
                let (checked, candidates, used) = (
                    &self.checked_snapshots,
                    &self.snapshot_candidates,
                    &self.used_snapshots,
                );
                self.stable_snapshots.retain(|id| {
                    checked.contains_key(id) || candidates.contains_key(id) || used.contains(id)
                });
                #[cfg(feature = "ext-guests")]
                if space.policy().bounded_window.is_some() {
                    self.guests = crate::guests::facts(&space, &me.device, &self.first_sight);
                }
                units = self.units_of(&space, log, &unit_keys, Some(&added), None, None);
                stable_snapshot_units(&space, &units, &mut self.stable_snapshots);
                carried_on = space.into_resolved().map(|resolved| Appendable {
                    resolved,
                    placed: log.placed_count(),
                    revision: log.revision(),
                    inputs: inputs.clone(),
                    copies: prior.copies,
                    world: None,
                });
                break;
            }
            #[cfg(test)]
            {
                self.full_resolutions += 1;
            }
            // What the judgement reads besides the log's events, so that
            // what it judged before under the same is taken as known: read
            // at each pass, since a pass may have taken keys, and before the
            // events held apart are judged, which reads it too.
            self.checkpoints.collected = self.collected_stubs();
            self.checkpoints.based = self.based_stubs_held();
            let mut fingerprint = self.refresh_inputs(me, held);
            fingerprint.extend(self.checkpoint_inputs());
            self.checkpoints.inputs = fingerprint;
            self.checkpoints.earlier_inputs = self.earlier_inputs(me, held);
            let (resolved, apart) = resolve_held_apart(
                log,
                options,
                self.partial.is_some(),
                &self.checkpoints,
                &me.device,
            );
            self.provisional_verdicts = apart.verdicts;
            // The view judged with its checkpoints (roster.md, 3.15.5): with
            // a chain in effect the replica reads the world of its last
            // checkpoint, for its roster, its keys and its units.
            let mut judgement = resolved.as_ref().ok().and_then(|plain| {
                crate::checkpoints::judge(log, options, plain, &self.checkpoints, &me.device)
            });
            let waiting = judgement
                .as_mut()
                .and_then(|judgement| judgement.waiting.take());
            let mut following = judgement
                .as_mut()
                .and_then(|judgement| judgement.following_world.take())
                .map(crate::checkpoints::FollowingWorld::into_parts);
            // The device's own removals and demotions beside the checkpoint
            // it follows, less those that checkpoint's world refuses, once
            // the world is resolved below.
            let mut beside = judgement
                .as_mut()
                .map(|judgement| std::mem::take(&mut judgement.facts.beside))
                .unwrap_or_default();
            let world = judgement
                .as_ref()
                .and_then(|judgement| crate::checkpoints::resolve_world(judgement, log, options));
            // With no checkpoint in effect and one in the view, everything
            // the replica derives reads the view with each checkpoint's own
            // verdict (roster.md, 3.15.5, "Verdicts"), as its roster does: a
            // member removed after the checkpoint is out of the levels, the
            // key graph and what other logs read. The view that holds the
            // checkpoints back stays, for a device that cites nothing after
            // one it avoids.
            let mut held_back: Option<Space<'_>> = None;
            let resolved = match (resolved, waiting) {
                (Ok(plain), Some(waiting)) => {
                    match crate::checkpoints::resolve_waiting(waiting, &plain, log, options) {
                        Some(view) => {
                            held_back = Some(plain);
                            Ok(view)
                        }
                        None => Ok(plain),
                    }
                }
                (resolved, _) => resolved,
            };
            // Stubs that carriers a `Missing` named hold, from carriers
            // placed and valid.
            // A carrier after a checkpoint has its verdict in the
            // checkpoint's world (roster.md, 3.15.5, "Verdicts").
            let reads = &self.unit_reads;
            let valid = |id: EventId| {
                let status = match &judgement {
                    Some(judgement) => judgement.statuses.get(&id),
                    None => resolved.as_ref().ok().and_then(|space| space.status(id)),
                };
                status.is_some_and(Status::is_valid)
            };
            self.carried_stubs = carried_stubs(log, reads, &self.carried, valid);
            self.carried_stubs
                .extend(snapshot_stubs(log, reads, &log.wanted(), valid));
            // Body keys that units of the system stream hand over.
            let handed = take_body_keys(log, reads, &unit_keys, self.system_stream.as_ref());
            let new_bodies: Vec<(EventId, [u8; 32])> = handed
                .into_iter()
                .filter(|(id, key)| {
                    !self
                        .bodies
                        .get(id)
                        .is_some_and(|held| held.iter().any(|k| **k == *key))
                        && !self.opened_bodies.contains_key(id)
                })
                .collect();
            let mut kept = Vec::new();
            for (id, key) in new_bodies {
                // Each key is checked against its event's commitment
                // before use.
                if let Some(event) = log.event(id)
                    && self
                        .visible_parts
                        .of(event)
                        .is_some_and(|v| frasil_keys::derive::body_commitment(&key) != v.commitment)
                {
                    continue;
                }
                self.bodies.entry(id).or_default().push(Zeroizing::new(key));
                kept.push(id);
            }
            // The next pass takes the keys of what this one placed: the
            // refresh ends only at a pass with nothing left to take, so
            // each event placed has its deliveries tried before then
            // (units.md, 3.15 Partial replicas, "Keeping what it placed").
            if !kept.is_empty() {
                self.opening_generation = next_opening_generation();
                refreshed.bodies.extend(kept);
                continue;
            }
            // List events that `frasil:list` units of the system stream
            // carry, for the persons' lists the device keeps.
            let copies = take_list_copies(
                log,
                &self.unit_reads,
                &unit_keys,
                self.system_stream.as_ref(),
            );
            self.list_copies = copies
                .iter()
                .filter_map(|signed| frasil_events::decode(signed).ok().map(|e| e.id()))
                .collect();
            let new_copies: Vec<Vec<u8>> = copies
                .into_iter()
                .filter(|signed| {
                    frasil_events::decode(signed).is_ok_and(|event| {
                        !held
                            .lists
                            .get(&event.log_id().0)
                            .is_some_and(|list| list.has_seen(event.id()))
                    })
                })
                .collect();
            if !new_copies.is_empty() && refreshed.list_events.is_empty() {
                refreshed.list_events = new_copies;
            }
            // Granted copies, from every `frasil:granted` unit of the
            // system stream this device opens, whatever its verdict
            // (units.md, 3.11 "Granted copies").
            refreshed.copies.extend(take_granted_copies(
                log,
                &self.unit_reads,
                &unit_keys,
                self.system_stream.as_ref(),
                &mut self.copies_read,
                &mut self.copies_handed,
                valid,
            ));
            let parts = &self.visible_parts;
            let mut taken = take_keys(
                resolved.as_ref().ok(),
                log,
                parts,
                me,
                &self.secrets,
                &self.states,
                &mut self.wraps_tried,
            );
            taken.drop_held(&self.secrets, &self.states);
            // The world's deliveries and links, read with its roster.
            if taken.is_empty() && world.is_some() {
                taken = take_keys(
                    world.as_ref(),
                    log,
                    parts,
                    me,
                    &self.secrets,
                    &self.states,
                    &mut self.wraps_tried,
                );
                taken.drop_held(&self.secrets, &self.states);
            }
            take_space_wraps(
                world.as_ref().or(resolved.as_ref().ok()),
                log,
                parts,
                held.grant_seeds,
                &self.secrets,
                &self.states,
                &mut taken,
                &mut self.space_wraps_tried,
            );
            // The view is resolved again only with a key it lacked: a key
            // already held changes nothing, and resolving again for it
            // would never end.
            taken.drop_held(&self.secrets, &self.states);
            if !taken.is_empty() {
                for (id, secrets) in taken.rotations {
                    self.secrets.entry(id).or_default().merge(&secrets);
                    refreshed.taken.push(id);
                }
                for (state, key) in taken.states {
                    refreshed.states.push(state.clone());
                    self.states.insert(state, key);
                }
                self.opening_generation = next_opening_generation();
                continue;
            }
            // A rotation this device holds `Sealed`: the body key a
            // removal wrap hands it, provisional (keys.md, "Trial
            // decryption"; roster.md, "Space events a replica cannot
            // open").
            if let Ok(space) = &resolved {
                let removals = take_removal_wraps(
                    space,
                    log,
                    &self.visible_parts,
                    me,
                    &self.secrets,
                    &self.bodies,
                    &mut self.removal_tried,
                );
                if !removals.is_empty() {
                    for (id, key) in removals {
                        self.bodies.entry(id).or_default().push(key);
                        refreshed.bodies.push(id);
                    }
                    self.opening_generation = next_opening_generation();
                    continue;
                }
            }
            let plain = match resolved {
                Ok(space) => space,
                Err(class) => {
                    self.unresolved = Some(class);
                    break;
                }
            };
            let (space, whole) = match world {
                Some(world) => (world, Some(plain)),
                None => (plain, None),
            };
            // The skeleton reads the whole view the replica holds.
            let skeleton_view = whole.as_ref().unwrap_or(&space);
            (self.administer_named, self.unopened) = administer_named(skeleton_view, log);
            self.unread_bodies = self
                .unopened
                .iter()
                .copied()
                .filter(|id| {
                    log.event(*id).is_some_and(|event| {
                        frasil_events::Checkpoints::is_checkpoint(skeleton_view, event).is_none()
                    })
                })
                .collect();
            self.application
                .clone_from(&space.screened().genesis().descriptor.application);
            self.descriptor = Some((
                space.screened().genesis().descriptor.kind,
                space.screened().genesis().descriptor.parent.map(EventId),
            ));
            let _ = self.mark.set(space.screened().genesis().unhosted);
            self.checkpoints.later_descriptor =
                space.screened().genesis().descriptor.kind.is_reserved();
            // The descriptor decides how units read: a restricted space
            // learned of here resolves again through its parent's keys.
            #[cfg(feature = "ext-restricted-spaces")]
            {
                let descriptor = &space.screened().genesis().descriptor;
                let parent = (descriptor.kind == frasil_space::DescriptorKind::Restricted)
                    .then_some(descriptor.parent)
                    .flatten()
                    .map(EventId);
                self.restricted.kind = Some(descriptor.kind);
                self.restricted.carve_out_of = (descriptor.kind
                    == frasil_space::DescriptorKind::CarveOut)
                    .then_some(descriptor.parent)
                    .flatten()
                    .map(EventId);
                if parent != self.restricted.parent {
                    self.restricted.parent = parent;
                    continue;
                }
                // The parent's keys open this space's units too: new ones
                // take a new generation, so that what could not be opened
                // is looked at again.
                if parent_keyring
                    .rotations
                    .keys()
                    .ne(self.restricted.parent_keys.rotations.keys())
                    || parent_keyring
                        .states
                        .keys()
                        .ne(self.restricted.parent_keys.states.keys())
                {
                    self.opening_generation = next_opening_generation();
                }
                self.restricted.parent_keys = parent_keyring.clone();
                self.restricted.administered = crate::restricted::administered(&space);
            }
            self.unresolved = None;
            // Which snapshots are stable, for settling (units.md,
            // "Checking, using and settling a snapshot").
            self.stable_snapshots = self
                .checked_snapshots
                .keys()
                .chain(self.snapshot_candidates.keys())
                .chain(self.used_snapshots.iter())
                .copied()
                .filter(|id| space.stable(&[*id]))
                .collect();
            // What replicas derive: from the world, and from the whole view
            // for the events outside it, whose verdicts the judgement with
            // checkpoints gives below.
            self.opened_space_events.clear();
            for (index, view) in [Some(&space), whole.as_ref()]
                .into_iter()
                .flatten()
                .enumerate()
            {
                for id in view.view() {
                    if index == 0
                        && let Some(status) = view.status(*id)
                    {
                        note_void_cuts(&mut self.void_cuts, log.event(*id), status);
                        self.statuses.insert(*id, *status);
                    }
                    if view.opened(*id).is_some() {
                        self.opened_space_events.insert(*id);
                    }
                    if index > 0 && self.opened_bodies.contains_key(id) {
                        continue;
                    }
                    if let Some(opened) = view.opened(*id)
                        && !opened.provisional
                    {
                        self.opened_bodies.insert(*id, opened.body_key.clone());
                    } else if let Some(key) = view.screened().void_body_key(*id) {
                        // A void event this replica opened: a newcomer's
                        // snapshot carries its key too, else the newcomer
                        // holds it sealed, and every event after it with it.
                        self.opened_bodies.insert(*id, key.clone());
                    }
                    if let Some(verified) =
                        view.screened().verified(*id).or_else(|| log.verified(*id))
                    {
                        self.verified.insert(*id, verified.clone());
                    }
                }
            }
            #[cfg(feature = "ext-invite-links")]
            {
                self.invites = crate::invite_links::facts(&space, log);
                self.claim_checks = me
                    .invites
                    .iter()
                    .map(|invite| {
                        (
                            invite.device,
                            frasil_admission::ext_invite_links::check_claimable(
                                &space,
                                invite.entry,
                                &invite.device,
                            ),
                        )
                    })
                    .collect();
            }
            // Who administered in this view, for the space events that wait
            // again, worked out only while one waits: a roster that waits
            // for heights holds every verdict, and says nothing of it
            // (units.md, 3.15 Partial replicas, "Keeping what it placed").
            // Unknown, every author counts, until the next resolution. The
            // same authors' space events that the replica cannot judge yet
            // hold it back for a bounded time (roster.md, 3.18 Handing out
            // keys while an event waits), and while the roster waits for
            // heights none does.
            self.waiting.retain(|id, _| !Self::settled_in(log, *id));
            self.for_heights = space.held_for_heights();
            if !self.for_heights {
                self.administrators = administered(&space);
                self.administering = space
                    .roster()
                    .administrators()
                    .map(|device| DeviceId(*device))
                    .collect();
            }
            if self.waiting.is_empty() {
                self.administered = None;
            } else if !self.for_heights {
                self.administered = Some(self.administrators.clone());
            }
            self.spares_waiting = self.waits_again();
            if self.partial.is_some() {
                self.heights_wanted = space.heights_wanted().to_vec();
                self.paths_wanted = paths_wanted(&space, log);
            }
            #[cfg(feature = "ext-guests")]
            {
                self.guests = crate::guests::facts(&space, &me.device, &self.first_sight);
            }
            self.roster = space.roster().clone();
            let copies = list_copy_places(
                log,
                &self.unit_reads,
                &unit_keys,
                self.system_stream.as_ref(),
            );
            let (frozen, read): (Vec<EventId>, Vec<EventId>) =
                skeleton_view.view().iter().copied().partition(|id| {
                    (whole.is_some() || self.frozen_content.contains_key(id))
                        && self.kept_frozen(log, id)
                });
            // Who wrote each unit, and what voids it, is read where its
            // verdict is: in the world for a unit after the checkpoint in
            // effect, in the view that judged it for one of its past
            // (roster.md, 3.11, "Attribution"; 3.15.5, "Verdicts"), and in
            // the whole view for the rest.
            let past_units = past_units_read(judgement.as_ref());
            let past_read = |id: &EventId| {
                past_units
                    .as_ref()
                    .and_then(|past| past.get(id))
                    .filter(|unit| unit.reach.is_some())
            };
            let (in_world, read): (Vec<EventId>, Vec<EventId>) = read
                .into_iter()
                .partition(|id| whole.is_some() && space.view().contains(id));
            let (in_past, read): (Vec<EventId>, Vec<EventId>) =
                read.into_iter().partition(|id| past_read(id).is_some());
            self.voiders = unit_voiders(skeleton_view, read.iter().copied());
            self.voiders
                .extend(unit_voiders(&space, in_world.iter().copied()));
            self.authorship = authorship(skeleton_view, read.into_iter());
            self.authorship
                .extend(authorship(&space, in_world.into_iter()));
            for id in in_past {
                let Some(unit) = past_read(&id) else {
                    continue;
                };
                if !unit.voided_by.is_empty() {
                    self.voiders.insert(id, unit.voided_by.clone());
                }
                if let Some(paths) = &unit.attribution {
                    let paths = paths.clone();
                    self.authorship.insert(id, Authorship { paths });
                }
            }
            // What forgetting froze of who wrote a unit wins; a unit with
            // nothing frozen has no place left to read it at.
            let (kept_authors, frozen): (Vec<EventId>, Vec<EventId>) = frozen
                .into_iter()
                .partition(|id| self.frozen_content.contains_key(id));
            for id in kept_authors {
                match self
                    .frozen_content
                    .get(&id)
                    .and_then(crate::frozen::authorship)
                {
                    Some(found) => {
                        self.authorship.insert(id, found);
                    }
                    None => {
                        self.authorship.remove(&id);
                    }
                }
            }
            for id in frozen {
                self.authorship.remove(&id);
            }
            self.effective = space.effective_at(space.valid_roster(), 0, &[]);
            self.uncounted_grants = space.uncounted_grants(space.valid_roster());
            self.refuses_my_keys = space.refuses_keys_of(&me.device.0);
            // For each event, the body-keys units that carry its key.
            let carried = body_key_carriers(
                log,
                &self.unit_reads,
                &unit_keys,
                self.system_stream.as_ref(),
            );
            // With a chain in effect, each stretch of it before its last
            // checkpoint, kept from the judgement that judged them, with
            // the top-ups they leave owed.
            match (&judgement, &whole) {
                (Some(judgement), Some(whole)) => {
                    let reads = &self.unit_reads;
                    crate::checkpoints::refresh_earlier(
                        judgement,
                        whole,
                        log,
                        options,
                        &mut self.earlier_facts,
                        &|event| reads.key_state(event),
                        Some(&carried),
                    );
                }
                _ => self.earlier_facts = None,
            }
            // The states before the checkpoint the view is rooted at,
            // which only a replica that holds that past delivers.
            #[cfg(test)]
            let rooted = space.world().is_some()
                && !LEAVES_OUT_STATES_BEFORE_CHECKPOINT.with(std::cell::Cell::get);
            #[cfg(not(test))]
            let rooted = space.world().is_some();
            // What that past tells of who was entitled to them: a member
            // of the record is entitled to those its past entitled it to
            // (keys.md, 3.17 Keys after a checkpoint).
            let earlier_facts = self.earlier_facts.clone().filter(|_| rooted);
            let told = earlier_facts
                .as_deref()
                .map(crate::granted::Stretches::told);
            // Each unit's key reference, which the key graph reads as the
            // state it is sealed under (keys.md, "Deliveries").
            let reads = &self.unit_reads;
            let history = SpaceHistory::with_units(&space, |event| {
                match &reads.unit(event).ok()?.body.reference {
                    KeyReference::Set(state) | KeyReference::Restricted { own: state, .. } => {
                        Some(state.clone())
                    }
                }
            })
            .with_past(told);
            let graph = history.key_graph();
            // With a chain in effect, what other spaces read of this one
            // comes from each stretch of it.
            let mut facts = match (&judgement, &whole) {
                (Some(_), Some(whole)) => crate::checkpoints::joined_facts(
                    &space,
                    &graph,
                    whole,
                    log,
                    self.earlier_facts.as_deref(),
                ),
                _ => crate::granted::GrantedFacts::of(&space, log, Some(&graph)),
            };
            self.named_spaces = [Some(&space), whole.as_ref()]
                .into_iter()
                .flatten()
                .flat_map(crate::granted::spaces_named)
                .chain(self.earlier_facts.iter().flat_map(|e| e.spaces()))
                .collect();
            self.checkpoints.earlier_key = match (&judgement, &self.earlier_facts) {
                (Some(judgement), Some(_)) => judgement.earlier_key.clone(),
                _ => Vec::new(),
            };
            facts.leave_out_stubs(&self.unshown_base_stubs());
            facts.set_kept(
                judgement
                    .as_ref()
                    .and_then(|judgement| judgement.kept.as_ref())
                    .map(|kept| kept.checkpoint)
                    .or(self.checkpoints.kept_id),
            );
            // A path through this space and one it reads, whose history
            // this device does not hold whole, cannot be judged either
            // (roster.md, 3.15.8).
            facts.set_reads_forgotten(held.spaces.iter().any(|(id, view)| {
                self.reads_facts_of(id) && !frasil_space::GrantedSpace::history_held(*view)
            }));
            self.slots = crate::skeleton::derive_slots(&space, log, &self.slots);
            // Whether the skeleton and the roster differ in this view: an
            // administrator signs no acknowledgement or vote while they do
            // (peers.md, 3.12, "Where the peer and the roster differ";
            // 3.15).
            let in_roster: BTreeSet<DeviceId> = space
                .roster()
                .members_in()
                .filter(|(_, state)| state.level == Level::Administer)
                .filter_map(|(member, _)| member.device_id())
                .collect();
            let in_skeleton: BTreeSet<DeviceId> = space.administrator_slots().into_keys().collect();
            self.skeleton_differs = space.skeleton().is_some() && in_roster != in_skeleton;
            self.differs_by = if self.skeleton_differs {
                in_roster
                    .symmetric_difference(&in_skeleton)
                    .copied()
                    .collect()
            } else {
                BTreeSet::new()
            };
            self.slots_in = space
                .skeleton()
                .map(|skeleton| {
                    skeleton
                        .merged()
                        .iter()
                        .filter(|(_, state)| state.is_in)
                        .map(|(slot, _)| *slot)
                        .collect()
                })
                .unwrap_or_default();
            self.slots_feature = SlotsFeature::of(&space);
            // The grants' keys, and the keys of the checkpoint record's
            // members, whose grants the view no longer holds (crypto.md,
            // 2.3, "Keys by their hash").
            let mut found = space.screened().keys().clone();
            if let Some(root) = space.root_keys() {
                found.extend(root);
            }
            if found != self.found_keys {
                self.found_keys = found;
            }
            self.awaits_keys = space.view().iter().any(|id| {
                matches!(
                    space.screened().signature(*id),
                    Some(frasil_space::Signature::NoHybridKey)
                )
            });
            self.forks = space.forks().clone();
            self.policy = *space.policy();
            self.valid = space.valid().into_iter().collect();
            self.roster_events = space.valid_roster().iter().copied().collect();
            self.grants_made = space.grants_made();
            #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
            {
                self.administrator_authors = space
                    .view()
                    .iter()
                    .copied()
                    .filter(|id| {
                        log.event(*id).is_some_and(|event| {
                            event.kind() == kind::SPACE
                                && !event.is_genesis()
                                && space
                                    .roster_at(&space.place_of(*id))
                                    .is_administrator(&event.author().0)
                        })
                    })
                    .collect();
            }
            self.refs_named = space
                .view()
                .iter()
                .filter_map(|id| space.opened(*id))
                .flat_map(|opened| opened.inner.refs.iter().map(|r| (r.log, r.id)))
                .collect();
            // The root of a checkpoint's world names its record's `named`
            // IDs (roster.md, 3.15.5 The world after a checkpoint).
            self.valid_named = space
                .valid()
                .into_iter()
                .flat_map(|id| space.refs_of(id).iter().map(|r| (r.log, r.id)))
                .chain(
                    space
                        .world()
                        .into_iter()
                        .flat_map(|world| world.named.iter().map(|r| (r.log, r.id))),
                )
                .collect();
            let parts = &self.visible_parts;
            let grants_made = &self.grants_made;
            self.answers_named = space
                .valid()
                .into_iter()
                .filter_map(|id| Some((id, log.event(id)?, space.opened(id)?)))
                .flat_map(|(id, event, opened)| {
                    let rotates = parts.rotates(event);
                    opened
                        .inner
                        .refs
                        .iter()
                        .filter(move |r| {
                            rotates || grants_made.contains(&(id, MemberRef::space(r.log.0)))
                        })
                        .map(|r| (r.log, r.id))
                        .collect::<Vec<_>>()
                })
                .collect();
            // The root of a checkpoint's world, which rotates, names in its
            // sealed refs the IDs its record names (roster.md, 3.15.5,
            // "Granted spaces"): a checkpoint of a granted space answered
            // before it stays answered.
            if let Some(world) = space.world() {
                self.answers_named
                    .extend(world.named.iter().map(|r| (r.log, r.id)));
            }
            let view_current = graph.current(Kind::Content);
            // An event that follows a checkpoint is judged in its world and
            // sealed under a state of it (roster.md, 3.15.5, else
            // `StaleSeal`). While the device follows a checkpoint not yet in
            // effect, it seals under the current state of that checkpoint's
            // world (3.15.7, "Following"): the view's may come from before
            // the checkpoint or from beside it. One that follows none cites
            // nothing after the checkpoints it avoids.
            let fence = judgement
                .as_ref()
                .and_then(|judgement| Self::fence_of(&judgement.facts, &judgement.statuses));
            // While no checkpoint is in effect, a rotation signed behind the
            // fence reached only the devices its wraps count for, whoever
            // the roster at its place holds: what a space that grants this
            // one reads of it (keys.md, 3.9).
            if let Some(fence) = fence.as_ref().filter(|_| held_back.is_some()) {
                facts.reached_only(&crate::healing::grant_reached(&space, log, &graph, fence));
            }
            if !self.facts.as_ref().is_some_and(|old| old.reads_as(&facts)) {
                self.changed_for_others = true;
            }
            self.facts = Some(facts);
            let view_grant = graph.current(Kind::Grant);
            let (plain_grant, world_grant) = match (&judgement, &view_grant, &held_back) {
                (Some(judgement), Some(state), Some(_)) if state.ids().len() > 1 => self
                    .other_grants(
                        &judgement.facts,
                        following.as_ref(),
                        held_back.as_ref(),
                        log,
                        options,
                    ),
                _ => (None, None),
            };
            self.world_grant.clone_from(&world_grant);
            let others: Vec<RotationSet> = plain_grant.into_iter().chain(world_grant).collect();
            // The device's own removals and demotions beside the checkpoint
            // it follows go again in events valid in that checkpoint's
            // world: a change the world refuses is left out (roster.md,
            // 3.15.7, "Work concurrent with a checkpoint").
            self.current = match &judgement {
                Some(judgement) => self.sealing_current(
                    view_current.clone(),
                    &judgement.facts,
                    following.take(),
                    held_back.as_ref(),
                    log,
                    options,
                    Some((&mut beside, &me.device)),
                ),
                None => view_current.clone(),
            };
            self.principals = principals_in_force(&space, log, &graph);
            self.noticed = graph.noticed();
            self.sealed_to = self
                .current
                .as_ref()
                .map(|state| graph.sealed_to(state))
                .unwrap_or_default();
            self.grant_current = crate::healing::granting(
                &space,
                log,
                &graph,
                fence.as_ref(),
                view_grant.clone(),
                others,
            );
            // While a checkpoint waits, the device's events cite nothing
            // beyond its fence, nor do those of devices like it: what the
            // heal test counts for them (`crate::healing::Fence`).
            let sealing = self
                .current
                .as_ref()
                .filter(|_| fence.is_some() && self.current != view_current);
            let called = {
                let granting = self
                    .grant_current
                    .as_ref()
                    .filter(|_| self.grant_current != view_grant);
                // The states before the checkpoint the view is rooted at:
                // each earlier stretch of the chain, and, of a past it
                // forgot, the rotations whose secrets it keeps because
                // they still open what it reads (roster.md, 3.15.6, "What
                // must be kept"), with no event that links them. Those are
                // the rotations it dropped, and the genesis, which it keeps
                // and which precedes every checkpoint.
                let kept = (rooted && self.forgot_some()).then(|| {
                    let dropped = |id: &EventId| {
                        matches!(
                            self.checkpoints.dropped_origins.get(id),
                            Some(frasil_store::tables::DroppedOrigin::Held { .. })
                        )
                    };
                    frasil_space::keygraph::Unreached::unlinked(
                        self.secrets
                            .iter()
                            .filter(|(id, secrets)| {
                                secrets.content.is_some() && (dropped(id) || **id == log.id())
                            })
                            .map(|(id, _)| RotationSet::single(*id)),
                    )
                });
                let earlier: Vec<&frasil_space::keygraph::Unreached> = earlier_facts
                    .as_deref()
                    .map_or(&[][..], |stretches| stretches.states())
                    .iter()
                    .chain(kept.as_ref())
                    .collect();
                crate::healing::heals(
                    &space,
                    log,
                    &graph,
                    fence.as_ref(),
                    sealing,
                    granting,
                    crate::healing::Past {
                        earlier: &earlier,
                        told,
                        holds: &|state| self.holds_state(state),
                    },
                )
            };
            self.heals = called.heals;
            self.lacking = called.lacking;
            self.entitled = called.entitled;
            self.owed_with_history = called.unreached;
            self.owed_before = called.before;
            let reads = &self.unit_reads;
            let mut owed = crate::top_ups::owed(&space, log, &carried, |event| {
                let unit = reads.unit(event).ok()?;
                Some(match &unit.body.reference {
                    KeyReference::Set(state) | KeyReference::Restricted { own: state, .. } => {
                        state.ids().to_vec()
                    }
                })
            });
            // A top-up a stretch before the last checkpoint leaves owed
            // stays owed in its world, until a valid body-keys unit there
            // carries the key (admission.md, 3.12 Top-ups, "After a
            // checkpoint"). Those events precede the world's.
            if let Some(earlier) = self
                .earlier_facts
                .as_deref()
                .filter(|earlier| !earlier.top_ups().is_empty())
            {
                let handed = crate::top_ups::handed(&space, &carried);
                let before = earlier
                    .top_ups()
                    .iter()
                    .copied()
                    .filter(|id| !handed.contains(id));
                owed.ids = before.chain(owed.ids).collect();
            }
            // The units' body keys: derived from the state, or handed over,
            // each checked against the seal's commitment. Read from the
            // event, since a kept reading lets its sealed bytes go once its
            // stream took the content.
            self.top_up_keys = owed
                .ids
                .iter()
                .filter_map(|id| {
                    let event = log.event(*id).filter(|e| e.kind() == kind::UNIT)?;
                    let unit = Unit::from_event(event.clone()).ok()?;
                    unit.body_key_at_member(&unit_keys).map(|key| (*id, key))
                })
                .collect();
            self.top_ups = owed.ids;
            self.break_frontier = owed.frontier;
            // The verdicts under the chain in effect, late ones included.
            let verdict = |id: &EventId| {
                judgement
                    .as_ref()
                    .and_then(|judgement| judgement.statuses.get(id).copied())
                    .or_else(|| skeleton_view.status(*id).copied())
            };
            self.uncounted =
                crate::top_ups::uncounted(log, skeleton_view.view(), verdict, &carried);
            if self.system_stream.is_none() {
                self.system_stream = space
                    .opened(log.id())
                    .and_then(|opened| opened.genesis())
                    .map(|genesis| genesis.system_stream);
            }
            if let Some(judgement) = &judgement {
                for (id, status) in &judgement.statuses {
                    note_void_cuts(&mut self.void_cuts, log.event(*id), status);
                    self.statuses.insert(*id, *status);
                }
                self.valid = self
                    .statuses
                    .iter()
                    .filter(|(_, status)| status.is_valid())
                    .map(|(id, _)| *id)
                    .collect();
                self.roster = judgement.roster.clone();
                self.policy = judgement.policy;
                let valid = &self.valid;
                self.roster_events.retain(|id| valid.contains(id));
                self.grants_made.retain(|(id, _)| valid.contains(id));
            }
            self.checkpoints.facts = judgement
                .as_ref()
                .map(|judgement| judgement.facts.clone())
                .unwrap_or_default();
            self.checkpoints.facts.beside = beside;
            self.checkpoints.facts.apart = apart.checkpoints;
            // Without a judgement the view holds no checkpoint: its growth
            // counts from the genesis, so that the first one is proposed.
            if judgement.is_none() {
                self.checkpoints.facts.growth = crate::checkpoints::plain_growth(log, &space);
            }
            self.checkpoints.records = judgement
                .as_ref()
                .map(|judgement| judgement.records.clone())
                .unwrap_or_default();
            self.checkpoints.before = judgement
                .as_ref()
                .and_then(|judgement| judgement.before.clone());
            self.checkpoints.past_units = judgement
                .as_ref()
                .and_then(|judgement| judgement.past_units.clone());
            if self.checkpoints.kept.is_none() {
                self.checkpoints.kept = judgement
                    .as_ref()
                    .and_then(|judgement| judgement.kept.clone());
            }
            // A rival whose past the replica now holds whole: it no longer
            // judges from its kept checkpoint alone, and the next judgement
            // reads the rival's past as a replica that kept everything does
            // (roster.md, 3.15.6). The verdicts it froze stay.
            if !self.checkpoints.facts.rivals.is_empty()
                && self.checkpoints.facts.rival_wanted.is_empty()
            {
                self.checkpoints.kept = None;
                self.checkpoints.kept_id = None;
            }
            // Units in the world are read there; the others, in the past of
            // the checkpoint in effect or late, with the verdicts the
            // judgement gave them and, for those of that past, with what
            // the view that judged each reads at its place.
            units = match (&judgement, &whole) {
                (Some(judgement), Some(whole)) => {
                    let mut units = self.units_of(&space, log, &unit_keys, None, None, None);
                    let in_world = space.view();
                    let rest: Vec<EventId> = log
                        .canonical_in(whole.view())
                        .into_iter()
                        .filter(|id| !in_world.contains(id))
                        .collect();
                    // A replica that forgot keeps the units of its kept
                    // checkpoint's past with what it froze of them, which
                    // `units_of` reads, never the whole view, which lacks
                    // the grants it forgot.
                    let (frozen, rest): (Vec<EventId>, Vec<EventId>) =
                        rest.into_iter().partition(|id| self.kept_frozen(log, id));
                    units.extend(self.units_of(
                        whole,
                        log,
                        &unit_keys,
                        Some(&rest),
                        Some(&judgement.statuses),
                        past_units.as_deref(),
                    ));
                    if !frozen.is_empty() {
                        units.extend(self.units_of(
                            &space,
                            log,
                            &unit_keys,
                            Some(&frozen),
                            Some(&judgement.statuses),
                            None,
                        ));
                    }
                    units.sort_unstable_by_key(|unit| (unit.height, unit.id));
                    units
                }
                (Some(judgement), None) => self.units_of(
                    &space,
                    log,
                    &unit_keys,
                    None,
                    Some(&judgement.statuses),
                    past_units.as_deref(),
                ),
                (None, _) => self.units_of(&space, log, &unit_keys, None, None, None),
            };
            stable_snapshot_units(&space, &units, &mut self.stable_snapshots);
            // Kept for the next refresh, unless a list copy waits for the
            // device. A view judged with its checkpoints keeps its world's
            // resolutions beside the plain one, while nothing but units
            // after the checkpoint in effect would change them.
            let facts = &self.checkpoints.facts;
            let world_resumable = facts.pending.is_empty()
                && facts.rivals.is_empty()
                && facts.rival_wanted.is_empty()
                && self.checkpoints.propose.is_none();
            if refreshed.list_events.is_empty() && judgement.is_none() {
                carried_on = space.into_resolved().map(|resolved| Appendable {
                    resolved,
                    placed: log.placed_count(),
                    revision: log.revision(),
                    inputs: inputs.clone(),
                    copies,
                    world: None,
                });
            } else if refreshed.list_events.is_empty()
                && world_resumable
                && let Some(whole) = whole
            {
                let keys = space.into_resolved_world();
                let resolved = whole.into_resolved();
                if let Some(judgement) = judgement
                    && let (Some(world), Some(judged), Some(keys), Some(resolved)) =
                        (judgement.world, judgement.world_resolved, keys, resolved)
                {
                    let tips = world.record().tips.clone();
                    carried_on = Some(Appendable {
                        resolved,
                        placed: log.placed_count(),
                        revision: log.revision(),
                        inputs: inputs.clone(),
                        copies,
                        world: Some(Box::new(WorldParts {
                            checkpoint: world.checkpoint(),
                            log: world.into_log(),
                            judged,
                            keys,
                            unreadable: judgement.world_unreadable,
                            tips,
                            inputs: self.checkpoint_inputs(),
                        })),
                    });
                }
            }
            break;
        }
        if let Some(added) = &fast {
            // The units added join the citable events when their past is.
            if let Some((citable, heads)) = &mut self.citable {
                let mut ordered = added.clone();
                ordered.sort_unstable_by_key(|&id| (log.height(id).unwrap_or(0), id));
                for id in ordered {
                    let Some(event) = log.event(id) else {
                        continue;
                    };
                    let past = event.parents().iter().all(|parent| {
                        citable.contains(parent)
                            || self
                                .citable_settled
                                .is_some_and(|c| log.precedes(*parent, c))
                            || (!log.contains(*parent)
                                && (log.stub(*parent).is_some()
                                    || log.witnessed(*parent).is_some()))
                    });
                    if past && accepts(log, &self.statuses, &self.opened_space_events, &id) {
                        citable.insert(id);
                        for parent in event.parents() {
                            heads.remove(parent);
                        }
                        // A unit placed after an event that cites it, as a
                        // cover unit fetched after the snapshot placed
                        // against its stub, is in a head's past: no head
                        // (events.md, 3.3, "Parents are the heads").
                        if !heads.iter().any(|&head| log.precedes(id, head)) {
                            heads.insert(id);
                        }
                    }
                }
            }
            self.citable_at = (log.placed_count(), log.revision());
            self.walked = self.walk();
            for id in added {
                refreshed.changed.push(*id);
                self.changed_log = true;
                self.holds_back |= self.statuses.get(id).is_some_and(|status| {
                    status
                        .class()
                        .is_some_and(|class| class.sort() != Sort::Final)
                });
            }
            self.appendable = carried_on;
            self.load_streams(registry);
            self.hand_units(units, registry, true);
            return refreshed;
        }
        for id in log.canonical() {
            if previous.get(&id) != self.statuses.get(&id) {
                refreshed.changed.push(id);
                self.changed_log = true;
                if log.event(id).is_some_and(|e| e.kind() != kind::UNIT) {
                    self.changed_for_others = true;
                }
            }
        }
        if !refreshed.taken.is_empty()
            || !refreshed.states.is_empty()
            || !refreshed.bodies.is_empty()
        {
            self.changed_for_others = true;
        }
        self.holds_back = self.statuses.values().any(|status| {
            status
                .class()
                .is_some_and(|class| class.sort() != Sort::Final)
        });
        // The space events whose verdict waits: a content unit placed
        // later changes none of them (roster.md, 3.18 Handing out keys
        // while an event waits).
        let extension = RosterClass::from(frasil_base::ErrorClass::ExtensionRequired);
        self.unjudged_placed = match self.holds_back {
            false => BTreeMap::new(),
            true => self
                .statuses
                .iter()
                .filter(|(_, status)| {
                    status.class().is_some_and(|class| {
                        matches!(class.sort(), Sort::Pending | Sort::Held) && class != extension
                    })
                })
                .filter_map(|(id, _)| log.event(*id))
                .filter(|event| event.kind() == kind::SPACE)
                .map(|event| (event.id(), *event.author()))
                .collect(),
        };
        self.appendable = carried_on;
        let (citable, settled) = self.citable_view(log);
        let heads = log.heads_in(&citable).into_iter().collect();
        self.citable = Some((citable, heads));
        self.citable_settled = settled;
        self.citable_at = (log.placed_count(), log.revision());
        self.walked = self.walk();
        self.load_streams(registry);
        self.hand_units(units, registry, false);
        refreshed
    }

    /// What a resolution reads besides the log: the keys, the other logs
    /// and spaces, the grant seeds, the device's own invite and recovery
    /// keys, the system stream and a restricted space's parent, written
    /// out so that two refreshes that read the same compare equal.
    /// Whether the administrators the skeleton resolves and those of the
    /// roster differ in this view: until the difference is repaired, an
    /// administrator signs no acknowledgement or vote (peers.md, 3.15).
    pub(crate) fn skeleton_differs(&self) -> bool {
        self.skeleton_differs
    }

    /// Whether the checkpoint this device follows waits for votes and its
    /// record uses feature 4: its pseudonym's skeleton events after it vote
    /// for it while the skeleton and the roster differ (peers.md, 3.15 The
    /// administrator's duties).
    pub(crate) fn votes_for_feature_slots(&self) -> bool {
        let facts = self.checkpoint_facts();
        facts
            .following
            .filter(|&following| Some(following) != facts.last())
            .and_then(|following| self.checkpoints.records.get(&following))
            .is_some_and(|record| record.uses(frasil_space::checkpoint_record::FEATURE_SLOTS))
    }

    /// Whether the skeleton and the roster differ only by administrators
    /// the record of the checkpoint in effect gives no `slot` entry: this
    /// device's pseudonym still votes for that checkpoint's cut, which the
    /// next checkpoint, the only repair, needs in effect (peers.md, 3.15
    /// The administrator's duties).
    pub(crate) fn votes_for_cut_in_effect(&self) -> bool {
        self.skeleton_differs
            && self
                .checkpoint_facts()
                .last()
                .and_then(|last| self.checkpoints.records.get(&last))
                .is_some_and(|record| {
                    self.differs_by
                        .is_subset(&crate::checkpoints::without_slot(record))
                })
    }

    /// Whether `slot` is in in the merged skeleton.
    pub(crate) fn slot_is_in(&self, slot: &frasil_peers::body::SlotId) -> bool {
        self.slots_in.contains(slot)
    }

    /// Whether a roster event that removes `device`, an administrator, or
    /// demotes it below `administer`, takes no twin in the current world:
    /// its record uses feature 4 and no slot of that world's skeleton is
    /// made for `device`, in or out (roster.md, 3.8, "A lowering without a
    /// slot").
    pub(crate) fn lowers_without_twin(&self, device: &DeviceId) -> bool {
        self.slots_feature
            .as_ref()
            .is_some_and(|world| !world.holders.contains(device))
    }

    /// The slots of the cut of the checkpoint in effect that are in and
    /// that no entry of its record names, with their ranks, where that
    /// record uses feature 4; empty otherwise.
    pub(crate) fn unnamed_slots(&self) -> &[(frasil_peers::body::SlotId, u8)] {
        self.slots_feature
            .as_ref()
            .map_or(&[], |world| world.unnamed.as_slice())
    }

    /// The state the device seals under, for `view` the current content
    /// state of the view it derives its keys from, with `facts` and
    /// `following` as its judgement gave them and `plain` the view that
    /// holds the waiting checkpoints back, when the device read another:
    /// [`Self::sealing_state_from`] while it follows a checkpoint not yet
    /// in effect, [`Self::avoiding_state`] while it follows none, else
    /// `view`.
    #[allow(clippy::too_many_arguments)]
    fn sealing_current(
        &self,
        view: Option<RotationSet>,
        facts: &crate::checkpoints::Facts,
        following: Option<(frasil_space::KeyWorld, Option<frasil_space::Resolved>)>,
        plain: Option<&Space<'_>>,
        log: &Log,
        options: Options<'_>,
        beside: Option<(&mut Vec<frasil_space::Change>, &DeviceId)>,
    ) -> Option<RotationSet> {
        match facts.following {
            Some(c) if facts.last() != Some(c) => self
                .sealing_state_from(view.clone(), following, log, options, c, beside)
                .or(view),
            Some(_) => view,
            None => self.avoiding_state(view, plain, log, &facts.avoided()),
        }
    }

    /// The state a device that follows checkpoint `c`, which still waits
    /// for votes, seals under (roster.md, 3.15.7, "Following"): the
    /// current state of `c`'s world, `world` resolved, whether or not the
    /// device holds its key yet, as in a space without a checkpoint, where
    /// an edit waits for the key. Only when the world does not resolve:
    /// the view's current state when that is a state of `c`'s world, or
    /// `c`'s own rotation, if the device holds it. `None` otherwise, where
    /// the view's current state stays.
    fn sealing_state(
        &self,
        world: Option<&Space<'_>>,
        view: Option<RotationSet>,
        log: &Log,
        c: EventId,
    ) -> Option<RotationSet> {
        let held = |state: &RotationSet| self.state_key(state).is_some();
        let reads = &self.unit_reads;
        let in_world = world.and_then(|world| {
            SpaceHistory::with_units(world, |event| {
                match &reads.unit(event).ok()?.body.reference {
                    KeyReference::Set(state) | KeyReference::Restricted { own: state, .. } => {
                        Some(state.clone())
                    }
                }
            })
            .key_graph()
            .current(Kind::Content)
        });
        let after = |state: &RotationSet| {
            state
                .ids()
                .iter()
                .all(|&id| id == c || log.follows(id, c) == Ok(true))
        };
        following_state(
            in_world,
            view.filter(after),
            RotationSet::new([c]).ok(),
            held,
        )
    }

    /// The state a device that follows no waiting checkpoint seals under:
    /// `current`, unless a rotation of it is or follows a checkpoint of
    /// `avoided`, which the device cites nothing after (roster.md, 3.15.7,
    /// "Following"); then the current state of `plain`, the view that holds
    /// the waiting checkpoints and what follows them back.
    fn avoiding_state(
        &self,
        current: Option<RotationSet>,
        plain: Option<&Space<'_>>,
        log: &Log,
        avoided: &BTreeSet<EventId>,
    ) -> Option<RotationSet> {
        let after = current.as_ref().is_some_and(|state| {
            state.ids().iter().any(|&id| {
                avoided
                    .iter()
                    .any(|&c| id == c || log.follows(id, c) == Ok(true))
            })
        });
        let Some(plain) = plain.filter(|_| after) else {
            return current;
        };
        let reads = &self.unit_reads;
        SpaceHistory::with_units(plain, |event| {
            match &reads.unit(event).ok()?.body.reference {
                KeyReference::Set(state) | KeyReference::Restricted { own: state, .. } => {
                    Some(state.clone())
                }
            }
        })
        .key_graph()
        .current(Kind::Content)
    }

    /// The current grant states of the view that holds the waiting
    /// checkpoints back, then of the followed checkpoint's world
    /// ([`crate::healing::granting`]).
    fn other_grants(
        &self,
        facts: &crate::checkpoints::Facts,
        following: Option<&(frasil_space::KeyWorld, Option<frasil_space::Resolved>)>,
        plain: Option<&Space<'_>>,
        log: &Log,
        options: Options<'_>,
    ) -> (Option<RotationSet>, Option<RotationSet>) {
        let reads = &self.unit_reads;
        let grant = |space: &Space<'_>| {
            SpaceHistory::with_units(space, |event| {
                match &reads.unit(event).ok()?.body.reference {
                    KeyReference::Set(state) | KeyReference::Restricted { own: state, .. } => {
                        Some(state.clone())
                    }
                }
            })
            .key_graph()
            .current(Kind::Grant)
        };
        let world = following
            .filter(|_| facts.following.is_some() && facts.following != facts.last())
            .and_then(|(world, _)| {
                crate::checkpoints::resolve_following(world, None, log, options)
            });
        (plain.and_then(&grant), world.as_ref().and_then(&grant))
    }

    /// The fence of this device's events while a checkpoint waits for
    /// votes: the checkpoint it follows, not yet in effect; otherwise those
    /// it avoids, whether or not one is in effect.
    fn fence_of(
        facts: &crate::checkpoints::Facts,
        statuses: &BTreeMap<EventId, Status>,
    ) -> Option<crate::healing::Fence> {
        match facts.following {
            Some(c) if facts.last() != Some(c) => Some(crate::healing::Fence::Following(c)),
            _ => {
                let mut avoided = facts.avoided();
                // With none in effect, a checkpoint the device holds and
                // does not accept in full, as one whose order waits for
                // events a partial replica lacks, is one it cites nothing
                // at or after either (events.md, "Accepted in full, and
                // what is cited"): it is fenced as by one it avoids. Each
                // of these opened, so none is held.
                if facts.chain.is_empty() {
                    avoided.extend(facts.parts.keys().copied().filter(|c| !judged(statuses, c)));
                }
                Some(avoided)
                    .filter(|avoided| !avoided.is_empty())
                    .map(crate::healing::Fence::Avoiding)
            }
        }
    }

    /// [`Self::sealing_state`], with `c`'s world as a judgement gave it
    /// ([`crate::checkpoints::FollowingWorld::into_parts`]) and `view` the
    /// view's current state. With `beside`, the device's own removals and
    /// demotions beside `c` and its ID, it leaves out of them each change
    /// `c`'s world refuses ([`crate::checkpoints::accepted_in_world`]).
    fn sealing_state_from(
        &self,
        view: Option<RotationSet>,
        following: Option<(frasil_space::KeyWorld, Option<frasil_space::Resolved>)>,
        log: &Log,
        options: Options<'_>,
        c: EventId,
        beside: Option<(&mut Vec<frasil_space::Change>, &DeviceId)>,
    ) -> Option<RotationSet> {
        match following {
            Some((world, resolved)) => {
                let world = crate::checkpoints::resolve_following(&world, resolved, log, options);
                if let (Some(world), Some((beside, me))) = (&world, beside) {
                    crate::checkpoints::accepted_in_world(beside, world, me);
                }
                self.sealing_state(world.as_ref(), view, log, c)
            }
            None => self.sealing_state(None, view, log, c),
        }
    }

    /// The rotations whose `key` records of kind 1 a forgetting that
    /// dropped `dropped` deletes (`frasil_store::checkpoint_state`): each
    /// dropped one whose states seal no unit or object the replica keeps,
    /// nor its current state; their secrets go from memory too.
    pub(crate) fn drop_rotation_keys(&mut self, dropped: &[EventId]) -> BTreeSet<[u8; 32]> {
        let Some(log) = &self.log else {
            return BTreeSet::new();
        };
        let mut sealing: Vec<RotationSet> = log
            .events()
            .filter(|event| event.kind() == kind::UNIT)
            .filter_map(|event| self.unit_reads.unit(event).ok())
            .map(|unit| match &unit.body.reference {
                KeyReference::Set(state) | KeyReference::Restricted { own: state, .. } => {
                    state.clone()
                }
            })
            .collect();
        // What seals an object it keeps, named by a unit or not: the space
        // snapshot a newcomer started from holds its streams' content from
        // before its admission (at-rest.md, 3.4, "Forgetting before a
        // checkpoint").
        let objects = self.objects.values().chain(self.unlocated.values());
        sealing.extend(
            objects
                .filter_map(|object| {
                    frasil_units::objects::Header::read(object.header.as_deref()?).ok()
                })
                .filter_map(|header| KeyReference::read(&header.key_reference).ok())
                .map(|reference| match reference {
                    KeyReference::Set(state) | KeyReference::Restricted { own: state, .. } => state,
                }),
        );
        sealing.extend(self.current.iter().cloned());
        sealing.extend(self.grant_current.iter().cloned());
        let dropped: BTreeSet<[u8; 32]> = dropped.iter().map(|id| id.0).collect();
        let gone = frasil_store::checkpoint_state::rotation_keys_dropped(
            self.secrets.keys().map(|id| id.0),
            &dropped,
            &sealing,
        );
        let before = self.secrets.len();
        self.secrets.retain(|id, _| !gone.contains(&id.0));
        self.keys_unstored.retain(|id| !gone.contains(&id.0));
        if self.secrets.len() != before {
            self.opening_generation = next_opening_generation();
        }
        gone
    }

    /// The events that void a unit the write rule voids (roster.md, 3.14,
    /// "The events that void an event"): read in the view that judged it, or
    /// for a unit of a forgotten past, from what was frozen of it.
    pub(crate) fn unit_voiders(&self, unit: &EventId) -> &[EventId] {
        match self.frozen_content.get(unit) {
            Some(frozen) => &frozen.voided_by,
            None => self.voiders.get(unit).map_or(&[], Vec::as_slice),
        }
    }

    /// The device whose administrator slot a pseudonym was enrolled in,
    /// as this replica's skeleton derives it.
    pub(crate) fn device_of_pseudonym(&self, pseudonym: &DeviceId) -> Option<DeviceId> {
        let slot = self
            .slots
            .enrolled
            .iter()
            .find(|(_, enrolled)| *enrolled == pseudonym)
            .map(|(slot, _)| *slot)?;
        self.slots
            .by_device
            .iter()
            .find(|(_, info)| info.slot == slot)
            .map(|(device, _)| *device)
    }

    /// Asks the next judgement to freeze the units of the past of the last
    /// checkpoint of the chain in effect, which the device is about to
    /// forget; `false` when there is none to forget.
    pub(crate) fn request_freeze(&mut self) -> bool {
        let Some(c) = self.checkpoints.facts.last() else {
            return false;
        };
        if self
            .checkpoints
            .kept
            .as_ref()
            .is_some_and(|kept| kept.checkpoint == c)
        {
            return false;
        }
        if matches!(&self.checkpoints.facts.frozen_units, Some((at, _)) if *at == c) {
            return false;
        }
        self.checkpoints.freeze = Some(c);
        self.appendable = None;
        true
    }

    /// Whether an event is one of the kept checkpoint's past that this
    /// replica, having forgotten that past, keeps with its verdict: a unit,
    /// a root, an enrolment, a release or a restore (roster.md, 3.15.6,
    /// "What must be kept"). Its place is gone with the past: what reads a
    /// unit's author's standing reads it at the root of the world, whose
    /// record carries it, and what reads the skeleton cuts counts it in the
    /// kept checkpoint's past, which the log no longer orders it in.
    pub(crate) fn kept_frozen(&self, log: &Log, id: &EventId) -> bool {
        let Some(c) = self
            .checkpoints
            .kept
            .as_ref()
            .map(|kept| kept.checkpoint)
            .or(self.checkpoints.kept_id)
        else {
            return false;
        };
        self.checkpoints.frozen.contains_key(id)
            || (self.checkpoints.recorded.contains_key(id) && log.follows(*id, c) != Ok(true))
    }

    /// What a judgement with checkpoints reads besides the log's placed
    /// events and [`Self::refresh_inputs`]: the kept checkpoint and the
    /// verdicts kept of its past, the record objects and their keys, the
    /// checkpoint envelopes and stubs kept, and the dropped events. A world
    /// is resumed only while these are as they were.
    fn checkpoint_inputs(&self) -> Vec<u8> {
        let held = &self.checkpoints;
        let mut out = Vec::new();
        let id = |out: &mut Vec<u8>, bytes: &[u8]| out.extend_from_slice(bytes);
        if let Some(kept) = &held.kept {
            id(&mut out, &kept.checkpoint.0);
        }
        out.push(0xff);
        if let Some(c) = held.kept_id {
            id(&mut out, &c.0);
        }
        out.push(0xff);
        for counted in [
            held.frozen.len(),
            held.recorded.len(),
            held.judged_whole.len(),
            held.object_keys.len(),
            held.record_reads.len(),
            usize::from(held.later_descriptor),
            held.envelopes.len(),
            held.handed.len(),
            held.restored_dropped.len(),
            held.dropped_origins.len(),
        ] {
            out.extend_from_slice(&(counted as u64).to_be_bytes());
        }
        for c in held.object_keys.keys() {
            id(&mut out, &c.0);
        }
        out.push(0xff);
        if let Some(log) = &self.log {
            for envelope in log.kept_envelopes() {
                id(&mut out, &envelope.id().0);
            }
            out.push(0xff);
            out.extend_from_slice(&(log.stubs().count() as u64).to_be_bytes());
        }
        out
    }

    fn refresh_inputs(&self, me: &Me, held: &Others<'_>) -> Vec<u8> {
        self.refresh_inputs_reading(me, held, |_| true)
    }

    /// What the stretches of the chain in effect before its last checkpoint
    /// are judged under ([`crate::checkpoints::Held::earlier_inputs`]): the
    /// inputs of a refresh, of the other spaces only those whose facts they
    /// may read, the spaces the roster names and the one this space is
    /// restricted under or carved out of, and what the checkpoints read.
    fn earlier_inputs(&self, me: &Me, held: &Others<'_>) -> Vec<u8> {
        let mut out = self.refresh_inputs_reading(me, held, |space| self.reads_facts_of(space));
        out.extend(self.checkpoint_inputs());
        out
    }

    /// [`Self::refresh_inputs`], with the facts of the spaces `reads` admits
    /// only.
    fn refresh_inputs_reading(
        &self,
        me: &Me,
        held: &Others<'_>,
        reads: impl Fn(&EventId) -> bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let id = |out: &mut Vec<u8>, bytes: &[u8]| out.extend_from_slice(bytes);
        for (rotation, secrets) in &self.secrets {
            id(&mut out, &rotation.0);
            out.push(
                u8::from(secrets.content.is_some())
                    | u8::from(secrets.upload.is_some()) << 1
                    | u8::from(secrets.grant.is_some()) << 2,
            );
        }
        out.push(0xff);
        for state in self.states.keys() {
            id(&mut out, &state.encode());
        }
        out.push(0xff);
        for (event, keys) in &self.bodies {
            id(&mut out, &event.0);
            out.extend_from_slice(&(keys.len() as u64).to_be_bytes());
        }
        out.push(0xff);
        for (person, list) in held.lists {
            id(&mut out, person);
            let (placed, revision) = list.revision();
            out.extend_from_slice(&placed.to_be_bytes());
            out.extend_from_slice(&revision.to_be_bytes());
        }
        out.push(0xff);
        for (space, view) in held.spaces {
            if !reads(space) {
                continue;
            }
            id(&mut out, &space.0);
            out.extend_from_slice(&view.generation().to_be_bytes());
        }
        out.push(0xff);
        for (space, seeds) in held.grant_seeds {
            // A grant seed of a space whose facts it does not read opens
            // nothing it reads.
            if !reads(space) {
                continue;
            }
            id(&mut out, &space.0);
            for rotation in seeds.keys() {
                id(&mut out, &rotation.0);
            }
        }
        out.push(0xff);
        #[cfg(feature = "ext-recovery-agent")]
        for (list, devices) in &self.vouched {
            id(&mut out, list);
            for device in devices {
                id(&mut out, &device.0);
            }
        }
        out.push(0xff);
        #[cfg(feature = "ext-invite-links")]
        for invite in &me.invites {
            id(&mut out, &invite.device.0);
            id(&mut out, &invite.entry.0);
        }
        if let Some((member, _)) = &me.recovering {
            id(&mut out, &member.0);
        }
        out.push(0xff);
        // Keys from other sources: an event pending on keys is judged again
        // when they grow (crypto.md, "Keys by their hash").
        out.extend_from_slice(&held.keys.revision().to_be_bytes());
        out.push(0xff);
        if let Some(stream) = &self.system_stream {
            id(&mut out, &stream[..]);
        }
        out.push(0xff);
        #[cfg(feature = "ext-restricted-spaces")]
        if let Some(parent) = self.restricted.parent.and_then(|p| held.replicas.get(&p)) {
            id(&mut out, &parent.space.0);
            out.extend(parent.refresh_inputs_own());
        }
        out
    }

    /// A restricted space's parent's part of [`refresh_inputs`]: its keys
    /// and its log.
    #[cfg(feature = "ext-restricted-spaces")]
    fn refresh_inputs_own(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (rotation, secrets) in &self.secrets {
            out.extend_from_slice(&rotation.0);
            out.push(u8::from(secrets.content.is_some()));
        }
        for state in self.states.keys() {
            out.extend_from_slice(&state.encode());
        }
        if let Some(log) = &self.log {
            out.extend_from_slice(&(log.placed_count() as u64).to_be_bytes());
            out.extend_from_slice(&log.revision().to_be_bytes());
        }
        out
    }

    /// The events placed since a kept resolution, when it may be resolved
    /// from: the same inputs, a log changed only by placing, at a full
    /// replica with no witness, no carrier waiting, and each new event a
    /// content unit outside the system stream that is no evidence of a
    /// fork (events.md, "Chains and evidence of a fork": no other event of
    /// its author at its `seq`, and its `prev` its author's event before
    /// it).
    fn appended_units(
        &self,
        log: &Log,
        kept: &Appendable,
        inputs: &[u8],
    ) -> Option<(Vec<EventId>, Option<crate::top_ups::Frontier>)> {
        if kept.inputs != inputs
            || kept.revision != log.revision()
            || log.has_witnesses()
            || self.partial.is_some()
            || self.unresolved.is_some()
            || !self.carried.is_empty()
            || !self.carried_stubs.is_empty()
            || log.has_provisional()
        {
            return None;
        }
        let system = self.system_stream?;
        let added = log.placed_since(kept.placed);
        for id in added {
            let event = log.event(*id)?;
            if event.kind() != kind::UNIT || kept.resolved.view().contains(id) {
                return None;
            }
            let unit = self.unit_reads.unit(event).ok()?;
            if unit.body.stream == system {
                return None;
            }
            // A merged state other than the current one may be a state a
            // member is entitled to and lacks, which only a full resolution
            // finds (keys.md, "Deliveries", item 2).
            if let KeyReference::Set(state) = &unit.body.reference
                && state.len() > 1
                && self.current.as_ref() != Some(state)
            {
                return None;
            }
            let author = event.author();
            if log.chain_at(author, event.seq()).any(|other| other != *id) {
                return None;
            }
            if let Some(prev) = event.prev()
                && let Some(previous) = log.event(prev)
                && (previous.author() != author
                    || previous.seq().checked_add(1) != Some(event.seq()))
            {
                return None;
            }
        }
        // Past a break, each unit must follow every break: one that may be
        // concurrent with one may be owed a top-up (admission.md,
        // "Top-ups"), which only a full resolution finds.
        let frontier = match &self.break_frontier {
            Some(frontier) => {
                let mut frontier = frontier.clone();
                for id in added {
                    if !frontier.admit(log, log.event(*id)?) {
                        return None;
                    }
                }
                Some(frontier)
            }
            None => None,
        };
        Some((added.to_vec(), frontier))
    }

    /// The units of the view that opened, with their content and context,
    /// and each one's verdict by the write rule.
    fn units_of(
        &self,
        space: &Space<'_>,
        log: &Log,
        keys: &impl UnitKeys,
        among: Option<&[EventId]>,
        statuses: Option<&BTreeMap<EventId, Status>>,
        past: Option<&BTreeMap<EventId, frasil_space::FrozenUnit>>,
    ) -> Vec<OpenedUnit> {
        let Some(system) = self.system_stream else {
            return Vec::new();
        };
        // The streams about to load from a space snapshot's entry in this
        // refresh.
        let loading: BTreeSet<StreamId> = self
            .pending_streams
            .iter()
            .filter(|entry| self.entry_loads_now(entry))
            .map(|entry| entry.stream)
            .collect();
        let mut out = Vec::new();
        // List copies belong to each unit's own past, so context is
        // cached per unit, even when units share a roster place.
        let mut capabilities_at: BTreeMap<AuthorAtUnit, (Capabilities, Option<ContentOutcome>)> =
            BTreeMap::new();
        let ids = match among {
            Some(ids) => {
                let mut ids = ids.to_vec();
                ids.sort_unstable_by_key(|&id| (log.height(id).unwrap_or(0), id));
                ids
            }
            None => log.canonical_in(space.view()),
        };
        for id in ids {
            let event = log.event(id).expect("a view's events are placed");
            if event.kind() != kind::UNIT {
                continue;
            }
            let status = statuses
                .and_then(|statuses| statuses.get(&id))
                .or_else(|| space.status(id));
            let Some(status) = status else {
                continue;
            };
            let valid = status.is_valid();
            // The verdict before the seal: a unit neither valid nor finally
            // refused is not opened here for the first time (units.md, 3.2
            // A unit, at a member). A unit whose verdict is not decided, such as one held pending
            // (units.md, 3.15 "Pending, never applied"), is never applied:
            // one never handed waits to be, and one handed before is handed
            // again, so that its stream stops applying its content and
            // rebuilds (units.md, 3.8 Rebuilds).
            let decided = valid || matches!(status.class().map(Class::sort), Some(Sort::Final));
            if !decided && !self.handed.contains_key(&id) {
                continue;
            }
            // A unit not yet handed to its stream needs its content, and so
            // does one of a stream about to load from a snapshot in this
            // refresh, which is handed again after the cover.
            let reloads = self.handed.contains_key(&id)
                && self
                    .unit_reads
                    .unit(event)
                    .is_ok_and(|unit| loading.contains(&unit.body.stream));
            #[cfg(test)]
            if reloads {
                self.reloaded
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let handed = self.handed.contains_key(&id) && !reloads;
            let opened = if handed {
                self.unit_reads.read_open(event, keys, Some(&system))
            } else {
                self.unit_reads.unit(event).and_then(|unit| {
                    let inner = self.unit_reads.open_whole(&unit, keys, Some(&system))?;
                    Ok((unit, inner))
                })
            };
            let Ok((unit, inner)) = opened else {
                continue;
            };
            // The author's capabilities at the unit's place: those of its
            // strongest path (units.md, 3.17 "Capability checks"). With no
            // path found, the content waits for a log not held, or is
            // refused: never checked as an unnarrowed writer's.
            let author = event.author().0;
            // What forgetting froze of the unit, at its own place, wins
            // over any reading of a place the replica no longer holds.
            let frozen = self
                .frozen_content
                .get(&id)
                .filter(|_| self.kept_frozen(log, &id))
                .map(|frozen| {
                    (
                        frozen.capabilities.clone(),
                        crate::frozen::unreached(frozen),
                    )
                });
            // A unit of the past of the checkpoint in effect is read in the
            // view that judged it (roster.md, 3.15.5, "Verdicts"), as a
            // replica that forgot that past reads what it froze.
            let judged = past.and_then(|past| past.get(&id)?.reach.clone());
            let (capabilities, unreached) = match frozen {
                Some(frozen) => frozen,
                None => capabilities_at
                    .entry((id, author))
                    .or_insert_with_key(|_| {
                        unit_capabilities(judged.unwrap_or_else(|| space.author_reach(id)))
                    })
                    .clone(),
            };
            // Content that is not applied for now waits, as content whose
            // author's capabilities wait for a log does: a unit whose
            // verdict is undecided, with its class.
            let unreached = if decided {
                unreached.filter(|_| valid)
            } else {
                Some(ContentOutcome::Waiting(
                    status
                        .class()
                        .map_or(ErrorClass::Pending.name(), Class::name),
                ))
            };
            let height = log.height(id).unwrap_or(0);
            let check = content_check(
                &unit.body.stream,
                &system,
                &inner.type_,
                inner.opening.as_ref(),
                |_| true,
            );
            let snapshot = unit
                .body
                .compacts
                .clone()
                .map(|compacts| (compacts, inner.excluded.clone(), event.parents().to_vec()));
            out.push(OpenedUnit {
                id,
                stream: unit.body.stream,
                type_: inner.type_.clone(),
                opening: inner.opening.clone(),
                snapshot,
                adapter_type: inner
                    .opening
                    .as_ref()
                    .map_or_else(|| inner.type_.clone(), |o| o.type_.clone()),
                check,
                valid,
                height,
                capabilities,
                unreached,
                // A restricted space's key references carry its parent's
                // state.
                #[cfg(feature = "ext-restricted-spaces")]
                restricted: self.restricted_parent().is_some(),
                unit,
                inner,
            });
        }
        out
    }

    /// Hands units to their streams: every unit of the view, or with
    /// `appended`, those added since the units handed last.
    fn hand_units(&mut self, units: Vec<OpenedUnit>, registry: &AdapterRegistry, appended: bool) {
        let mut rebuild = BTreeSet::new();
        let mut snapshots = Vec::new();
        // Every unit of the view: the copies read of units no longer in it
        // are forgotten.
        if !appended {
            let copies: BTreeSet<EventId> = units
                .iter()
                .filter(|opened| opened.type_ == frasil_units::types::GRANTED)
                .map(|opened| opened.id)
                .collect();
            self.copies_read.retain(|id, _| copies.contains(id));
        }
        #[cfg(feature = "ext-restricted-spaces")]
        if !appended {
            self.restricted.clear_units();
        }
        for opened in units {
            // The late write it re-applies, whatever its verdict: refused
            // or late, it is re-submitted, never re-applied anew.
            #[cfg(feature = "ext-restricted-spaces")]
            if let Some(late) = opened.inner.copied_from {
                self.restricted.copied.insert((late.space, late.event));
                self.restricted.copies.insert(opened.id);
            }
            if let Some(opening) = &opened.opening {
                self.openings
                    .entry(opened.stream)
                    .or_insert_with(|| opening.clone());
            }
            #[cfg(feature = "ext-file-versions")]
            if !opened.unit.body.supersedes.is_empty() {
                let predecessors = opened
                    .unit
                    .body
                    .supersedes
                    .iter()
                    .map(|named| named.predecessor)
                    .collect();
                self.superseding
                    .insert(opened.id, (opened.stream, predecessors));
            }
            // A valid unit whose author's capabilities were not found: its
            // content waits or is refused, judged again at each resolution.
            match opened.unreached {
                Some(outcome) => {
                    self.unreached.insert(opened.id, outcome);
                }
                None => {
                    self.unreached.remove(&opened.id);
                }
            }
            if let Some((compacts, excluded, parents)) = &opened.snapshot
                && opened.valid
                && opened.check.is_ok()
                && opened.unreached.is_none()
            {
                snapshots.push((
                    opened.id,
                    opened.stream,
                    compacts.clone(),
                    excluded.clone(),
                    parents.clone(),
                ));
            }
            if let Err(class) = opened.check {
                self.refused_content.insert(opened.id, class_name(class));
                continue;
            }
            // A granted copy's content is read by its checks, and content
            // that fails them is refused (units.md, 3.11, "Granted
            // copies"); the unit stays valid either way. The outcome is
            // kept, so a copy is read once however often the view is.
            if opened.type_ == frasil_units::types::GRANTED
                && let Some(class) = *self.copies_read.entry(opened.id).or_insert_with(|| {
                    frasil_units::granted::read_granted_copy(&opened.inner.content)
                        .err()
                        .map(Class::name)
                })
            {
                self.refused_content.insert(opened.id, class);
                continue;
            }
            // A move unit's content is its move record, which no adapter
            // reads (ext-restricted-spaces.md, "Moved documents"); without
            // the extension it is kept and ignored.
            if opened.type_ == frasil_units::types::MOVE {
                #[cfg(feature = "ext-restricted-spaces")]
                if let Err(class) = self.restricted.take_move(
                    opened.id,
                    opened.stream,
                    &opened.inner.content,
                    opened.valid,
                ) {
                    self.refused_content.insert(opened.id, class_name(class));
                    continue;
                }
                #[cfg(not(feature = "ext-restricted-spaces"))]
                self.refused_content
                    .insert(opened.id, ErrorClass::UnknownAdapter.name());
                continue;
            }
            let Some(stream) = (match self.streams.entry(opened.stream) {
                std::collections::btree_map::Entry::Occupied(entry) => Some(entry.into_mut()),
                std::collections::btree_map::Entry::Vacant(entry) => registry
                    .stream(&opened.adapter_type)
                    .map(|runtime| entry.insert(runtime)),
            }) else {
                self.refused_content
                    .insert(opened.id, ErrorClass::UnknownAdapter.name());
                continue;
            };
            let valid = opened.valid;
            // Its stream applies its content only once its author's
            // capabilities are found.
            let applies = valid && opened.unreached.is_none();
            match self.handed.get(&opened.id).cloned() {
                None => {
                    stream.receive(opened.stream_unit());
                    self.handed.insert(
                        opened.id,
                        Handed {
                            stream: opened.stream,
                            valid,
                            applies,
                            capabilities: opened.capabilities.clone(),
                        },
                    );
                    // The stream holds the content now; the system stream's
                    // is read again at each refresh.
                    if Some(opened.stream) != self.system_stream {
                        self.unit_reads.release_content(opened.id);
                    }
                }
                Some(handed) => {
                    // A verdict, or the capabilities the roster or a
                    // granted space's facts give its author, changed: the
                    // stream judges its content again (units.md, 3.8
                    // Rebuilds; 3.17 "Capability checks").
                    let mut changes = Vec::new();
                    if handed.applies != applies {
                        changes.push(stream.set_valid(&opened.id.0, applies));
                    }
                    if handed.capabilities != opened.capabilities {
                        changes.push(
                            stream.set_capabilities(&opened.id.0, opened.capabilities.clone()),
                        );
                    }
                    for change in changes {
                        match change {
                            frasil_units::runtime::VerdictChange::None => {}
                            frasil_units::runtime::VerdictChange::Rebuild => {
                                rebuild.insert(opened.stream);
                            }
                            // A replica that started from a space
                            // snapshot builds the stream again as at open,
                            // over the states of its entry it stood on
                            // (units.md, 3.8 Rebuilds, "A document behind
                            // its base").
                            frasil_units::runtime::VerdictChange::InsideSnapshot => {
                                stream.fall_back();
                                self.bases.remove(&opened.stream);
                            }
                        }
                    }
                    if handed.valid != valid
                        || handed.applies != applies
                        || handed.capabilities != opened.capabilities
                    {
                        self.handed.insert(
                            opened.id,
                            Handed {
                                stream: opened.stream,
                                valid,
                                applies,
                                capabilities: opened.capabilities.clone(),
                            },
                        );
                    }
                }
            }
        }
        for stream in rebuild {
            if let Some(runtime) = self.streams.get_mut(&stream) {
                runtime.rebuild();
            }
        }
        if !appended {
            self.declared_snapshots.clear();
        }
        for (id, stream, compacts, excluded, parents) in &snapshots {
            self.declared_snapshots.insert(
                *id,
                (*stream, compacts.clone(), excluded.clone(), parents.clone()),
            );
        }
        self.refused_inside = self.snapshots_with_a_refused_unit();
        self.drop_refused_snapshots();
        for (id, stream, compacts, excluded, parents) in snapshots {
            if !self.used_snapshots.contains(&id)
                && !self.bad_compactions.contains(&id)
                && !self.refused_inside.contains(&id)
                && self.snapshot_accepted(&id)
            {
                self.snapshot_candidates
                    .insert(id, (stream, compacts, excluded, parents));
            }
        }
        self.take_snapshots();
    }

    /// Checks the valid snapshot units a refresh handed over, and uses the
    /// state of one whose cover the stream cannot rebuild (units.md,
    /// "Checking, using and settling a snapshot"): it holds none of the
    /// cover, or, once the snapshot settles, part of the cover is gone and
    /// what is left cannot be checked. Only a snapshot unit whose content
    /// its stream accepted is a candidate ("Using": "its content is not
    /// refused"), a seed never replaces a snapshot whose cover is not
    /// empty, and one the state in use already stands for, an earlier
    /// snapshot, is not used. Snapshots are taken in the order of the log,
    /// so that the later of two is the state in use whichever arrives first.
    /// A snapshot used unchecked is checked again first, as more of its
    /// past arrives.
    /// Runs again once more objects are held.
    pub(crate) fn take_snapshots(&mut self) {
        self.check_unchecked_snapshots();
        let mut candidates: Vec<_> = self
            .snapshot_candidates
            .iter()
            .map(|(id, (stream, compacts, excluded, parents))| {
                (
                    *id,
                    *stream,
                    compacts.clone(),
                    excluded.clone(),
                    parents.clone(),
                )
            })
            .collect();
        candidates.sort_by_key(|(id, ..)| (self.log.as_ref().and_then(|log| log.height(*id)), *id));
        let reader = self.checkpoint_reader();
        for (id, stream, compacts, excluded, parents) in candidates {
            if self.oversized_states.contains(&compacts.object) {
                self.bad_compactions.insert(id);
            }
            if self.used_snapshots.contains(&id)
                || self.bad_compactions.contains(&id)
                || !self.may_use_snapshot(&id, &stream, &compacts)
                || self.base_stands_for(&stream, id)
            {
                self.snapshot_candidates.remove(&id);
                continue;
            }
            let Some(log) = self.log.as_ref() else {
                return;
            };
            let Some(unit) = log.event(id).and_then(|e| Unit::from_event(e.clone()).ok()) else {
                continue;
            };
            let checked = match crate::compaction::check(log, &reader, &unit, &parents) {
                Some(crate::compaction::Checked::Failed) => {
                    self.bad_compactions.insert(id);
                    continue;
                }
                // The replica holds the past and cannot check yet: it keeps
                // the candidate, rebuilds from the units it holds, and
                // collects nothing by it (units.md, 3.6, "Checking").
                Some(crate::compaction::Checked::Waits) => continue,
                Some(crate::compaction::Checked::Passed) => Some(true),
                None => None,
            };
            let of = |x: EventId| crate::compaction::stream_of(log, x);
            let mut cover: BTreeSet<[u8; 32]> =
                frasil_units::compaction::cover_set(log, of, &compacts.covers, &stream)
                    .into_iter()
                    .map(|x| x.0)
                    .collect();
            cover.extend(compacts.covers.iter().map(|pair| pair.unit.0));
            cover.extend(compacts.stubs.iter().map(|stub| stub.id.0));
            // ext-file-versions.md, section 3.5: a key 8 that is present
            // and differs from the replica's own derivation.
            #[cfg(feature = "ext-file-versions")]
            if checked == Some(true)
                && !unit.body.supersedes.is_empty()
                && let Some(runtime) = self.streams.get(&stream)
                && runtime.adapter_type() == frasil_adapter_blobs::TYPE
                && let Some(derived) = runtime.compact(&cover)
                && !frasil_adapter_blobs::versions::supersedes_hold(
                    &derived.supersedes,
                    &unit.body.supersedes,
                )
            {
                self.bad_compactions.insert(id);
                continue;
            }
            // A replica that holds the units of the cover rebuilds from
            // them, and may use the snapshot once it settles; one that holds
            // none loads the snapshot's state in their place. One that holds
            // part, the rest gone, collected here or where the units came
            // from, and that cannot check the snapshot, loads its state once
            // it settles: what is left, such as the parents of space events
            // ("Parents of space events"), cannot rebuild the stream.
            if cover.iter().any(|x| log.event(EventId(*x)).is_some()) {
                let held = checked.is_some() || self.holds_cover(&stream, &compacts);
                if held {
                    if let Some(candidate) = self.snapshot_candidates.remove(&id)
                        && checked == Some(true)
                    {
                        self.checked_snapshots.insert(id, candidate);
                    }
                    continue;
                }
                if !self.candidate_settled(&id) {
                    continue;
                }
            }
            if self.load_snapshot(id, stream, &compacts, &excluded, cover) {
                self.unchecked_snapshots.insert(id);
            }
        }
    }

    /// Whether the state a stream uses stands for a snapshot unit: the
    /// snapshot in use covers it, as a later snapshot covers an earlier
    /// one. Where the units between the two are collected here, the cover
    /// the replica walks stops short of the earlier one; the later one's
    /// `excluded` still lists it, as every unit of its cover that applies
    /// nothing of its own (units.md, 3.5 Compacting, item 2), and so on
    /// down the snapshots it lists.
    fn base_stands_for(&self, stream: &StreamId, id: EventId) -> bool {
        if self
            .streams
            .get(stream)
            .is_some_and(|runtime| runtime.base_cover().contains(&id.0))
        {
            return true;
        }
        let mut todo: Vec<EventId> = self.bases.get(stream).copied().into_iter().collect();
        let mut seen = BTreeSet::new();
        while let Some(snapshot) = todo.pop() {
            if !seen.insert(snapshot) {
                continue;
            }
            let Some((_, _, excluded, _)) = self.declared_snapshots.get(&snapshot) else {
                continue;
            };
            if excluded.contains(&id) {
                return true;
            }
            todo.extend(
                excluded
                    .iter()
                    .filter(|unit| self.declared_snapshots.contains_key(unit))
                    .copied(),
            );
        }
        false
    }

    /// Whether the replica holds every unit of a snapshot's cover that the
    /// state its stream uses does not stand for
    /// ([`crate::compaction::holds_cover`]).
    fn holds_cover(&self, stream: &StreamId, compacts: &frasil_units::body::Compacts) -> bool {
        let Some(log) = self.log.as_ref() else {
            return false;
        };
        let based = self
            .streams
            .get(stream)
            .map(|runtime| runtime.base_cover())
            .unwrap_or_default();
        let base = self
            .bases
            .get(stream)
            .and_then(|base| self.declared_snapshots.get(base))
            .map(|(_, compacts, _, _)| compacts);
        crate::compaction::holds_cover(log, stream, compacts, base, &based)
    }

    /// Whether a candidate snapshot unit is settled (units.md, "Settling"):
    /// stable, or `gap_key_timeout` past its first sight at the last
    /// settling.
    fn candidate_settled(&self, id: &EventId) -> bool {
        let stable = self.stable_snapshots.contains(id);
        match (self.first_sight.get(id), self.settle_reading.as_ref()) {
            (Some(first), Some(now)) => {
                frasil_units::decisions::settled(stable, first, now, self.policy().gap_key_timeout)
            }
            _ => stable,
        }
    }

    /// Records the device's reading at a settling, by which snapshots
    /// settle after `gap_key_timeout`.
    pub(crate) fn set_settle_reading(&mut self, reading: Reading) {
        self.settle_reading = Some(reading);
    }

    /// Checks again each snapshot used without a check, once the replica
    /// holds its past (units.md, 3.6 "Checking"): one that passes is
    /// checked, and may be collected by; one that fails is
    /// `BadCompaction`, no longer used, and its stream drops its state and
    /// rebuilds from the earlier snapshots it used and the units it holds,
    /// over the states of its space snapshot's stream entry it stood on, as
    /// at open ([`StreamRuntime::fall_back`]).
    fn check_unchecked_snapshots(&mut self) {
        let reader = self.checkpoint_reader();
        let Some(log) = self.log.as_ref() else {
            return;
        };
        let mut passed = Vec::new();
        let mut failed = Vec::new();
        for id in &self.unchecked_snapshots {
            let Some(event) = log.event(*id) else {
                continue;
            };
            let Ok(unit) = Unit::from_event(event.clone()) else {
                continue;
            };
            match crate::compaction::check(log, &reader, &unit, event.parents()) {
                Some(crate::compaction::Checked::Passed) => passed.push(*id),
                Some(crate::compaction::Checked::Failed) => failed.push(*id),
                Some(crate::compaction::Checked::Waits) | None => {}
            }
        }
        for id in passed {
            self.unchecked_snapshots.remove(&id);
        }
        for id in failed {
            self.unchecked_snapshots.remove(&id);
            self.used_snapshots.remove(&id);
            self.stable_snapshots.remove(&id);
            self.bad_compactions.insert(id);
            let based: Vec<StreamId> = self
                .bases
                .iter()
                .filter(|(_, base)| **base == id)
                .map(|(stream, _)| *stream)
                .collect();
            for stream in based {
                self.bases.remove(&stream);
                if let Some(runtime) = self.streams.get_mut(&stream) {
                    runtime.fall_back();
                }
                // The earlier snapshots the stream used are taken again.
                let earlier: Vec<EventId> = self
                    .used_snapshots
                    .iter()
                    .copied()
                    .filter(|used| {
                        self.declared_snapshots
                            .get(used)
                            .is_some_and(|(of, ..)| *of == stream)
                    })
                    .collect();
                for used in earlier {
                    self.used_snapshots.remove(&used);
                    self.unchecked_snapshots.remove(&used);
                    if let Some(declared) = self.declared_snapshots.get(&used) {
                        self.snapshot_candidates.insert(used, declared.clone());
                    }
                }
            }
        }
    }

    /// Takes note of units collected from the store (units.md, 3.7 "At a
    /// replica").
    pub(crate) fn note_collected(&mut self, ids: impl IntoIterator<Item = EventId>) {
        self.collected.extend(ids);
    }

    /// Whether the replica no longer stores an event: its log never held
    /// it, or it was collected.
    pub(crate) fn gone(&self, id: &EventId) -> bool {
        self.collected.contains(id)
            || self
                .log
                .as_ref()
                .is_none_or(|log| !log.contains(*id) && !log.is_pending(*id))
    }

    /// Whether the base this replica started from, a space snapshot's,
    /// holds a stub for an event: a stub it keeps, opened again.
    pub(crate) fn base_stubs(&self, id: &EventId) -> bool {
        self.base
            .as_ref()
            .is_some_and(|base| base.stubs.contains_key(id))
    }

    /// The used snapshots this replica loaded without checking them, and
    /// collects nothing by.
    pub(crate) fn unchecked_snapshots(&self) -> &BTreeSet<EventId> {
        &self.unchecked_snapshots
    }

    /// Loads a snapshot's state in place of its cover: `true` once the
    /// stream uses it. A snapshot whose object fails is `BadCompaction`.
    /// One the replica may not use (see [`Self::may_use_snapshot`]) is not
    /// loaded.
    fn load_snapshot(
        &mut self,
        id: EventId,
        stream: StreamId,
        compacts: &frasil_units::body::Compacts,
        excluded: &[EventId],
        cover: BTreeSet<[u8; 32]>,
    ) -> bool {
        if !self.may_use_snapshot(&id, &stream, compacts) {
            return false;
        }
        {
            let Some(type_) = self.streams.get(&stream).map(|r| r.adapter_type()) else {
                return false;
            };
            let Some(bytes) = self.object_or_want(&compacts.object) else {
                return false;
            };
            // Bytes that do not hash to the locator the unit names are not
            // its object, and no fault of its author: they are dropped and
            // the object is fetched again (units.md, "Sync", objects).
            if !self.is_object(&compacts.object, &bytes) {
                return false;
            }
            let Ok(checked) = frasil_units::objects::check_stored(&bytes, &compacts.object) else {
                self.bad_compactions.insert(id);
                return false;
            };
            let Some((key, _)) = self.object_key(&checked.header.key_reference) else {
                return false;
            };
            let Ok(plaintext) = frasil_units::objects::read_object(
                &bytes,
                &self.space,
                Some(&key),
                &compacts.object,
            ) else {
                self.bad_compactions.insert(id);
                return false;
            };
            let Ok(snapshot) =
                frasil_units::snapshot::StreamSnapshot::read(&plaintext, &stream, type_)
            else {
                self.bad_compactions.insert(id);
                return false;
            };
            let excluded: BTreeSet<[u8; 32]> = excluded.iter().map(|x| x.0).collect();
            let supersedes = self
                .log
                .as_ref()
                .and_then(|log| log.event(id))
                .and_then(|event| Unit::from_event(event.clone()).ok())
                .map(|unit| unit.body.supersedes)
                .unwrap_or_default();
            // A replica that started from a space snapshot loads a
            // snapshot unit's state without its cover only where that
            // cover reaches before its base: a history-free one was then
            // compacted over an export, by this device or another that
            // started from one, and keeps no suggestion that export left
            // out (adapter-loro.md, 3.5, "Behind its base").
            let over_export = self.base.is_some();
            if let Some(runtime) = self.streams.get_mut(&stream)
                && if over_export {
                    runtime.use_export(snapshot.state, cover, excluded, supersedes)
                } else {
                    runtime.use_snapshot(snapshot.state, cover, excluded, supersedes)
                }
            {
                self.used_snapshots.insert(id);
                self.bases.insert(stream, id);
                self.checked_snapshots.remove(&id);
                true
            } else {
                self.bad_compactions.insert(id);
                false
            }
        }
    }

    /// Whether a snapshot unit's content was accepted (units.md, "Checking,
    /// using and settling a snapshot", "Using"): the unit was handed to its
    /// stream, valid by the write rule, and its adapter applied it. A unit
    /// that failed `WrongStream` or the stream check was never handed; one
    /// whose content the adapter refused, or ignored, shows so; one the
    /// stream's base includes was not handed over, and is older than it.
    fn snapshot_accepted(&self, id: &EventId) -> bool {
        self.handed.get(id).is_some_and(|handed| handed.valid)
            && !self.unreached.contains_key(id)
            && matches!(
                self.content_outcome(id),
                Some(ContentOutcome::Applied | ContentOutcome::Waiting(_))
            )
    }

    /// Whether a stream may load this snapshot's state: its content was
    /// accepted, and, for a seed, the stream uses no snapshot whose cover
    /// is not empty. A seed covers nothing, so its state stands in for no
    /// unit ("Using": "in place of the units it covers").
    fn may_use_snapshot(
        &self,
        id: &EventId,
        stream: &StreamId,
        compacts: &frasil_units::body::Compacts,
    ) -> bool {
        let seed_over_base = compacts.covers.is_empty()
            && self
                .streams
                .get(stream)
                .is_some_and(|runtime| !runtime.base_cover().is_empty());
        self.snapshot_accepted(id) && !seed_over_base
    }

    /// The valid snapshot units handed over whose state includes a unit
    /// this replica holds and refuses for good by the write rule: a unit
    /// of the stream by a writer of the cover, up to that writer's
    /// frontier there, that `excluded` does not list. The compactor applied
    /// it, as where a removal or a checkpoint it had not judged refuses the
    /// unit since (units.md, 3.6 "Using"; 3.8 Rebuilds). A unit of a past
    /// the replica forgot is not judged again, and counts for nothing here.
    fn snapshots_with_a_refused_unit(&self) -> BTreeSet<EventId> {
        let Some(log) = self.log.as_ref() else {
            return BTreeSet::new();
        };
        // A unit of a forgotten past keeps the verdict frozen with it,
        // whatever the view left shows (roster.md, 3.15.6); one judged
        // late only through what the replica collected above it is in its
        // checkpoint's past, where the compactor judged it (units.md, 3.7
        // Collecting, "A checkpoint's past").
        let refused: Vec<(StreamId, &Event)> = self
            .handed
            .iter()
            .filter(|(id, handed)| {
                !handed.valid
                    && self.statuses.get(id).is_some_and(|status| {
                        status.class().map(Class::sort) == Some(Sort::Final)
                            && !self.late_through_what_is_gone(log, id, status)
                    })
                    && !self.in_forgotten_past(log, id)
            })
            .filter_map(|(id, handed)| log.event(*id).map(|event| (handed.stream, event)))
            .collect();
        if refused.is_empty() {
            return BTreeSet::new();
        }
        self.declared_snapshots
            .iter()
            .filter(|(id, (stream, compacts, excluded, _))| {
                refused.iter().any(|(of, unit)| {
                    of == stream
                        && unit.id() != **id
                        && !excluded.contains(&unit.id())
                        && crate::compaction::reaches(log, compacts, unit.author(), unit.seq())
                            == Some(true)
                        && !self.off_the_cover(log, **id, compacts, unit)
                })
            })
            .map(|(id, _)| *id)
            .collect()
    }

    /// Whether a unit that a cover reaches by its writer and `seq` is seen
    /// to be on another branch of that writer's chain, so not in the cover
    /// (events.md, "Chains and evidence of a fork"): the cover's pair for
    /// the writer names another unit at that `seq`; or the replica holds
    /// another event of the writer at that `seq`, or a stub of one; or the
    /// writer forked and the snapshot unit's past, as held, lacks the unit.
    fn off_the_cover(
        &self,
        log: &Log,
        snapshot: EventId,
        compacts: &frasil_units::body::Compacts,
        unit: &Event,
    ) -> bool {
        let (author, seq, id) = (unit.author(), unit.seq(), unit.id());
        if compacts.covers.iter().any(|pair| {
            pair.writer == *author
                && pair.unit != id
                && crate::compaction::seq_of(log, pair.unit, &compacts.stubs) == Some(seq)
        }) {
            return true;
        }
        if self.forked(author) && !log.precedes(id, snapshot) {
            return true;
        }
        log.other_at(author, seq, id)
    }

    /// Stops using each snapshot whose unit is now refused, by the write
    /// rule or as content, or whose state includes a unit refused since
    /// ([`Self::snapshots_with_a_refused_unit`]) (units.md, "Checking, using and settling a
    /// snapshot", "Using"; "Rebuilds"): it is no longer used or checked,
    /// and a stream whose base it is drops that state and rebuilds from the
    /// units it holds, and from the earlier snapshots it used that are
    /// still valid, taken again as at opening, over the states of its space
    /// snapshot's stream entry it stood on ([`StreamRuntime::fall_back`]).
    /// A snapshot whose unit is not handed over, as one the stream's base
    /// includes, is left as it is.
    fn drop_refused_snapshots(&mut self) {
        let refused: Vec<EventId> = self
            .used_snapshots
            .iter()
            .chain(self.checked_snapshots.keys())
            .filter(|id| {
                self.refused_inside.contains(id)
                    || self.handed.get(id).is_some_and(|handed| {
                        !handed.valid
                            || self.unreached.contains_key(id)
                            || matches!(
                                self.content_outcome(id),
                                Some(ContentOutcome::Refused(_) | ContentOutcome::Counted)
                            )
                    })
            })
            .copied()
            .collect();
        self.snapshot_candidates
            .retain(|id, _| !self.refused_inside.contains(id));
        for id in refused {
            self.used_snapshots.remove(&id);
            self.checked_snapshots.remove(&id);
            self.unchecked_snapshots.remove(&id);
            self.stable_snapshots.remove(&id);
            let based: Vec<StreamId> = self
                .bases
                .iter()
                .filter(|(_, base)| **base == id)
                .map(|(stream, _)| *stream)
                .collect();
            for stream in based {
                self.bases.remove(&stream);
                if let Some(runtime) = self.streams.get_mut(&stream) {
                    runtime.fall_back();
                }
                // The earlier snapshots the stream used that are still
                // valid are taken again: the units they stand for may be
                // collected here (units.md, 3.7 Collecting, "A snapshot
                // that turns void").
                let earlier: Vec<EventId> = self
                    .used_snapshots
                    .iter()
                    .copied()
                    .filter(|used| {
                        self.statuses.get(used).is_some_and(Status::is_valid)
                            && self
                                .declared_snapshots
                                .get(used)
                                .is_some_and(|(of, ..)| *of == stream)
                    })
                    .collect();
                for used in earlier {
                    self.used_snapshots.remove(&used);
                    self.unchecked_snapshots.remove(&used);
                    if let Some(declared) = self.declared_snapshots.get(&used) {
                        self.snapshot_candidates.insert(used, declared.clone());
                    }
                }
            }
        }
    }

    /// Uses a checked snapshot whose cover this replica holds (units.md,
    /// "Checking, using and settling a snapshot"): its state in place of
    /// the cover, as a replica that holds none would, so that the cover can
    /// be collected. `true` once the stream uses it; `false` for one the
    /// state in use already stands for.
    pub(crate) fn use_checked_snapshot(&mut self, id: EventId) -> bool {
        let Some((stream, compacts, excluded, _)) = self.checked_snapshots.get(&id).cloned() else {
            return false;
        };
        // An earlier snapshot never replaces a later one that stands for it.
        if self.base_stands_for(&stream, id) {
            return false;
        }
        let Some(log) = self.log.as_ref() else {
            return false;
        };
        let of = |x: EventId| crate::compaction::stream_of(log, x);
        let mut cover: BTreeSet<[u8; 32]> =
            frasil_units::compaction::cover_set(log, of, &compacts.covers, &stream)
                .into_iter()
                .map(|x| x.0)
                .collect();
        cover.extend(compacts.covers.iter().map(|pair| pair.unit.0));
        cover.extend(compacts.stubs.iter().map(|stub| stub.id.0));
        self.load_snapshot(id, stream, &compacts, &excluded, cover)
    }

    /// Checked snapshots whose cover this replica holds, not yet used.
    pub(crate) fn checked_snapshots(&self) -> impl Iterator<Item = &EventId> {
        self.checked_snapshots.keys()
    }

    /// Whether a checked or used snapshot is stable in the merged view.
    pub(crate) fn is_stable_snapshot(&self, id: &EventId) -> bool {
        self.stable_snapshots.contains(id)
    }

    // -- What the device reads

    /// An event's status at the last refresh.
    pub fn status(&self, id: &EventId) -> Option<&Status> {
        self.statuses.get(id)
    }

    /// The roster events void as `HigherRank` at the last refresh: attempts
    /// on an administrator of a higher rank, or grants above the author's
    /// own (roster.md, 3.6 Authority at the place), each with its author.
    pub(crate) fn rank_attempts(&self) -> Vec<(EventId, DeviceId)> {
        let higher = frasil_space::RosterClass::from(frasil_space::SpaceClass::HigherRank);
        let Some(log) = self.log.as_ref() else {
            return Vec::new();
        };
        self.statuses
            .iter()
            .filter(|(_, status)| status.class() == Some(higher))
            .filter_map(|(id, _)| log.event(*id).map(|event| (*id, *event.author())))
            .collect()
    }

    /// Whether the space refuses a key event this device signs now, since
    /// its path ended and was answered (roster.md, 3.10, step 5), as after
    /// a granted space removed it and added it again.
    pub(crate) fn refuses_my_keys(&self) -> bool {
        self.refuses_my_keys
    }

    /// Whether this space's roster names `space`, in or out, in its world,
    /// in the whole view the replica holds or in an earlier stretch of its
    /// chain: the paths of its events may then read `space`'s roster at
    /// places before `space`'s checkpoints (roster.md, 3.11, "Paths").
    pub fn names_space(&self, space: &EventId) -> bool {
        self.named_spaces.contains(space)
    }

    /// Whether this space's resolution reads what `space` gives other
    /// spaces: its roster names `space` ([`Self::names_space`]), or it is
    /// restricted under `space` or carved out of it.
    pub(crate) fn reads_facts_of(&self, space: &EventId) -> bool {
        #[cfg(feature = "ext-restricted-spaces")]
        if self.restricted.parent == Some(*space) || self.restricted.carve_out_of == Some(*space) {
            return true;
        }
        self.names_space(space)
    }

    /// Why the space could not be resolved at the last refresh, if it
    /// could not: the genesis waits for its root (`NoTwin`), or cannot be
    /// used.
    pub fn unresolved(&self) -> Option<RosterClass> {
        self.unresolved
    }

    /// The roster of the merged view.
    pub fn roster(&self) -> &Roster {
        &self.roster
    }

    /// This space's grants of spaces in force in the merged view, as the
    /// grant graph reads them (roster.md, 3.3 Grants of spaces and
    /// effective membership). `None` before its descriptor is read: the
    /// replica then holds no roster of it.
    pub(crate) fn space_grants(&self) -> Option<frasil_space::graph::SpaceGrants> {
        use frasil_space::graph::{GrantInForce, GrantTarget, SpaceGrants};
        let (kind, parent) = self.descriptor?;
        let grants = self
            .roster
            .members_in()
            .filter(|(member, _)| member.kind == MemberType::Space)
            .flat_map(|(member, state)| {
                state.grants.iter().map(move |&event| GrantInForce {
                    event,
                    target: GrantTarget::Space(EventId(member.id)),
                    level: state.level,
                    session: state.session.is_some(),
                    capabilities: Vec::new(),
                })
            })
            .collect();
        Some(SpaceGrants {
            kind,
            parent,
            grants,
        })
    }

    /// The space policy of the merged view.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The valid events of the last refresh.
    pub fn valid(&self) -> &BTreeSet<EventId> {
        &self.valid
    }

    /// The space's system stream, once the genesis is opened.
    pub fn system_stream(&self) -> Option<StreamId> {
        self.system_stream
    }

    /// The current content state.
    pub fn current(&self) -> Option<&RotationSet> {
        if self.current.is_none() {
            return self.bootstrap.as_ref().map(|(state, _)| state);
        }
        self.current.as_ref()
    }

    /// The current grant state.
    pub fn grant_current(&self) -> Option<&RotationSet> {
        self.grant_current.as_ref()
    }

    /// The grant state a collapse by this device replaces, if one is called
    /// for (keys.md, 3.12 Collapsing, "A grant state under a grant"): one
    /// no notice can name. While the device follows a checkpoint that waits
    /// for votes, that is the current grant state of the checkpoint's
    /// world, which its key changes follow, when it holds several
    /// rotations or one the view other spaces read holds as void;
    /// otherwise the grant state it uses, when it holds several rotations.
    /// The flag says whether the state is the waiting checkpoint's world's.
    pub(crate) fn grant_to_collapse(&self) -> Option<(&RotationSet, bool)> {
        match (&self.world_grant, &self.facts) {
            (Some(world), Some(facts)) => {
                let void = world.ids().iter().any(|id| facts.void_rotation(*id));
                (world.ids().len() > 1 || void).then_some((world, true))
            }
            _ => self
                .grant_current
                .as_ref()
                .filter(|g| g.ids().len() > 1)
                .map(|g| (g, false)),
        }
    }

    /// Whether the grant state this device uses is one rotation that the
    /// facts other spaces read of this one hold as void: while the first
    /// checkpoint waits for votes, a rotation valid in the world of the
    /// checkpoint the device follows and void in the view that counts each
    /// checkpoint with its own verdict, as a removal signed again after
    /// the checkpoint is (roster.md, 3.15.7, "Work concurrent with a
    /// checkpoint"). No notice can name it, so no space that grants this
    /// one can answer it, until a key change that counts in both follows
    /// it (keys.md, 3.12 Collapsing, "A grant state under a grant").
    pub(crate) fn grant_unnoticed(&self) -> bool {
        match (
            self.grant_current.as_ref().map(RotationSet::ids),
            &self.facts,
        ) {
            (Some([rotation]), Some(facts)) => facts.void_rotation(*rotation),
            _ => false,
        }
    }

    /// The kind of space the application made it, as its descriptor names
    /// it (roster.md, "The space descriptor").
    pub(crate) fn application(&self) -> Option<&str> {
        self.application.as_deref()
    }

    /// What the replica knows of the space's mark (ext-unhosted-spaces.md,
    /// "The client's rule"), read straight from the genesis it holds, not
    /// from a resolution, so that it is known from the moment the genesis
    /// is, after a restart too.
    pub fn mark(&self) -> Mark {
        if let Some(unhosted) = self.mark.get() {
            return Mark::read(*unhosted);
        }
        let Some(genesis) = self.log.as_ref().and_then(|log| log.event(self.space)) else {
            return Mark::Unknown;
        };
        match self.genesis_mark(genesis) {
            Some(unhosted) => {
                let _ = self.mark.set(unhosted);
                Mark::read(unhosted)
            }
            None => Mark::Unreadable,
        }
    }

    /// Opens the genesis's roster part with the keys held for it alone,
    /// and reads whether its descriptor carries key 5. `None` when it does
    /// not open.
    fn genesis_mark(&self, genesis: &Event) -> Option<bool> {
        let mut keys = Keyring::default();
        if let Some(content) = self
            .secrets
            .get(&self.space)
            .and_then(|secrets| secrets.content.clone())
        {
            keys.rotations.insert(self.space, content);
        }
        for (state, key) in &self.states {
            if state.ids().contains(&self.space) {
                keys.states.insert(state.clone(), key.clone());
            }
        }
        if let Some(bodies) = self.bodies.get(&self.space) {
            keys.bodies.insert(self.space, bodies.clone());
        }
        let in_past = |_: EventId| false;
        let context = frasil_space::screen::ScreenContext {
            space: self.space,
            limits: &Limits::PROTOCOL,
            in_past: &in_past,
        };
        frasil_space::screen::screen_body(genesis, &context, &keys)
            .opened()
            .and_then(frasil_space::Opened::genesis)
            .map(|part| part.unhosted)
    }

    /// Whether the space is unhosted, as its genesis's descriptor says
    /// (ext-unhosted-spaces.md): no always-on peer hosts it, and this
    /// device presents nothing of it to one. False until the replica has
    /// read the genesis.
    pub fn is_unhosted(&self) -> bool {
        self.mark() == Mark::Unhosted
    }

    /// Whether this device may show the space to an always-on peer: present
    /// a credential of it, store anything of it there, or deposit anything
    /// of it in a peer's mailbox (ext-unhosted-spaces.md, "The client's
    /// rule"). Once the genesis is read, its mark alone decides: never in
    /// an unhosted space, whatever a welcome said. While the genesis is not
    /// held, or held but unreadable, only on a route that fetches the
    /// space from peers, which a welcome with key 10 never is.
    pub fn shown_to_peers(&self) -> bool {
        match self.mark() {
            Mark::Hosted => true,
            Mark::Unknown | Mark::Unreadable => self.fetches_from_peers,
            Mark::Unhosted => false,
        }
    }

    /// Whether a welcome's key 10 disagrees with the genesis this replica
    /// holds about the mark: present for a space whose genesis is not
    /// unhosted, or absent for one whose genesis is (admission.md, "The
    /// welcome"). False while the genesis is not read.
    pub fn mark_disagrees(&self, welcome_unhosted: bool) -> bool {
        match self.mark() {
            Mark::Hosted | Mark::Unhosted => frasil_admission::welcome::check_mark(
                welcome_unhosted,
                self.mark() == Mark::Unhosted,
            )
            .is_err(),
            Mark::Unknown | Mark::Unreadable => false,
        }
    }

    /// Follows the space by a welcome: what it says of the mark, and
    /// whether the route fetches the space from peers before the genesis
    /// is held.
    pub(crate) fn note_welcome(&mut self, unhosted: bool, through_peers: bool) {
        self.fetches_from_peers = through_peers && !unhosted;
    }

    /// Follows the space by a route that fetches it from peers with no
    /// welcome, such as recovery or an invite link's drop: it may be shown
    /// to them before the genesis is read.
    pub(crate) fn fetch_from_peers(&mut self) {
        self.fetches_from_peers = true;
    }

    /// Whether key 10 of the log's `state` record is still to be put: the
    /// device fetches the space from peers and has not read its mark
    /// (at-rest.md, "Tables", `state`), so that it presents the space again
    /// after a restart.
    pub(crate) fn fetch_to_record(&self) -> bool {
        self.fetches_from_peers
            && !self.fetch_recorded
            && matches!(self.mark(), Mark::Unknown | Mark::Unreadable)
    }

    /// Notes that key 10 of the log's `state` record holds the route: put
    /// in a commit, or read at load, which follows the space from peers
    /// again.
    pub(crate) fn note_fetch_recorded(&mut self) {
        self.fetches_from_peers = true;
        self.fetch_recorded = true;
    }

    /// Whether this device has been a member of the space since the
    /// replica was loaded.
    pub(crate) fn was_member(&self) -> bool {
        self.was_member
    }

    /// Whether this device presents its upload credentials to peers: it
    /// writes, or it was a member and is one no longer, so that what it
    /// signed before it left, its own removal among them, still reaches a
    /// peer. A peer does not judge membership; replicas judge what it
    /// stored (overview.md, "A removed member").
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn uploads(&self, me: &DeviceId) -> bool {
        match self.level_of(me) {
            Some(level) => level >= Level::Write,
            None => self.was_member,
        }
    }

    /// A device's level in the merged view: its highest through every
    /// path (roster.md, "Grants of spaces and effective membership").
    pub fn level_of(&self, device: &DeviceId) -> Option<Level> {
        self.effective.get(&device.0).map(|(level, _)| *level)
    }

    /// A device's capabilities in the merged view: those of its strongest
    /// path, merged as roster.md's "Grants of spaces and effective
    /// membership" merges them, over the paths of the current view
    /// (ext-ephemeral.md, 3.5 "Capability checks"). None for a device that
    /// does not reach the space.
    pub fn capabilities_of(&self, device: &DeviceId) -> Capabilities {
        self.frame_capabilities(device).unwrap_or_default()
    }

    /// A frame sender's capabilities in the merged view, as
    /// [`capabilities_of`](Self::capabilities_of) finds them; `None` when
    /// no path of the current view is found. A frame from a sender found in
    /// with no such path is refused (`CapabilityRefused`), never checked as
    /// an unnarrowed writer's (units.md, 3.17 "Capability checks").
    pub fn frame_capabilities(&self, device: &DeviceId) -> Option<Capabilities> {
        self.facts
            .as_ref()
            .and_then(|facts| facts.reach(&device.0, PathsFor::Current))
            .map(|reach| capabilities_from(Some(&reach)))
    }

    /// Whether a device propagates in the merged view.
    pub fn propagates(&self, device: &DeviceId) -> bool {
        self.effective
            .get(&device.0)
            .is_some_and(|(_, propagating)| propagating.is_some())
    }

    /// The keys the log's opened records name, valid or void (crypto.md,
    /// "Keys by their hash").
    pub(crate) fn found_keys(&self) -> &KeyRing {
        &self.found_keys
    }

    /// How many times a refresh resolved the view in full, for tests.
    #[cfg(all(test, feature = "adapter-loro"))]
    pub(crate) fn full_resolutions(&self) -> usize {
        self.full_resolutions
    }

    /// How many times the device judged this replica against the other
    /// logs it holds, for tests.
    #[cfg(all(test, feature = "adapter-loro"))]
    pub(crate) fn judged(&self) -> usize {
        self.judged
    }

    /// The granted copies handed to the device, each with whether its unit
    /// was valid then, for tests.
    #[cfg(all(test, feature = "adapter-loro"))]
    pub(crate) fn copies_handed(&self) -> &BTreeMap<EventId, bool> {
        &self.copies_handed
    }

    /// Counts a judgement against the other logs, for tests.
    #[cfg(test)]
    pub(crate) fn note_judged(&mut self) {
        self.judged += 1;
    }

    /// How many units handed before were opened whole again for a stream
    /// about to load from a space snapshot's entry, for tests.
    #[cfg(all(test, feature = "adapter-loro"))]
    pub(crate) fn reloaded(&self) -> usize {
        self.reloaded.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether an event of the view waits for keys that hash to its `kc`.
    pub(crate) fn awaits_keys(&self) -> bool {
        self.awaits_keys
    }

    /// Notes the space snapshot adopted, while it is provisional.
    pub(crate) fn set_provisional_snapshot(&mut self, signed: Option<Vec<u8>>) {
        self.provisional_snapshot = signed;
    }

    /// Whether the snapshot this replica adopted is still provisional.
    pub fn snapshot_provisional(&self) -> bool {
        self.provisional_snapshot.is_some()
    }

    /// Notes the sender of the space snapshot adopted, checked once the
    /// view grants this device.
    pub(crate) fn set_snapshot_sender(&mut self, sender: Option<DeviceId>) {
        self.snapshot_sender = sender;
    }

    /// Whether the space snapshot this replica started from is not yet
    /// attributed: its ML-DSA-65 half waits for keys, or the view does not
    /// yet show its sender reaching the space, or, after a restart, the
    /// view does not yet grant this device. Until it is, nothing the
    /// snapshot handed goes out under this device's name: no compaction
    /// and no snapshot for another newcomer.
    pub fn snapshot_unconfirmed(&self) -> bool {
        self.provisional_snapshot.is_some()
            || self.snapshot_sender.is_some()
            || (self.base_unchecked && self.holds_a_state_key())
    }

    /// Checks the adopted snapshot's sender once the view grants `me`
    /// (units.md, "The space snapshot", "Using it"): a sender that reaches
    /// the space confirms it; one that does not was not entitled to hand
    /// the space over, and the base is discarded. After a restart, where
    /// no record keeps the sender, the view granting `me` puts the base in
    /// use. A base confirmed or put in use no longer gives way to another
    /// snapshot. Returns whether the base was discarded.
    pub(crate) fn check_snapshot_sender(&mut self, me: &DeviceId) -> bool {
        if self.snapshot_sender.is_none() && !self.base_unchecked {
            return false;
        }
        if self.level_of(me).is_none() {
            return false;
        }
        if let Some(sender) = self.snapshot_sender
            && self.level_of(&sender).is_none()
        {
            self.discard_base();
            return true;
        }
        self.snapshot_sender = None;
        self.base_unchecked = false;
        self.stood_in.clear();
        false
    }

    /// Discards the base a space snapshot gave, and what came with it, and
    /// waits for a member's snapshot again: the base's stubs leave the log,
    /// and what was placed on them is pending again; the units they took
    /// the place of are placed again; the streams loaded from the
    /// snapshot's entries drop that state; the entries not yet loaded are
    /// forgotten, and so is the system stream the snapshot named, until the
    /// genesis opens. A replica that held the log before the base, whose
    /// units are placed again, asks as a device the space reaches through a
    /// granted space does, and syncs on; any other waits for a snapshot
    /// before it places anything (admission.md, 3.11 The newcomer's
    /// snapshot).
    pub(crate) fn discard_base(&mut self) {
        self.provisional_snapshot = None;
        self.snapshot_sender = None;
        self.base_unchecked = false;
        self.snapshot_to_keep = None;
        self.awaited_snapshot = None;
        self.snapshot_missing = false;
        let restored: Vec<Event> = std::mem::take(&mut self.stood_in).into_values().collect();
        self.wants_snapshot = restored.is_empty();
        let Some(base) = self.base.take() else {
            return;
        };
        self.contradicted_base.clear();
        self.stubs_named.clear();
        self.stubs_shown.clear();
        self.stubs_keyless.clear();
        self.pending_streams.clear();
        self.fresh_entries.clear();
        self.fresh_offers.clear();
        self.system_stream = None;
        for stream in std::mem::take(&mut self.snapshot_streams) {
            if let Some(runtime) = self.streams.get_mut(&stream) {
                runtime.drop_snapshot();
            }
        }
        self.retract_base_stubs(base.stubs.into_keys());
        if !restored.is_empty() {
            self.place(restored);
        }
        self.base_discarded = true;
    }

    /// Whether the base was discarded since the last call: the device then
    /// stores the log's state without it.
    pub(crate) fn take_base_discarded(&mut self) -> bool {
        std::mem::take(&mut self.base_discarded)
    }

    /// Verifies again every placed event of the log whose ML-DSA-65 half
    /// waited for keys, with the keys `ring` holds (events.md, "The
    /// ML-DSA-65 half"). Returns whether any changed.
    pub(crate) fn verify_pending_hybrid(&mut self, ring: &KeyRing) -> bool {
        self.log
            .as_mut()
            .is_some_and(|log| !log.verify_pending_hybrid(ring).is_empty())
    }

    /// Reads the provisional snapshot again under `keys`: `None` when the
    /// replica holds none.
    pub(crate) fn read_provisional_snapshot(&self, keys: &impl KeySource) -> Option<SnapshotCheck> {
        let signed = self.provisional_snapshot.as_ref()?;
        Some(
            match frasil_units::snapshot::SpaceSnapshot::read(signed, &self.space, keys) {
                Ok(frasil_units::snapshot::ReadSnapshot::Provisional(_)) => {
                    SnapshotCheck::Provisional
                }
                Ok(frasil_units::snapshot::ReadSnapshot::Verified(_)) => SnapshotCheck::Verified,
                Err(_) => SnapshotCheck::Failed,
            },
        )
    }

    /// Applies [`read_provisional_snapshot`](Self::read_provisional_snapshot):
    /// a snapshot that verifies is no longer provisional; one whose half
    /// fails was never its sender's: its base is discarded, and the replica
    /// asks a member for another snapshot (units.md, "The space snapshot",
    /// "Using it").
    pub(crate) fn apply_provisional_snapshot(&mut self, outcome: Option<SnapshotCheck>) {
        match outcome {
            None | Some(SnapshotCheck::Provisional) => {}
            Some(SnapshotCheck::Verified) => self.provisional_snapshot = None,
            Some(SnapshotCheck::Failed) => self.discard_base(),
        }
    }

    /// The devices that reach the space, with their levels: its effective
    /// membership.
    pub fn devices(&self) -> Vec<(DeviceId, Level)> {
        self.effective
            .iter()
            .map(|(device, (level, _))| (DeviceId(*device), *level))
            .collect()
    }

    /// Whether a device reaches the space through a person the roster
    /// grants, as the lists vouch.
    pub(crate) fn reaches_through_person(&self, device: &DeviceId) -> bool {
        self.roster
            .members_in()
            .any(|(member, _)| member.kind == MemberType::Person)
            && self.level_of(device).is_some()
            && self.roster.state(&MemberRef::device(*device)).is_none()
    }

    /// Whether a device was vouched for by the list of a person the roster
    /// names, and is no longer: revoked from it.
    pub(crate) fn ended_through_list(
        &self,
        device: &DeviceId,
        lists: &BTreeMap<[u8; 32], crate::lists::PersonList>,
    ) -> bool {
        self.roster.iter().any(|(member, _)| {
            member.kind == MemberType::Person
                && lists.get(&member.id).is_some_and(|list| {
                    let merged = list.merge();
                    merged.member(device).is_some() && merged.active(device).is_none()
                })
        })
    }

    /// Who wrote a valid unit, as the roster and the lists held at its
    /// place; `None` for a unit this replica did not judge by the full
    /// write rule.
    #[cfg_attr(
        not(any(feature = "adapter-loro", feature = "adapter-records")),
        allow(dead_code)
    )]
    pub(crate) fn authorship(&self, unit: &EventId) -> Option<&Authorship> {
        self.authorship.get(unit)
    }

    /// Signed list events retained in system-stream copies, including a
    /// list's forgotten past.
    pub(crate) fn copied_list_events(&self) -> Vec<Event> {
        let Some(log) = &self.log else {
            return Vec::new();
        };
        let opened = lock(&self.unit_reads.opened);
        log.canonical()
            .into_iter()
            .filter_map(|id| {
                let inner = opened.get(&id)?;
                if inner.type_ != frasil_units::types::LIST {
                    return None;
                }
                let unit = self.unit_reads.unit(log.event(id)?).ok()?;
                if Some(unit.body.stream) != self.system_stream {
                    return None;
                }
                frasil_units::own::read_list_copy(&inner.content).ok()
            })
            .flatten()
            .collect()
    }

    /// List events whose copies are at the snapshot's base.
    pub(crate) fn lists_at_base(&self, heads: &[EventId]) -> BTreeSet<EventId> {
        match &self.log {
            Some(log) => self.lists_at(
                log,
                self.checkpoints.kept.as_ref().map(|kept| kept.checkpoint),
                &self.frozen_content,
                heads,
            ),
            None => BTreeSet::new(),
        }
    }

    /// [`Self::lists_at_base`] in `log`, for a replica that forgot the past
    /// of `kept` and froze the verdicts of `frozen`: the copies of the
    /// system stream at or before any of `heads`, and the frozen ones when
    /// the kept checkpoint is, with the base's lists. One pass over the
    /// pasts of `heads` tells which copies are before each head, holding a
    /// bit for each copy at each event it looks at, however many heads
    /// there are.
    fn lists_at(
        &self,
        log: &Log,
        kept: Option<EventId>,
        frozen: &BTreeMap<EventId, frasil_units::frozen::Frozen>,
        heads: &[EventId],
    ) -> BTreeSet<EventId> {
        let mut events = self
            .base
            .as_ref()
            .map(|base| base.lists.clone())
            .unwrap_or_default();
        let copies: Vec<(EventId, Vec<EventId>)> = lock(&self.unit_reads.opened)
            .iter()
            .filter(|(copy, inner)| {
                inner.type_ == frasil_units::types::LIST
                    && log
                        .event(**copy)
                        .and_then(|event| self.unit_reads.unit(event).ok())
                        .is_some_and(|unit| Some(unit.body.stream) == self.system_stream)
            })
            .filter_map(|(copy, inner)| {
                let carried = frasil_units::own::read_list_copy(&inner.content).ok()?;
                Some((*copy, carried.iter().map(Event::id).collect()))
            })
            .collect();
        if copies.is_empty() {
            return events;
        }
        let roots: Vec<EventId> = copies.iter().map(|(copy, _)| *copy).chain(kept).collect();
        let pasts = log.pasts_of(roots.iter().copied());
        // Which of the roots are a head or before one.
        let mut at = vec![false; roots.len()];
        for head in heads {
            for ((at, before), root) in at.iter_mut().zip(pasts.before(*head)).zip(&roots) {
                *at |= before || root == head;
            }
        }
        let forgotten = kept.is_some() && at.last() == Some(&true);
        for ((copy, carried), at) in copies.iter().zip(&at) {
            if *at || (forgotten && frozen.contains_key(copy)) {
                events.extend(carried.iter().copied());
            }
        }
        events
    }

    /// The list events this space's `frasil:list` units carry.
    pub(crate) fn list_copies_held(&self) -> BTreeSet<EventId> {
        self.list_copies.clone()
    }

    /// The contents of the valid units of the system stream, of one of
    /// Frasil's own types, that this device opens, in canonical order: such
    /// as a personal space's recovery entries (identity.md, "Fetch keys and
    /// recovery entries").
    pub(crate) fn system_contents(&self, type_: &str) -> Vec<Vec<u8>> {
        self.system_units(type_)
            .into_iter()
            .map(|(_, content)| content)
            .collect()
    }

    /// [`Self::system_contents`], each with its unit's event ID.
    pub(crate) fn system_units(&self, type_: &str) -> Vec<(EventId, Vec<u8>)> {
        let Some(log) = self.log.as_ref() else {
            return Vec::new();
        };
        self.system_units_of(log.canonical(), type_)
    }

    /// Of `ids`, those that are valid units of the system stream of
    /// `type_` that this device opens, each with its content, in the order
    /// given.
    pub(crate) fn system_units_of(
        &self,
        ids: impl IntoIterator<Item = EventId>,
        type_: &str,
    ) -> Vec<(EventId, Vec<u8>)> {
        self.system_units_split(ids, type_).0
    }

    /// [`Self::system_units_of`], and apart, in the order given, the valid
    /// units of the system stream among `ids` that this device does not
    /// open, whose type it cannot tell yet.
    pub(crate) fn system_units_split(
        &self,
        ids: impl IntoIterator<Item = EventId>,
        type_: &str,
    ) -> (Vec<(EventId, Vec<u8>)>, Vec<EventId>) {
        self.system_units_where(ids, type_, |status| status.is_some_and(Status::is_valid))
    }

    /// [`Self::system_units_split`], of the units of any verdict the
    /// replica has reached, valid or void: such as a unit the checkpoint in
    /// effect makes late, or one refused, whose content is still its
    /// writer's.
    pub(crate) fn judged_system_units_split(
        &self,
        ids: impl IntoIterator<Item = EventId>,
        type_: &str,
    ) -> (Vec<(EventId, Vec<u8>)>, Vec<EventId>) {
        self.system_units_where(ids, type_, |status| status.is_some())
    }

    /// The feature statements of the `frasil:features` units this replica
    /// holds and opens, of any verdict or none yet, those whose content
    /// reads (units.md, 3.11 "Feature statements"). Each unit's content is
    /// read once, and only its device, `seq`, features and needs are kept: only the
    /// events placed since are looked at, and those whose event the log
    /// did not hold once the log changes otherwise, until the replica
    /// holds keys that may open more, or the log took placed events back
    /// or was made anew, when it looks at every event again. A unit no
    /// longer in the log is left out.
    pub(crate) fn feature_statements(&self) -> Vec<(EventId, ReadStatement)> {
        let (Some(log), Some(system)) = (self.log.as_ref(), self.system_stream) else {
            return Vec::new();
        };
        let mark = (self.opening_generation, system, log.taken_back());
        let mut found = lock(&self.feature_units);
        if found.mark != Some(mark) || found.placed > log.placed_count() {
            *found = FeatureUnits {
                mark: Some(mark),
                revision: log.revision(),
                ..FeatureUnits::default()
            };
        }
        let mut look: Vec<EventId> = log.placed_since(found.placed).to_vec();
        found.placed = log.placed_count();
        if found.revision != log.revision() {
            found.revision = log.revision();
            look.extend(std::mem::take(&mut found.absent));
        }
        let (held, absent): (Vec<EventId>, Vec<EventId>) =
            look.into_iter().partition(|id| log.event(*id).is_some());
        found.absent.extend(absent);
        let (opened, _) = self.system_units_where(held, frasil_units::types::FEATURES, |_| true);
        for (id, content) in opened {
            let (Some(event), Ok(statement)) = (
                log.event(id),
                frasil_units::features::FeatureStatement::read(&content),
            ) else {
                continue;
            };
            found.statements.insert(
                id,
                ReadStatement {
                    device: *event.author(),
                    seq: event.seq(),
                    has: statement.has,
                    needs: statement.needs,
                },
            );
        }
        found
            .statements
            .iter()
            .filter(|(id, _)| log.event(**id).is_some())
            .map(|(id, statement)| (*id, statement.clone()))
            .collect()
    }

    /// The feature statements of `author`'s `frasil:features` units that
    /// this replica holds pending on a parent and opens, those whose
    /// content reads (units.md, 3.11 "Feature statements"): units that
    /// [`Replica::feature_statements`] does not look at, since they are
    /// not placed. A device's own units wait so while it does not hold the
    /// units of its chain before them.
    pub(crate) fn pending_feature_statements(&self, author: &DeviceId) -> Vec<ReadStatement> {
        let (Some(log), Some(system)) = (self.log.as_ref(), self.system_stream) else {
            return Vec::new();
        };
        let keyring = self.keyring();
        let rotations = Rotations {
            log,
            parts: &self.visible_parts,
            kept: Some(&self.secrets),
        };
        let keys = KeyringKeys {
            keyring: &keyring,
            log: &rotations,
        };
        log.pending()
            .filter(|event| event.author() == author && event.kind() == kind::UNIT)
            .filter_map(|event| {
                let unit = self.unit_reads.unit(event).ok()?;
                if unit.body.stream != system {
                    return None;
                }
                let inner = self.unit_reads.open(&unit, &keys, Some(&system)).ok()?;
                if inner.type_ != frasil_units::types::FEATURES {
                    return None;
                }
                let statement =
                    frasil_units::features::FeatureStatement::read(&inner.content).ok()?;
                Some(ReadStatement {
                    device: *event.author(),
                    seq: event.seq(),
                    has: statement.has,
                    needs: statement.needs,
                })
            })
            .collect()
    }

    /// The log, to change it as a test needs.
    #[cfg(test)]
    pub(crate) fn log_for_tests(&mut self) -> Option<&mut Log> {
        self.log.as_mut()
    }

    fn system_units_where(
        &self,
        ids: impl IntoIterator<Item = EventId>,
        type_: &str,
        verdict: impl Fn(Option<&Status>) -> bool,
    ) -> (Vec<(EventId, Vec<u8>)>, Vec<EventId>) {
        let (Some(log), Some(system)) = (self.log.as_ref(), self.system_stream) else {
            return (Vec::new(), Vec::new());
        };
        let keyring = self.keyring();
        let rotations = Rotations {
            log,
            parts: &self.visible_parts,
            kept: Some(&self.secrets),
        };
        let keys = KeyringKeys {
            keyring: &keyring,
            log: &rotations,
        };
        let mut out = Vec::new();
        let mut unopened = Vec::new();
        for id in ids {
            if !verdict(self.status(&id)) {
                continue;
            }
            let Some(event) = log.event(id) else {
                continue;
            };
            if event.kind() != kind::UNIT {
                continue;
            }
            let Ok(unit) = self.unit_reads.unit(event) else {
                continue;
            };
            if unit.body.stream != system {
                continue;
            }
            let Ok(inner) = self.unit_reads.open(&unit, &keys, Some(&system)) else {
                unopened.push(id);
                continue;
            };
            if inner.type_ == type_ {
                out.push((id, inner.content.to_vec()));
            }
        }
        (out, unopened)
    }

    /// This device's own units the checkpoint in effect makes late, in
    /// canonical order, each with its stream and the sealed part of the
    /// unit that re-submits it (roster.md, 3.15.1 and 3.15.7; units.md,
    /// 3.11, "Re-submission"). A unit already re-submitted, by a unit of
    /// this device whose `resubmits` names it, is left out, as is a
    /// snapshot unit, one this replica cannot open, and one that carries
    /// `copied_from` while a later unit of this device carries the same.
    /// `parent` is the replica of a restricted space's parent, whose keys
    /// its units open with.
    pub(crate) fn late_units_to_resubmit(
        &self,
        me: &DeviceId,
        parent: Option<&Replica>,
    ) -> Vec<LateUnitAgain> {
        let (Some(log), Some(c)) = (self.log.as_ref(), self.checkpoints.facts.last()) else {
            return Vec::new();
        };
        // A unit kept of a forgotten past has its frozen verdict: its
        // ancestry runs through dropped events, so the log cannot tell that
        // it precedes the checkpoint, but it is not late.
        let mut late = frasil_units::late::late_units(log, c);
        late.retain(|late| !self.kept_frozen(log, &late.unit));
        if late.is_empty() {
            return Vec::new();
        }
        let order = frasil_units::late::resubmission_order(log, me, &late);
        self.with_unit_keys(log, parent, |keys| {
            self.units_to_resubmit(me, order, |id| log.follows(id, c) == Ok(true), keys)
        })
    }

    /// This device's own units refused by a removal or after a response
    /// (`RefusedByRemoval`, `RefusedAfterResponse`), or as `NotAWriter`,
    /// that some events void (roster.md, 3.14, "Re-submission"), in
    /// canonical order, each with the sealed part of the unit that
    /// re-submits it, leaving out one this device re-submitted already. A
    /// replica that forgot reads the voiding events from what it froze.
    /// `parent` is as for [`Replica::late_units_to_resubmit`].
    pub(crate) fn refused_units_to_resubmit(
        &self,
        me: &DeviceId,
        parent: Option<&Replica>,
    ) -> Vec<LateUnitAgain> {
        let Some(log) = self.log.as_ref() else {
            return Vec::new();
        };
        let classes = [
            frasil_space::RosterClass::from(frasil_space::SpaceClass::RefusedByRemoval),
            frasil_space::RosterClass::from(frasil_space::SpaceClass::RefusedAfterResponse),
            frasil_space::RosterClass::from(frasil_space::SpaceClass::NotAWriter),
        ];
        // Exactly those some events void: a `NotAWriter` unit whose author
        // held there no grant an event voided was never a writer's.
        let order: Vec<EventId> = log
            .canonical()
            .into_iter()
            .filter(|&id| {
                log.event(id)
                    .is_some_and(|e| e.kind() == kind::UNIT && e.author() == me)
            })
            .filter(|id| {
                self.statuses
                    .get(id)
                    .and_then(Status::class)
                    .is_some_and(|class| classes.contains(&class))
                    && !self.unit_voiders(id).is_empty()
            })
            .collect();
        if order.is_empty() {
            return Vec::new();
        }
        self.with_unit_keys(log, parent, |keys| {
            self.units_to_resubmit(me, order, |_| true, keys)
        })
    }

    /// Calls `read` with the keys every reader of this replica's units
    /// opens them with ([`ReplicaKeys`]): in a restricted space, its own
    /// keyring and that of `parent`, the replica of its parent space, once
    /// it holds both (ext-restricted-spaces.md, "Reading a restricted key
    /// reference").
    fn with_unit_keys<R>(
        &self,
        log: &Log,
        parent: Option<&Replica>,
        read: impl FnOnce(&ReplicaKeys<'_, '_>) -> R,
    ) -> R {
        let keyring = self.keyring();
        let rotations = Rotations {
            log,
            parts: &self.visible_parts,
            kept: Some(&self.secrets),
        };
        #[cfg(feature = "ext-restricted-spaces")]
        {
            let parent = parent.and_then(|p| {
                p.log().map(|log| {
                    (
                        p.keyring(),
                        Rotations {
                            log,
                            parts: &p.visible_parts,
                            kept: None,
                        },
                    )
                })
            });
            if let (Some((parent_keys, parent_log)), Some(parent_id)) =
                (&parent, self.restricted.parent)
            {
                return read(&ReplicaKeys::Restricted(
                    frasil_units::ext_restricted_spaces::RestrictedKeys {
                        parent: parent_id,
                        own: &keyring,
                        own_log: &rotations,
                        parent_keys,
                        parent_log,
                    },
                ));
            }
        }
        #[cfg(not(feature = "ext-restricted-spaces"))]
        let _ = parent;
        read(&ReplicaKeys::Plain(KeyringKeys {
            keyring: &keyring,
            log: &rotations,
        }))
    }

    /// The re-submissions of `order`, this device's own units: each opened
    /// and given `resubmits`, but those an own unit for which `counts`
    /// holds re-submitted already, those another unit of `order`
    /// re-submitted, which goes again in their place, and a unit that
    /// carries `copied_from` while a later unit of this device carries the
    /// same: that one re-applied the late write anew, and re-sent beside
    /// it the late write would apply twice. The last of them goes again as
    /// any unit (units.md, 3.11, "Re-submission").
    fn units_to_resubmit(
        &self,
        me: &DeviceId,
        order: Vec<EventId>,
        counts: impl Fn(EventId) -> bool,
        keys: &impl UnitKeys,
    ) -> Vec<LateUnitAgain> {
        let Some(log) = self.log.as_ref() else {
            return Vec::new();
        };
        let open = |id: EventId| -> Option<(Arc<Unit>, Arc<frasil_units::Inner>)> {
            let event = log.event(id)?;
            let unit = self.unit_reads.unit(event).ok()?;
            let inner = self
                .unit_reads
                .open_whole(&unit, keys, self.system_stream.as_ref())
                .ok()?;
            Some((unit, inner))
        };
        // What this device re-submitted already.
        let mut resubmitted: BTreeSet<EventId> = BTreeSet::new();
        for id in log.chain(me) {
            if !counts(id) {
                continue;
            }
            if log.event(id).is_none_or(|event| event.kind() != kind::UNIT) {
                continue;
            }
            if let Some((_, inner)) = open(id) {
                // The unit it names, and those that one names in turn: a
                // unit that re-submits a re-submission re-submits what
                // that one did.
                let mut named = inner.resubmits;
                while let Some(earlier) = named {
                    if !resubmitted.insert(earlier) {
                        break;
                    }
                    named = open(earlier).and_then(|(_, inner)| inner.resubmits);
                }
            }
        }
        // The late writes this device's units re-apply, each with the last
        // unit of its chain that does, read only when a unit to re-submit
        // carries `copied_from`.
        let mut copies: BTreeMap<(EventId, EventId), EventId> = BTreeMap::new();
        let mut copies_read = false;
        let mut again = Vec::new();
        for id in order {
            if resubmitted.contains(&id) {
                continue;
            }
            let Some((unit, inner)) = open(id) else {
                continue;
            };
            if let Some(copied) = inner.copied_from {
                if !copies_read {
                    copies_read = true;
                    for own in log.chain(me) {
                        if let Some(c) = open(own).and_then(|(_, inner)| inner.copied_from) {
                            copies.insert((c.space, c.event), own);
                        }
                    }
                }
                if copies
                    .get(&(copied.space, copied.event))
                    .is_some_and(|&last| last != id)
                {
                    continue;
                }
            }
            let snapshot = unit.is_snapshot();
            if let Some(sealed) = frasil_units::late::resubmission(&inner, id, snapshot) {
                again.push((
                    id,
                    inner,
                    unit.body.stream,
                    unit.body.objects.to_vec(),
                    sealed,
                ));
            }
        }
        // A unit that another unit to re-submit re-submitted is left out:
        // the later one goes again and names it through its own
        // `resubmits`, so the new unit's chain of names holds every earlier
        // copy and an adapter counts them all out (units.md, 3.11,
        // "Re-submission"; adapter-loro.md, section 3.2, step 6). Sent
        // again beside it, each of the two new units would hold the
        // operations of a unit the other's chain does not name, and a
        // suggestion would be open twice. The later one holds the same
        // content, or the content this device wrote again for it, as a
        // suggestion's under its own unit (units.md, 3.11, "Content tied to
        // its unit").
        #[cfg(feature = "adapter-loro")]
        let written_again = crate::documents::written_again;
        #[cfg(not(feature = "adapter-loro"))]
        let written_again = |_: &frasil_units::Inner, _: &frasil_units::Inner| false;
        let replaced: BTreeSet<EventId> = again
            .iter()
            .filter_map(|(_, later, stream, _, _)| {
                let named = later.resubmits?;
                again
                    .iter()
                    .any(|(id, earlier, of, _, _)| {
                        *id == named
                            && of == stream
                            && earlier.type_ == later.type_
                            && (earlier.content == later.content || written_again(earlier, later))
                    })
                    .then_some(named)
            })
            .collect();
        again
            .into_iter()
            .filter(|(id, ..)| !replaced.contains(id))
            .map(|(_, _, stream, objects, inner)| LateUnitAgain {
                stream,
                inner,
                objects,
            })
            .collect()
    }

    /// The authors of the units of the past of the last checkpoint in
    /// effect that this replica does not accept: what forgetting that past
    /// would freeze refused (roster.md, 3.15.6, "What must be kept").
    pub(crate) fn refused_authors_before_checkpoint(&self) -> BTreeSet<[u8; 32]> {
        let (Some(log), Some(c)) = (self.log.as_ref(), self.checkpoints.facts.last()) else {
            return BTreeSet::new();
        };
        log.events()
            .filter(|event| event.kind() == kind::UNIT && log.precedes(event.id(), c))
            .filter(|event| !self.statuses.get(&event.id()).is_some_and(Status::is_valid))
            .map(|event| event.author().0)
            .collect()
    }

    /// Forgets what came before the last checkpoint in effect (roster.md,
    /// 3.15.6 Forgetting): once the replica judged that checkpoint on its
    /// whole past, it drops the frame events of that past and keeps what the
    /// text lists: the genesis, the checkpoint and its cut, the envelopes of
    /// the checkpoints its cuts reach, the late events whole, every event
    /// after it, the roots and enrolments the cut names, the releases and
    /// restores of its past, and the units, whose content is the streams'
    /// and whose verdicts it holds as it decided them. A dropped event
    /// another kept event cites keeps its height, on which that event is
    /// placed (events.md, "Placement and order"); every dropped ID is kept.
    /// `None` when no checkpoint is in effect, the replica keeps it already,
    /// or it lacks its record; and when an event of the past is in `keep`,
    /// which names this device's own events not yet durable.
    pub(crate) fn forget_past(&mut self, keep: &BTreeSet<EventId>) -> Option<Forgotten> {
        // Never while the chain may still move to a smaller concurrent
        // checkpoint, nor while a rival is held (roster.md, 3.15.4, 3.15.6).
        if self.checkpoints.facts.contested || !self.checkpoints.facts.rivals.is_empty() {
            return None;
        }
        let c = self.checkpoints.facts.last()?;
        if self
            .checkpoints
            .kept
            .as_ref()
            .is_some_and(|kept| kept.checkpoint == c)
        {
            return None;
        }
        let record = self.checkpoints.records.get(&c)?.clone();
        let known = self.known_checkpoints();
        let log = self.log.as_ref()?;
        let genesis = log.id();
        let checkpoint = log.event(c)?;
        let twin = checkpoint.parents().iter().copied().find(|p| {
            log.event(*p)
                .is_some_and(frasil_space::checkpoint::is_skeleton_cut)
        });
        let reached = log.cuts_reach(c).ok()?;
        // The checkpoint's past: what its parents reach, and what the
        // records of the chain place there where this replica collected
        // units of it, as the judgement placed it (units.md, 3.7
        // Collecting, "A checkpoint's past").
        let by_record = &self.checkpoints.facts.past_by_record;
        // What the log orders before the checkpoint, found in one walk the
        // first time it is asked for: every event of the log asks.
        let ordered_before = std::cell::OnceCell::new();
        let before = |id: EventId| {
            if by_record.contains(&id) {
                return true;
            }
            #[cfg(test)]
            if FORGETS_ASKING_EACH_EVENT.get() {
                return ordered_before_one_by_one(log, id, c);
            }
            ordered_before.get_or_init(|| log.ancestry(c)).includes(id)
        };
        // Not while a valid snapshot unit after the checkpoint stands for a
        // unit of its past that this replica holds only as a stub, and a
        // checkpoint that takes effect later may still make that snapshot
        // unit late: the stream then reads the unit again, which it could
        // not fetch once dropped (roster.md, 3.15.6; units.md, 3.7
        // Collecting, "A snapshot that turns void").
        if self.collected_past_under_a_valid_snapshot(log, &before, c, &record) {
            return None;
        }
        let mut kept: BTreeSet<EventId> = BTreeSet::from([genesis, c]);
        kept.extend(twin);
        // Of the releases and restores of the checkpoint's past that name a
        // stream, only the maximal ones of each stream are kept, found
        // before anything is dropped: one another follows decides nothing
        // once the checkpoint is in effect, and without what lies between
        // them the replica could no longer order them (roster.md, 3.15.6,
        // "What must be kept").
        let superseded: BTreeSet<EventId> = {
            use frasil_peers::body::{Restored, StorageBody};
            let mut by_stream: BTreeMap<[u8; 16], Vec<EventId>> = BTreeMap::new();
            for event in log.events() {
                if event.kind() != kind::STORAGE || !before(event.id()) {
                    continue;
                }
                if let Ok(
                    StorageBody::Release { stream }
                    | StorageBody::Restore(Restored::Stream(stream)),
                ) = StorageBody::read(event.unverified_body())
                {
                    by_stream.entry(stream).or_default().push(event.id());
                }
            }
            by_stream
                .values()
                .flat_map(|requests| {
                    requests
                        .iter()
                        .copied()
                        .filter(|&x| requests.iter().any(|&y| y != x && log.precedes(x, y)))
                })
                .collect()
        };
        let mut frozen = BTreeMap::new();
        let mut content = Vec::new();
        // The checkpoint's own cut is of its past: kept with its verdict,
        // never judged again (roster.md, 3.15.6, "What must be kept").
        if let Some(twin) = twin
            && let Some(status) = self.statuses.get(&twin)
        {
            frozen.insert(twin, *status);
        }
        let mut dropped = Vec::new();
        for id in log.canonical() {
            if kept.contains(&id) {
                continue;
            }
            let event = log.event(id)?;
            if !before(id) {
                // After the checkpoint, or late: kept whole.
                kept.insert(id);
                continue;
            }
            if event.kind() == kind::UNIT
                || (crate::checkpoints::kept_storage(event) && !superseded.contains(&id))
            {
                kept.insert(id);
                if let Some(status) = self.statuses.get(&id) {
                    frozen.insert(id, *status);
                }
                if event.kind() == kind::UNIT && !self.frozen_content.contains_key(&id) {
                    content.push(id);
                }
                continue;
            }
            if keep.contains(&id) {
                return None;
            }
            dropped.push(id);
        }
        if dropped.is_empty() {
            return None;
        }
        // What each event it drops gives an event that names it as a parent,
        // as it reads it now, for every event it drops (events.md, 3.11
        // Cuts, "A parent the replica dropped"; at-rest.md, the `dropped`
        // table, key 4): the event itself for a checkpoint, otherwise the
        // cuts it hands down. None where that reading waits. What it
        // recorded of an event it dropped before stays as it is.
        let reader = self.checkpoint_reader();
        let mut gave: BTreeMap<EventId, frasil_events::Cuts> = log
            .dropped_ids()
            .filter_map(|id| log.dropped_gave(id).map(|gave| (id, gave)))
            .collect_map();
        for &id in &dropped {
            if let Some(read) = gave_on_dropping(log, &reader, id) {
                gave.insert(id, read);
            }
        }
        let mut new = Log::new(log.genesis().clone()).ok()?;
        let mut order: Vec<(u64, EventId)> = kept
            .iter()
            .filter(|&&id| id != genesis)
            .map(|&id| (log.height(id).unwrap_or(0), id))
            .collect();
        order.sort_unstable();
        // The stubs the log held already. Those of a space snapshot's base
        // are kept at rest with it, and stay stubs. Any other stub of the
        // checkpoint's past came from a snapshot unit: one now void, which
        // is void from the first as the log opens again with the kept
        // checkpoint in effect, or one after the checkpoint, which places
        // only once the checkpoint does. Neither gives the stub back before
        // the kept events that cite it place, and those would wait for it:
        // it is a dropped parent instead (below), as a dropped event of that
        // past is, and follows nothing, as it did as a stub (roster.md,
        // 3.15.6, "Dropped parents").
        let stubs: BTreeMap<EventId, frasil_events::Stub> =
            log.stubs().map(|stub| (stub.id, *stub)).collect_map();
        let based = |id: &EventId| {
            self.base
                .as_ref()
                .is_some_and(|base| base.stubs.contains_key(id))
        };
        let orphan = |id: &EventId| stubs.contains_key(id) && !based(id) && before(*id);
        for stub in stubs.values() {
            if !orphan(&stub.id) {
                new.add_stub(*stub);
            }
        }
        // What the replica dropped before stays dropped, each event at the
        // height it kept: it is of the past of an earlier kept checkpoint,
        // which is of this one's, and the events kept of that past are
        // placed on it (roster.md, 3.15.6, "What must be kept"). So is a
        // checkpoint it dropped then and kept the envelope of, at the
        // height it kept of it; its envelope is kept again below.
        for id in log.dropped_ids() {
            match log.dropped_height(id) {
                Some(height) => new.mark_dropped_at(id, height),
                None => new.mark_dropped(id),
            };
        }
        for envelope in log.kept_envelopes() {
            let id = envelope.id();
            match self.checkpoints.dropped_origins.get(&id) {
                Some(frasil_store::tables::DroppedOrigin::Held {
                    height: Some(height),
                    ..
                }) => new.mark_dropped_at(id, *height),
                _ => new.mark_dropped(id),
            };
        }
        // A dropped parent of a kept event keeps its height, and nothing
        // else (events.md, "Placement and order").
        let mut heights: BTreeMap<EventId, u64> = BTreeMap::new();
        let dropped_height = |parent: &EventId| {
            if kept.contains(parent) || (stubs.contains_key(parent) && !orphan(parent)) {
                return None;
            }
            if orphan(parent) {
                return log.height(*parent).map(|height| height.max(1));
            }
            log.event(*parent)
                .and(log.height(*parent))
                .map(|height| height.max(1))
        };
        for (_, id) in &order {
            for parent in log.event(*id)?.parents() {
                if let Some(height) = dropped_height(parent) {
                    new.mark_dropped_at(*parent, height);
                    heights.insert(*parent, height);
                }
            }
        }
        // A stub dropped as such a parent gives the cuts it carries, as it
        // gave them before (events.md, 3.11 Cuts, "A parent held as a
        // stub").
        for id in heights.keys() {
            if let Some(stub) = stubs.get(id) {
                gave.insert(*id, stub.cuts);
            }
        }
        // A partial replica's witnesses stay witnessed, each dropped parent
        // of one at its height, so that what it placed on them stays placed
        // at the heights it was judged at (units.md, 3.15 Partial replicas,
        // "Keeping what it placed"). Those heights are held in memory only:
        // a `dropped` record keeps one only for a parent of a kept event.
        let witnesses: Vec<Event> = log.witnesses().cloned().collect();
        for witness in &witnesses {
            for parent in witness.parents() {
                if let Some(height) = dropped_height(parent) {
                    new.mark_dropped_at(*parent, height);
                }
            }
        }
        for witness in witnesses {
            let _ = new.witness(witness);
        }
        for (_, id) in &order {
            let _ = new.place(log.event(*id)?.clone());
        }
        // What waited for a parent waits on.
        for event in log.pending() {
            let _ = new.place(event.clone());
        }
        // Every kept event is placed again, as it was; a space event that
        // is not waits again (units.md, 3.15 Partial replicas, "Keeping
        // what it placed").
        let lost: Vec<(EventId, DeviceId)> = order
            .iter()
            .filter(|(_, id)| !new.contains(*id))
            .filter_map(|(_, id)| new.pending_event(*id))
            .filter(|event| event.kind() == kind::SPACE)
            .map(|event| (event.id(), *event.author()))
            .collect();
        // Those it takes back keep their records.
        self.pending_at_rest.extend(
            order
                .iter()
                .filter(|(_, id)| !new.contains(*id) && new.pending_event(*id).is_some())
                .map(|(_, id)| *id),
        );
        // An envelope it holds, keeps, or holds aside of what a snapshot
        // handed it.
        let envelope = |id: &EventId| {
            log.event(*id)
                .or_else(|| log.kept_envelope_of(*id))
                .or_else(|| self.checkpoints.handed.get(id))
        };
        for id in &reached {
            if let Some(event) = envelope(id)
                && !kept.contains(id)
            {
                let _ = new.keep_envelope(event.clone());
            }
        }
        // And the envelope of each checkpoint of that past that an event or
        // stub it keeps declares, or an envelope it keeps, the checkpoint's
        // cuts reaching it or not: a dropped parent of that event gave it
        // (events.md, 3.11 Cuts, "A parent the party dropped"), and
        // ordering below a kept envelope reads it (roster.md, 3.15.6,
        // "What must be kept"). Of those a snapshot handed it, which it
        // cannot open, the sender vouched that each is a checkpoint of that
        // past.
        let candidate = |id: &EventId| {
            !kept.contains(id)
                && !reached.contains(id)
                && (known.contains(id)
                    || self
                        .checkpoints
                        .handed
                        .get(id)
                        .is_some_and(frasil_events::cuts::may_be_checkpoint))
        };
        let mut named: BTreeSet<EventId> = kept
            .iter()
            .filter_map(|id| log.event(*id))
            .flat_map(|event| event.cuts().iter().copied())
            .chain(
                stubs
                    .values()
                    .filter(|stub| !orphan(&stub.id))
                    .flat_map(|stub| stub.cuts.iter().copied().collect::<Vec<_>>()),
            )
            .chain(
                new.kept_envelopes()
                    .flat_map(|event| event.cuts().iter().copied()),
            )
            // And each checkpoint a dropped event is recorded to give, so
            // that ordering what such a parent gives reads its envelope
            // (roster.md, 3.15.6, "What must be kept").
            .chain(gave.values().flat_map(|gave| gave.iter().copied()))
            .collect();
        let mut declared: BTreeSet<EventId> = BTreeSet::new();
        loop {
            let more: Vec<EventId> = named
                .iter()
                .filter(|id| candidate(id) && !declared.contains(*id))
                .copied()
                .collect();
            if more.is_empty() {
                break;
            }
            for id in more {
                declared.insert(id);
                if let Some(event) = envelope(&id) {
                    named.extend(event.cuts().iter().copied());
                    let _ = new.keep_envelope(event.clone());
                }
            }
        }
        // What it kept or held aside before and keeps no more it lets go
        // of: its store then holds only what it keeps, which it reads back
        // as kept (at-rest.md, "Forgetting before a checkpoint").
        let before: Vec<EventId> = log
            .kept_envelopes()
            .map(Event::id)
            .chain(self.checkpoints.handed.keys().copied())
            .collect();
        let let_go: Vec<EventId> = before
            .into_iter()
            .filter(|id| new.kept_envelope_of(*id).is_none())
            .collect();
        // What each dropped event's `dropped` record keeps: its kind, and
        // for a parent of a kept event its height; a stub dropped as such a
        // parent, the same from the stub.
        for (id, height) in &heights {
            if let Some(stub) = stubs.get(id) {
                self.checkpoints.dropped_origins.insert(
                    *id,
                    frasil_store::tables::DroppedOrigin::Held {
                        kind: stub.kind,
                        height: Some(*height),
                        gave: Some(stub.cuts),
                    },
                );
            }
        }
        for id in &dropped {
            let Some(kind) = log.event(*id).map(Event::kind) else {
                continue;
            };
            self.checkpoints.dropped_origins.insert(
                *id,
                frasil_store::tables::DroppedOrigin::Held {
                    kind,
                    height: heights.get(id).copied(),
                    gave: gave.get(id).copied(),
                },
            );
        }
        for id in &dropped {
            new.mark_dropped(*id);
            self.statuses.remove(id);
            self.verified.remove(id);
            self.first_sight.remove(id);
            self.opened_bodies.remove(id);
        }
        for (id, read) in &gave {
            new.record_dropped_gave(*id, *read);
        }
        // What it placed again was checked as the old log placed it.
        new.note_placed_beside_stubs();
        self.log = Some(new);
        self.checkpoints.handed.clear();
        self.checkpoints.released.extend(let_go);
        // A log made anew: its placed events are counted from the start.
        *lock(&self.feature_units) = FeatureUnits::default();
        self.waiting.extend(lost);
        self.never_placed.clear();
        // The witnesses only what it forgot rested on are kept no longer.
        self.witnesses_unrooted_due = true;
        self.appendable = None;
        self.citable = None;
        self.walked = None;
        self.changed_log = true;
        self.changed_for_others = true;
        self.checkpoints.kept = Some(frasil_space::Kept {
            checkpoint: c,
            record,
        });
        self.checkpoints.kept_id = Some(c);
        self.checkpoints.frozen.extend(frozen);
        // What the space froze of each kept unit at its place, with what its
        // adapter made of the content there (units.md, "The past of a kept
        // checkpoint").
        let frozen_units = match &self.checkpoints.facts.frozen_units {
            Some((at, units)) if *at == c => units.clone(),
            _ => BTreeMap::new(),
        };
        let mut newly = Vec::new();
        for id in content {
            let Some(unit) = frozen_units.get(&id) else {
                continue;
            };
            let frozen =
                frasil_units::frozen::Frozen::of(unit, self.refused_content.get(&id).copied());
            self.frozen_content.insert(id, frozen.clone());
            newly.push((id, frozen));
        }
        self.checkpoints.freeze = None;
        Some(Forgotten {
            checkpoint: c,
            dropped,
            frozen: newly,
        })
    }

    /// Starts from the checkpoint a space snapshot names (roster.md, 3.15.6,
    /// "Starting from a checkpoint"; units.md, "The space snapshot", keys
    /// 12 to 14): the replica keeps the envelopes of the checkpoints its
    /// cuts reach and of those of its past that an event, stub or envelope
    /// it holds or keeps declares ([`Self::take_handed`]), reads its record
    /// with the object key handed over, and takes it as its kept checkpoint
    /// once it is in effect in what it holds after it.
    /// Takes at load the checkpoint a newcomer started from, by its
    /// `state` key 7 (at-rest.md, "Starting from a checkpoint"): kept once
    /// its record reads with the record key restored beside it.
    pub(crate) fn start_from_kept(&mut self, checkpoint: EventId) {
        self.checkpoints.kept_id = Some(checkpoint);
        self.take_handed();
    }

    pub(crate) fn start_from_checkpoint(
        &mut self,
        checkpoint: EventId,
        record_key: [u8; 32],
        envelopes: Vec<Event>,
    ) {
        // A replica that started from another checkpoint, and has not
        // forgotten since, kept envelopes by what that checkpoint's snapshot
        // handed it: it lets go of them and of those it held aside, and
        // keeps of this snapshot's envelopes those a replica that forgot
        // under this checkpoint keeps ([`Self::take_handed`]). What the
        // earlier sender vouched for was that checkpoint's past. What a log
        // that forgot keeps, it held itself.
        let handed: BTreeSet<EventId> = envelopes.iter().map(Event::id).collect();
        if self.checkpoints.kept_id != Some(checkpoint) && !self.forgot_some() {
            if let Some(log) = self.log.as_mut() {
                let kept: Vec<EventId> = log.kept_envelopes().map(Event::id).collect();
                for id in kept {
                    if log.drop_kept_envelope(id).is_some() && !handed.contains(&id) {
                        self.checkpoints.released.insert(id);
                    }
                }
            }
            let aside: Vec<EventId> = self.checkpoints.handed.keys().copied().collect();
            for id in aside {
                if !handed.contains(&id) {
                    self.checkpoints.handed.remove(&id);
                    self.checkpoints.released.insert(id);
                }
            }
        }
        self.checkpoints.kept_id = Some(checkpoint);
        self.checkpoints
            .object_keys
            .insert(checkpoint, Zeroizing::new(record_key));
        for id in &handed {
            self.checkpoints.released.remove(id);
        }
        self.checkpoints
            .handed
            .extend(envelopes.into_iter().map(|event| (event.id(), event)));
        self.take_handed();
    }

    /// Keeps, of the envelopes a space snapshot handed over, or the store
    /// kept of one, those a replica that forgot under the same checkpoint,
    /// holding the same events, keeps (roster.md, 3.15.6, "What must be
    /// kept" and "Starting from a checkpoint"): once it holds that
    /// checkpoint, those its cuts reach, and each other that may be a
    /// checkpoint, is not that checkpoint nor after it, and is declared by
    /// an event or stub the replica holds or by an envelope it keeps. The
    /// snapshot's sender vouches that each envelope it hands is a
    /// checkpoint of that checkpoint's past, which the replica cannot open.
    /// One that is after the checkpoint, is the checkpoint or may be no
    /// checkpoint it lets go of. Until it holds the checkpoint, while it
    /// lacks the envelope of a checkpoint those cuts reach, which it
    /// fetches, and while nothing it holds or keeps declares one those cuts
    /// do not reach, it holds them aside, and the cuts check counts none of
    /// them; so it does one whose place it cannot tell yet.
    pub(crate) fn take_handed(&mut self) {
        if self.checkpoints.handed.is_empty() {
            return;
        }
        let (Some(c), Some(log)) = (self.checkpoints.kept_id, self.log.as_mut()) else {
            return;
        };
        let Some(checkpoint) = log
            .event(c)
            .or_else(|| log.pending_event(c))
            .or_else(|| log.witnessed(c))
        else {
            return;
        };
        let held = frasil_events::cuts::WithKept {
            held: &*log,
            kept: &self.checkpoints.handed,
        };
        let Ok(reached) = frasil_events::cuts::reach(&held, checkpoint.cuts()) else {
            return;
        };
        // The checkpoints of its past the cuts do not reach, as far as the
        // replica can tell: those not after it.
        let mut unreached: BTreeMap<EventId, Option<bool>> = BTreeMap::new();
        for event in self.checkpoints.handed.values() {
            let id = event.id();
            if reached.contains(&id) || id == c || !frasil_events::cuts::may_be_checkpoint(event) {
                continue;
            }
            unreached.insert(id, frasil_events::cuts::follows(&held, event, c).ok());
        }
        // Those an event or stub it holds declares, or an envelope it keeps
        // or keeps now: a dropped parent of such an event gave it, and
        // ordering below a kept envelope reads it.
        let mut declared: BTreeSet<EventId> = BTreeSet::new();
        if unreached.values().any(|after| *after == Some(false)) {
            let candidate = |id: &EventId| unreached.get(id) == Some(&Some(false));
            let mut named: BTreeSet<EventId> = held
                .held
                .events()
                .flat_map(|event| event.cuts().iter().copied())
                .chain(
                    held.held
                        .stubs()
                        .flat_map(|stub| stub.cuts.iter().copied().collect::<Vec<_>>()),
                )
                .chain(
                    held.held
                        .kept_envelopes()
                        .flat_map(|event| event.cuts().iter().copied()),
                )
                .chain(
                    reached
                        .iter()
                        .filter_map(|id| self.checkpoints.handed.get(id))
                        .flat_map(|event| event.cuts().iter().copied()),
                )
                .collect();
            loop {
                let more: Vec<EventId> = named
                    .iter()
                    .filter(|id| candidate(id) && !declared.contains(*id))
                    .copied()
                    .collect();
                if more.is_empty() {
                    break;
                }
                for id in more {
                    declared.insert(id);
                    if let Some(event) = self.checkpoints.handed.get(&id) {
                        named.extend(event.cuts().iter().copied());
                    }
                }
            }
        }
        // Whether each envelope is kept: `Some(true)` for one the cuts reach
        // or one of the checkpoint's past so declared, `Some(false)` for one
        // after it or that is no checkpoint, `None` while its place waits
        // for an envelope or nothing declares it.
        let keeps: BTreeMap<EventId, Option<bool>> = self
            .checkpoints
            .handed
            .keys()
            .map(|&id| {
                let keep = if reached.contains(&id) {
                    Some(true)
                } else {
                    match unreached.get(&id) {
                        None | Some(Some(true)) => Some(false),
                        Some(Some(false)) if declared.contains(&id) => Some(true),
                        Some(_) => None,
                    }
                };
                (id, keep)
            })
            .collect_map();
        for (id, event) in std::mem::take(&mut self.checkpoints.handed) {
            match keeps.get(&id).copied().flatten() {
                Some(true) => {
                    let _ = log.keep_envelope(event);
                }
                Some(false) => {
                    self.checkpoints.released.insert(id);
                }
                None => {
                    self.checkpoints.handed.insert(id, event);
                }
            }
        }
    }

    /// Takes a peer's `Missing` for events a replica that starts from a
    /// checkpoint waits for: the peer truncated them, so each is a parent in
    /// the checkpoint's past, kept as dropped (roster.md, 3.15.6). Returns
    /// the events placed.
    pub(crate) fn drop_truncated(&mut self, ids: &[EventId]) -> Vec<EventId> {
        if self.checkpoints.kept_id.is_none() {
            return Vec::new();
        }
        let Some(log) = self.log.as_mut() else {
            return Vec::new();
        };
        let wanted: BTreeSet<EventId> = log.wanted().into_iter().collect();
        let mut placed = Vec::new();
        for id in ids {
            if !wanted.contains(id) || log.contains(*id) || log.stub(*id).is_some() {
                continue;
            }
            placed.extend(log.drop_parent(*id));
        }
        self.check_base_stubs(placed, &mut BTreeSet::new())
    }

    /// What the log's `state` record keeps of its checkpoints beside key 7
    /// (`frasil_store::checkpoint_state`): the record object keys a
    /// snapshot handed over, every event the replica dropped, and the
    /// envelopes it keeps of checkpoints of its forgotten past, with those
    /// it holds aside.
    pub(crate) fn checkpoint_state(&self) -> frasil_store::checkpoint_state::CheckpointState {
        use frasil_store::checkpoint_state::Dropped;
        use frasil_store::tables::DroppedOrigin;
        let record_keys = self
            .checkpoints
            .object_keys
            .iter()
            .map(|(c, key)| (c.0, frasil_store::tables::Secret::new(**key)))
            .collect();
        // The envelopes held aside, by a log that has not forgotten: a log
        // that forgot keeps at rest only what it keeps, which it reads back
        // as kept ([`Self::restore_checkpoint_state`]).
        let aside = self
            .checkpoints
            .handed
            .values()
            .filter(|_| !self.forgot_some());
        // An event held as a stub was dropped by this device, with its
        // kind; one without was answered `Missing` (at-rest.md, the
        // `dropped` table).
        let (mut dropped, kept_envelopes): (Vec<Dropped>, Vec<Vec<u8>>) = match self.log.as_ref() {
            Some(log) => (
                log.dropped_ids()
                    .map(|id| Dropped {
                        id: id.0,
                        origin: self
                            .checkpoints
                            .dropped_origins
                            .get(&id)
                            .copied()
                            .unwrap_or_else(|| {
                                log.stub(id).map_or(DroppedOrigin::Missing, |stub| {
                                    DroppedOrigin::Held {
                                        kind: stub.kind,
                                        height: None,
                                        gave: None,
                                    }
                                })
                            }),
                    })
                    .collect(),
                log.kept_envelopes()
                    .chain(aside)
                    .map(Event::signed)
                    .collect(),
            ),
            // Before the genesis is placed: what waits to be taken.
            None => (
                Vec::new(),
                self.checkpoints
                    .envelopes
                    .iter()
                    .chain(aside)
                    .map(Event::signed)
                    .collect(),
            ),
        };
        dropped.extend(self.checkpoints.restored_dropped.iter().map(|id| {
            Dropped {
                id: id.0,
                origin: self
                    .checkpoints
                    .dropped_origins
                    .get(id)
                    .copied()
                    .unwrap_or_else(|| {
                        self.log.as_ref().and_then(|log| log.stub(*id)).map_or(
                            DroppedOrigin::Missing,
                            |stub| DroppedOrigin::Held {
                                kind: stub.kind,
                                height: None,
                                gave: None,
                            },
                        )
                    }),
            }
        }));
        dropped.sort_by_key(|d| d.id);
        dropped.dedup_by_key(|d| d.id);
        frasil_store::checkpoint_state::CheckpointState {
            record_keys,
            dropped,
            kept_envelopes,
        }
    }

    /// The envelopes the replica holds aside, uncounted
    /// ([`Held::handed`](crate::checkpoints::Held::handed)).
    #[cfg(test)]
    pub(crate) fn checkpoints_held_aside(&self) -> BTreeSet<EventId> {
        self.checkpoints.handed.keys().copied().collect()
    }

    /// The envelopes whose `event` records in state 6 the store deletes:
    /// those the replica let go of ([`Held::released`](crate::checkpoints::Held::released)),
    /// unless it keeps or holds aside one again.
    pub(crate) fn released_envelopes(&self) -> BTreeSet<EventId> {
        let kept = |id: &EventId| {
            self.checkpoints.handed.contains_key(id)
                || self
                    .log
                    .as_ref()
                    .is_some_and(|log| log.kept_envelope_of(*id).is_some())
        };
        self.checkpoints
            .released
            .iter()
            .filter(|id| !kept(id))
            .copied()
            .collect()
    }

    /// Takes, at load, what the log's `state` record keeps of its
    /// checkpoints ([`Self::checkpoint_state`]). A replica that started
    /// from a checkpoint a snapshot named and has not forgotten since
    /// (no key 7) keeps that checkpoint again, read with the record key the
    /// snapshot handed over. The dropped IDs are taken once the log's
    /// events are placed ([`Self::take_restored_dropped`]).
    pub(crate) fn restore_checkpoint_state(
        &mut self,
        forgot: bool,
        restored: frasil_store::checkpoint_state::CheckpointState,
    ) {
        let envelopes: Vec<Event> = restored
            .kept_envelopes
            .iter()
            .filter_map(|signed| frasil_events::decode(signed).ok())
            .collect();
        let kept: Vec<EventId> = envelopes.iter().map(Event::id).collect();
        for (c, key) in &restored.record_keys {
            self.checkpoints
                .object_keys
                .insert(EventId(*c), Zeroizing::new(*key.expose()));
        }
        if !forgot
            && self.checkpoints.kept_id.is_none()
            && let Some((c, _)) = restored.record_keys.last()
        {
            self.checkpoints.kept_id = Some(EventId(*c));
        }
        for dropped in &restored.dropped {
            self.checkpoints
                .dropped_origins
                .insert(EventId(dropped.id), dropped.origin);
        }
        self.checkpoints
            .restored_dropped
            .extend(restored.dropped.into_iter().map(|d| EventId(d.id)));
        // A log that forgot, which key 7 beside a `dropped` record of
        // origin 1 tells, keeps every envelope the store keeps, as it kept
        // them: its store holds no envelope it does not keep (at-rest.md,
        // "Forgetting before a checkpoint"). A log that started from a
        // checkpoint and has not forgotten since holds the envelopes a
        // snapshot handed aside until it holds that checkpoint, and keeps
        // those a replica that forgot under it keeps ([`Self::take_handed`]).
        if forgot && self.forgot_some() {
            match self.log.as_mut() {
                Some(log) => {
                    for event in envelopes {
                        let _ = log.keep_envelope(event);
                    }
                }
                None => self.checkpoints.envelopes.extend(envelopes),
            }
        } else {
            self.checkpoints
                .handed
                .extend(envelopes.into_iter().map(|event| (event.id(), event)));
            self.take_handed();
        }
        // A checkpoint this device dropped and keeps the envelope of is a
        // dropped parent of the events it keeps of that past, which are
        // placed on it (roster.md, 3.15.6, "What must be kept"). A store
        // that holds its envelope and no `dropped` record of it gives no
        // height for it: it is dropped without one, which adds nothing to
        // a height (events.md, "Placement and order").
        if self.forgot_some() {
            for id in kept {
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    self.checkpoints.dropped_origins.entry(id)
                {
                    entry.insert(frasil_store::tables::DroppedOrigin::Held {
                        kind: kind::SPACE,
                        height: None,
                        gave: None,
                    });
                    self.checkpoints.restored_dropped.push(id);
                }
            }
        }
    }

    /// Whether the replica dropped events it held, by its `dropped`
    /// records: a log that forgot, rather than one that only started from a
    /// checkpoint.
    pub(crate) fn forgot_some(&self) -> bool {
        self.checkpoints
            .dropped_origins
            .values()
            .any(|origin| matches!(origin, frasil_store::tables::DroppedOrigin::Held { .. }))
    }

    /// Takes the dropped IDs read at load, once the log's events are
    /// placed: each is kept as dropped, at the height its `dropped` record
    /// keeps for a parent of a kept event (events.md, "Placement and
    /// order"), so that the kept events are placed at the heights they were
    /// judged at; a parent without one adds nothing to a height, as a
    /// peer's `Missing` made it (roster.md, 3.15.6). Returns the events
    /// that placed.
    pub(crate) fn take_restored_dropped(&mut self) -> Vec<EventId> {
        let ids = std::mem::take(&mut self.checkpoints.restored_dropped);
        if ids.is_empty() {
            return Vec::new();
        }
        let Some(log) = self.log.as_mut() else {
            self.checkpoints.restored_dropped = ids;
            return Vec::new();
        };
        let ids: Vec<EventId> = ids
            .into_iter()
            .filter(|&id| !log.contains(id) && log.witnessed(id).is_none())
            .collect();
        // Every height first, so that an event released by its last
        // dropped parent counts them all.
        for &id in &ids {
            match self.checkpoints.dropped_origins.get(&id) {
                Some(frasil_store::tables::DroppedOrigin::Held {
                    height: Some(height),
                    ..
                }) => log.mark_dropped_at(id, *height),
                _ => log.mark_dropped(id),
            };
            // What its record says it gives (at-rest.md, the `dropped`
            // table, key 4); a record without it gives as a parent dropped
            // without that record does (events.md, 3.11 Cuts).
            if let Some(frasil_store::tables::DroppedOrigin::Held {
                gave: Some(gave), ..
            }) = self.checkpoints.dropped_origins.get(&id)
            {
                log.record_dropped_gave(id, *gave);
            }
        }
        let mut placed = Vec::new();
        for id in ids {
            placed.extend(log.release_dropped(id));
        }
        self.check_base_stubs(placed, &mut BTreeSet::new())
    }

    /// Takes, at load, a log whose past before `checkpoint` this device
    /// forgot, and the verdicts its event records keep, which the replica
    /// holds for the events of that past it kept (roster.md, 3.15.6). The
    /// dropped parents its kept events cite are taken with their heights
    /// once the log's events are placed ([`Self::take_restored_dropped`]).
    pub(crate) fn set_forgotten(
        &mut self,
        checkpoint: EventId,
        recorded: BTreeMap<EventId, Status>,
    ) {
        self.checkpoints.kept_id = Some(checkpoint);
        self.checkpoints.recorded = recorded;
        self.take_handed();
    }

    /// The space principals in force: each granted space, its grantee
    /// rotation, that rotation's grant key, and the space's level here.
    pub(crate) fn principals(
        &self,
    ) -> &[(
        EventId,
        EventId,
        Box<[u8; frasil_crypto::sizes::XWING_PUBLIC]>,
        Level,
    )] {
        &self.principals
    }

    /// Whether the roster grants `granted` over an edge that counts at this
    /// replica (roster.md, 3.3 Grants of spaces and effective membership).
    /// Over one that does not, the space makes no response and seals
    /// nothing (keys.md, 3.4 Notices and space principals).
    pub(crate) fn counts_grant(&self, granted: &EventId) -> bool {
        !self.uncounted_grants.contains(granted)
    }

    /// The space principals in force whose grant counts: those a rotation
    /// or a delivery seals a space wrap to (keys.md, 3.4 Notices and space
    /// principals).
    pub(crate) fn sealed_principals(
        &self,
    ) -> impl Iterator<
        Item = &(
            EventId,
            EventId,
            Box<[u8; frasil_crypto::sizes::XWING_PUBLIC]>,
            Level,
        ),
    > {
        self.principals
            .iter()
            .filter(|(t, ..)| self.counts_grant(t))
    }

    /// Whether the author administered at this event's place. The caller
    /// also checks the event's verdict, since a void event grants nothing.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) fn authored_as_administrator(&self, event: &EventId) -> bool {
        self.administrator_authors.contains(event)
    }

    /// Whether this complete, fully opened direct-device-only log cannot
    /// change when another log changes. Keep the fast path conservative:
    /// units, foreign refs, held/void events and partial bases all opt out.
    pub(crate) fn independent_of_other_logs(&self) -> bool {
        #[cfg(feature = "partial-replicas")]
        if self.partial.is_some() {
            return false;
        }
        #[cfg(feature = "ext-restricted-spaces")]
        if self.restricted.parent.is_some() {
            return false;
        }
        self.base.is_none()
            && self.staged.is_empty()
            && self.undecided.is_empty()
            && self.unresolved.is_none()
            && self.refs_named.is_empty()
            && self.roster.members_in().all(|(member, state)| {
                member.kind == frasil_space::MemberType::Device && state.session.is_none()
            })
            && self.log.as_ref().is_some_and(|log| {
                log.pending().next().is_none()
                    && log.stubs().next().is_none()
                    && log.events().all(|event| match event.kind() {
                        kind::SPACE => {
                            matches!(self.statuses.get(&event.id()), Some(Status::Valid(_)))
                                && self.opened_bodies.contains_key(&event.id())
                        }
                        kind::STORAGE => true,
                        _ => false,
                    })
            })
    }

    /// The events of a log that the view's valid events that rotate, and
    /// its valid roster events that grant that log, name in their sealed
    /// refs: a checkpoint of that log is answered here once one of them is
    /// the checkpoint or has it in its past (keys.md, 3.10 Cascades,
    /// "Before the cascade").
    pub(crate) fn answers_in(&self, log: &EventId) -> Vec<EventId> {
        self.answers_named
            .iter()
            .filter(|(l, _)| l == log)
            .map(|(_, id)| *id)
            .collect()
    }

    /// The rotations of a granted space that a valid notice of the view
    /// admitted a principal for, in force now or not (keys.md, 3.10
    /// Cascades, "The response").
    pub(crate) fn noticed(&self, granted: &EventId) -> Vec<EventId> {
        self.noticed
            .get(granted)
            .map(|r| r.iter().copied().collect())
            .unwrap_or_default()
    }

    /// The rotations of a granted space whose principals the current state
    /// is sealed to, in force now or not: those in force at the place of
    /// each rotation of the state, or of a later key event or grant of a
    /// space, that every rotation of the state shares (keys.md, 3.10
    /// Cascades, "What a state is sealed to").
    pub(crate) fn sealed_to(&self, granted: &EventId) -> Vec<EventId> {
        self.sealed_to
            .get(granted)
            .map(|r| r.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Whether the replica holds `Sealed` a rotation of the space by a
    /// device the view reaches that the current state does not have in its
    /// past: a key change it cannot open beside the state it holds
    /// (keys.md, 3.10 Cascades, "Who rotates").
    pub(crate) fn holds_unopened_rotation(&self) -> bool {
        let (Some(log), Some(current)) = (&self.log, &self.current) else {
            return false;
        };
        let reached: BTreeSet<DeviceId> = self.devices().into_iter().map(|(d, _)| d).collect();
        self.statuses.iter().any(|(id, status)| {
            matches!(status, Status::Void { class, .. } if class.name() == "Sealed")
                && log.event(*id).is_some_and(|event| {
                    self.visible_parts.rotates(event) && reached.contains(event.author())
                })
                && !current
                    .ids()
                    .iter()
                    .any(|c| c == id || log.precedes(*id, *c))
        })
    }

    /// The events of a log that the view's valid events name in their
    /// sealed refs, and that the record of a checkpoint in effect names.
    /// Each of them that is a valid rotation there puts the principals of
    /// the rotations before it out of force, and so does each that this
    /// device does not hold or has not judged (keys.md, 3.4 Notices and
    /// space principals). An event that is not valid names nothing here.
    pub(crate) fn named_by_valid(&self, log: &EventId) -> Vec<EventId> {
        self.valid_named
            .iter()
            .filter(|(l, _)| l == log)
            .map(|(_, id)| *id)
            .collect()
    }

    /// The events of a log that the view's events name in their sealed
    /// refs.
    pub(crate) fn named_in(&self, log: &EventId) -> Vec<EventId> {
        self.refs_named
            .iter()
            .filter(|(l, _)| l == log)
            .map(|(_, id)| *id)
            .collect()
    }

    /// Keeps a member device's head statement (units.md, 3.13 "Head
    /// statements"): unless one kept of that device is shown no older, and
    /// in place of each kept one it shows older. A statement is shown
    /// older than another once the replica holds the other's heads and
    /// each of its own heads is among them or in their past. A device's
    /// heads only grow, but a receiver may lack a newer statement's heads,
    /// and a statement lists at most 256, so two statements are not always
    /// ordered: both are kept then, and a replayed older statement never
    /// takes a newer one's place. Returns whether it was kept.
    pub(crate) fn keep_statement(
        &mut self,
        statement: frasil_units::statement::HeadStatement,
    ) -> bool {
        use frasil_units::statement::HeadStatement;
        /// The most statements kept of one device.
        const KEPT: usize = 8;
        let log = self.log.as_ref();
        // Whether `older` is shown no newer than `newer`.
        let shown = |newer: &HeadStatement, older: &HeadStatement| {
            if newer.heads == older.heads {
                return true;
            }
            let Some(log) = log else {
                return false;
            };
            if !newer.heads.iter().all(|h| log.contains(*h)) {
                return false;
            }
            let past = crate::outbox::past_of(log, &newer.heads);
            older.heads.iter().all(|h| past.contains(h))
        };
        let kept = self
            .statements
            .entry(statement.device.device_id())
            .or_default();
        if kept.iter().any(|k| shown(k, &statement)) {
            return false;
        }
        kept.retain(|k| !shown(&statement, k));
        kept.push(statement);
        if kept.len() > KEPT {
            // One whose heads are all held tells nothing more to ask for:
            // it goes first, else the one kept longest.
            let held = log.and_then(|log| {
                kept.iter()
                    .position(|k| k.heads.iter().all(|h| log.contains(*h)))
            });
            kept.remove(held.unwrap_or(0));
        }
        true
    }

    /// The head statements kept of each member device, by device ID.
    pub fn statements(&self) -> &BTreeMap<DeviceId, Vec<frasil_units::statement::HeadStatement>> {
        &self.statements
    }

    /// The heads of a device's kept statements that the replica does not
    /// hold, to ask of that device (units.md, 3.13 "Head statements"). A
    /// partial replica asks for none: it fetches out of its frame and
    /// streams only what it witnesses.
    pub(crate) fn stated_lacking_of(&self, device: &DeviceId) -> Vec<EventId> {
        if self.partial.is_some() {
            return Vec::new();
        }
        let heads: BTreeSet<EventId> = self
            .statements
            .get(device)
            .into_iter()
            .flatten()
            .flat_map(|s| s.heads.iter().copied())
            .filter(|h| !self.holds(*h))
            .collect();
        heads.into_iter().collect()
    }

    /// Notes statements' heads asked of their authors: peers are asked for
    /// them too, once.
    pub(crate) fn note_stated_asked(&mut self, heads: &[EventId]) {
        self.stated_asked.extend(heads.iter().copied());
    }

    /// Statements' heads asked of their authors and still not held.
    pub(crate) fn stated_asked_lacking(&self) -> Vec<EventId> {
        self.stated_asked
            .iter()
            .copied()
            .filter(|h| !self.holds(*h))
            .collect()
    }

    /// Whether a head was asked of a statement's author.
    pub(crate) fn stated_asked(&self, head: &EventId) -> bool {
        self.stated_asked.contains(head)
    }

    /// Drops a device's statements that name any of these heads, which
    /// the device answered `Missing` for: junk (`BadStatement`). Returns
    /// the heads named.
    pub(crate) fn drop_statements_naming(
        &mut self,
        device: &DeviceId,
        ids: &[EventId],
    ) -> Vec<EventId> {
        let Some(kept) = self.statements.get_mut(device) else {
            return Vec::new();
        };
        let mut named: BTreeSet<EventId> = BTreeSet::new();
        kept.retain(|s| {
            let hit: Vec<EventId> = s
                .heads
                .iter()
                .copied()
                .filter(|h| ids.contains(h))
                .collect();
            named.extend(hit.iter().copied());
            hit.is_empty()
        });
        if kept.is_empty() {
            self.statements.remove(device);
        }
        for id in &named {
            self.stated_asked.remove(id);
        }
        named.into_iter().collect()
    }

    /// A stream's opening, as its units carry it.
    pub fn opening_of(&self, stream: &StreamId) -> Option<frasil_units::stream::Opening> {
        self.openings.get(stream).cloned()
    }

    /// Snapshot units whose check failed (`BadCompaction`).
    pub fn bad_compactions(&self) -> &BTreeSet<EventId> {
        &self.bad_compactions
    }

    /// Snapshot units whose state this replica loaded in place of their
    /// cover.
    pub fn used_snapshots(&self) -> &BTreeSet<EventId> {
        &self.used_snapshots
    }

    /// Whether an event is a valid roster event of the merged view.
    pub(crate) fn is_roster(&self, id: &EventId) -> bool {
        self.roster_events.contains(id)
    }

    /// Whether `event` is a valid roster event of the merged view that
    /// granted `member` ([`frasil_space::Space::grants_made`]).
    pub(crate) fn granted(&self, event: &EventId, member: &MemberRef) -> bool {
        self.grants_made.contains(&(*event, *member))
    }

    /// The heals the view calls for at the last refresh.
    pub(crate) fn heals(&self) -> &[crate::healing::HealDue] {
        &self.heals
    }

    /// The space events and units whose body keys members admitted "from
    /// now on" are owed, at the last resolution (admission.md, "Top-ups").
    pub(crate) fn top_ups(&self) -> &[EventId] {
        &self.top_ups
    }

    /// Whether this device, at `write` or above, holds the body key of an
    /// event that a stretch before the last checkpoint leaves owed and
    /// that is owed still: it hands the key after its rank delay, and
    /// forgetting the stretch first would drop the key (roster.md, 3.15.6,
    /// "What may be forgotten"; admission.md, 3.12 Top-ups, "After a
    /// checkpoint").
    pub(crate) fn hands_top_up_before_checkpoint(&self, me: &DeviceId) -> bool {
        self.level_of(me) >= Some(Level::Write)
            && self.earlier_facts.as_deref().is_some_and(|earlier| {
                earlier
                    .top_ups()
                    .iter()
                    .any(|id| self.top_ups.contains(id) && self.body_key(id).is_some())
            })
    }

    /// The space events whose body keys every member is owed, at the last
    /// resolution (roster.md, 3.9, "Body keys of states no delivery
    /// reaches"). For tests; never for an application.
    #[doc(hidden)]
    pub fn uncounted(&self) -> &[EventId] {
        &self.uncounted
    }

    /// Whether this device opened an event, or derived its body key, under
    /// keys it holds: not under a body key handed over.
    pub(crate) fn opened_itself(&self, id: &EventId) -> bool {
        self.opened_bodies.contains_key(id)
    }

    /// Inside devices that derive no current state, at the last resolution
    /// (keys.md, "Deliveries").
    pub(crate) fn lacking(&self) -> Option<&crate::healing::Lacking> {
        self.lacking.as_ref()
    }

    /// Other content states inside devices are entitled to and lack, at the
    /// last resolution (keys.md, "Deliveries", item 2).
    pub(crate) fn entitled_lacking(&self) -> &[crate::healing::Lacking] {
        &self.entitled
    }

    /// The content states this device holds that it wraps for a member it
    /// grants "with history", beside the current state, at the last
    /// resolution: few, so that with them and the current state the member
    /// derives every state of the view this device could give it (keys.md, "Deliveries", items 2 and 5, and the paragraph on a
    /// "with history" newcomer). A key received whole, and so provisional,
    /// is left out (keys.md, "Taking a key").
    ///
    /// After a checkpoint these include the states before it that no link
    /// or merge leads to from the current state, as far as this device
    /// holds that past or kept their keys: the member is entitled to every
    /// state before the checkpoint (keys.md, 3.17 Keys after a checkpoint,
    /// "Delivering states before the checkpoint").
    pub(crate) fn with_history_owed(&self) -> Vec<RotationSet> {
        let mut owed = self
            .owed_with_history
            .cover(|state| self.holds_state(state));
        for before in &self.owed_before {
            owed.extend(before.cover(|state| self.holds_state(state)));
        }
        owed.sort();
        owed.dedup();
        owed
    }

    /// Whether this device holds a content state other than provisionally
    /// (keys.md, 3.5 Taking a key).
    fn holds_state(&self, state: &RotationSet) -> bool {
        self.state_key(state)
            .is_some_and(|(_, provisional)| !provisional)
    }

    /// Why the heal test fires, for each graph whose test fires at the
    /// last refresh: `"outside"` or `"unreachable"`, with whether it is the
    /// grant graph's.
    pub fn heal_test(&self) -> Vec<(bool, &'static str)> {
        self.heals
            .iter()
            .map(|h| (h.kind == Kind::Grant, h.reason.name()))
            .collect()
    }

    /// The grant seeds this device holds of the space's rotations.
    pub(crate) fn grant_seeds(&self) -> BTreeMap<EventId, [u8; 32]> {
        self.secrets
            .iter()
            .filter_map(|(id, s)| s.grant.as_deref().map(|g| (*id, *g)))
            .collect_map()
    }

    /// What a granting space reads of this one, after its last resolution.
    pub(crate) fn facts(&self) -> Option<&crate::granted::GrantedFacts> {
        self.facts.as_ref()
    }

    /// The content key of a state, derived from rotations held, or a merged
    /// state's key received whole; and whether it is provisional.
    pub(crate) fn state_key(&self, state: &RotationSet) -> Option<(Secret, bool)> {
        let inputs: Option<Zeroizing<Vec<[u8; 32]>>> = state
            .ids()
            .iter()
            .map(|id| {
                self.secrets
                    .get(id)
                    .and_then(|s| s.content.as_deref().copied())
            })
            .collect::<Option<Vec<_>>>()
            .map(Zeroizing::new);
        if let Some(inputs) = inputs {
            return state_secret(SecretKind::Content, &self.space, state, &inputs)
                .ok()
                .map(|key| (key, false));
        }
        if let Some((claimed, key)) = &self.bootstrap
            && claimed == state
            && !self.states.contains_key(state)
        {
            return Some((key.clone(), true));
        }
        self.states.get(state).map(|key| (key.clone(), true))
    }

    /// The content key an object's or a stream entry's key reference
    /// names: a rotation set's, or in a restricted space the restricted
    /// reference's (ext-restricted-spaces.md).
    pub(crate) fn object_key(&self, reference: &[u8]) -> Option<(Secret, bool)> {
        #[cfg(feature = "ext-restricted-spaces")]
        return self.reference_key(reference);
        #[cfg(not(feature = "ext-restricted-spaces"))]
        self.state_key(&RotationSet::decode(reference).ok()?)
    }

    /// A placed unit's stream.
    #[cfg_attr(not(feature = "ext-restricted-spaces"), allow(dead_code))]
    pub(crate) fn unit_stream(&self, id: &EventId) -> Option<StreamId> {
        if let Some(handed) = self.handed.get(id) {
            return Some(handed.stream);
        }
        crate::compaction::stream_of(self.log.as_ref()?, *id)
    }

    /// A placed event's stream, for a unit; `None` for an event that is no
    /// unit, such as a key's or the roster's. A unit is read once and kept
    /// with its reading, so that the feeds that ask of every event placed
    /// neither copy nor parse it again.
    pub(crate) fn stream_of_event(&self, id: &EventId) -> Option<StreamId> {
        if let Some(handed) = self.handed.get(id) {
            return Some(handed.stream);
        }
        let event = self.log.as_ref()?.event(*id)?;
        if event.kind() != kind::UNIT || event.is_genesis() {
            return None;
        }
        self.unit_reads
            .unit(event)
            .ok()
            .map(|unit| unit.body.stream)
    }

    /// The upload seed of a state, derived from rotations held.
    pub(crate) fn state_upload(&self, state: &RotationSet) -> Option<Secret> {
        let inputs: Option<Zeroizing<Vec<[u8; 32]>>> = state
            .ids()
            .iter()
            .map(|id| {
                self.secrets
                    .get(id)
                    .and_then(|s| s.upload.as_deref().copied())
            })
            .collect::<Option<Vec<_>>>()
            .map(Zeroizing::new);
        state_secret(SecretKind::Upload, &self.space, state, &inputs?).ok()
    }

    /// The grant seed of a grant state, derived from rotations held.
    pub(crate) fn state_grant(&self, state: &RotationSet) -> Option<Secret> {
        let inputs: Option<Zeroizing<Vec<[u8; 32]>>> = state
            .ids()
            .iter()
            .map(|id| {
                self.secrets
                    .get(id)
                    .and_then(|s| s.grant.as_deref().copied())
            })
            .collect::<Option<Vec<_>>>()
            .map(Zeroizing::new);
        state_secret(SecretKind::Grant, &self.space, state, &inputs?).ok()
    }

    /// Whether an event is accepted in full and judged (events.md,
    /// "Accepted in full, and what is cited"): valid, or void with a final
    /// class. Pending, held and dropped events are not, nor is a space
    /// event void as `BadSeal`, or as `BadSignature` with its body not
    /// opened.
    pub fn accepted(&self, id: &EventId) -> bool {
        match &self.log {
            Some(log) => self.cites(log, id),
            None => judged(&self.statuses, id),
        }
    }

    /// [`accepts`] for this replica: what it cites and counts as heads.
    fn cites(&self, log: &Log, id: &EventId) -> bool {
        #[cfg(test)]
        if self.cites_held_refused_space_events {
            return judged(&self.statuses, id);
        }
        accepts(log, &self.statuses, &self.opened_space_events, id)
    }

    /// The events this replica may cite (events.md, 3.4 "Accepted in full,
    /// and what is cited"), and the checkpoint whose past they were made
    /// over as settled, if any. With a chain in effect, the past of its last
    /// checkpoint is settled: nothing in it changes a verdict again, and
    /// the events after the checkpoint are judged in its world, linked only
    /// to their parents among the events after it (roster.md, 3.15.5 The
    /// world after a checkpoint). A parent in that past counts as one the
    /// device may cite, as it does at a replica that forgot that past and
    /// keeps it as dropped (roster.md, 3.15.6 "Dropped parents"); a held
    /// event there keeps nothing after the checkpoint out (events.md, 3.4,
    /// "Through a checkpoint"). A checkpoint that waits for votes is not
    /// read here: the device cites the one it follows through the fence
    /// ([`crate::checkpoints::fence`]).
    fn citable_view(&self, log: &Log) -> (BTreeSet<EventId>, Option<EventId>) {
        let citable = log.citable(|event| self.cites(log, &event.id()));
        match self.checkpoints.facts.chain.last() {
            Some(&c) if log.contains(c) && !citable.contains(&c) && self.cites(log, &c) => {
                let settled = log.past(c);
                let citable = log.citable_over(&settled, |event| self.cites(log, &event.id()));
                (citable, Some(c))
            }
            _ => (citable, None),
        }
    }

    /// Holds an event's status back, as a replica that has not judged it
    /// does, so that it is not accepted in full. For tests.
    #[cfg(test)]
    pub(crate) fn hold_status(&mut self, id: &EventId) {
        self.statuses.remove(id);
        self.citable = None;
        self.walked = None;
    }

    /// Holds a stub of an event the log does not hold, as a replica that
    /// collected it does. For tests.
    #[cfg(test)]
    pub(crate) fn add_stub(&mut self, stub: frasil_events::Stub) {
        if let Some(log) = self.log.as_mut() {
            log.add_stub(stub);
        }
    }

    /// Whether the device cites neither `id` nor, through it, what it
    /// follows: an event that follows a checkpoint concurrent with the one
    /// the device follows and that is not valid, or is an anchor or of an
    /// ignorable kind (roster.md, 3.15.7, "Following"). Such an event
    /// changes nothing in the space, and citing it would hand that
    /// checkpoint down to the device's own events (events.md, 3.11 Cuts).
    /// A valid unit, space event or storage event that follows one is
    /// cited as any other, since what members wrote on it rests on it.
    ///
    /// Nor does it cite an event that follows a space event it holds and
    /// has not opened, whatever the event's verdict (roster.md, 3.9, "Body
    /// keys of states no delivery reaches"): it cannot tell what such an
    /// event hands down, so it could not declare the cuts of an event that
    /// cites it.
    pub(crate) fn passes_over(&self, log: &Log, id: EventId) -> bool {
        let beside = self.passed_over_beside();
        if beside.is_empty() {
            return false;
        }
        let unopened = self.unopened_beside(log);
        if crate::checkpoints::reaches_avoided(log, &unopened, &[id]).is_some() {
            return true;
        }
        crate::checkpoints::reaches_avoided(log, &beside, &[id]).is_some()
            && !(self.statuses.get(&id).is_some_and(Status::is_valid)
                && log.event(id).is_some_and(|event| {
                    event.kind() != kind::ANCHOR && !kind::is_ignorable(event.kind())
                }))
    }

    /// The space events this replica holds and has not opened that the
    /// checkpoint it follows does not reach: one of that checkpoint's past
    /// is settled with it (events.md, "Accepted in full, and what is
    /// cited", "Through a checkpoint").
    fn unopened_beside(&self, log: &Log) -> BTreeSet<EventId> {
        #[cfg(test)]
        if self.cites_held_refused_space_events {
            return BTreeSet::new();
        }
        let following = self.checkpoints.facts.following;
        self.unread_bodies
            .iter()
            .copied()
            .filter(|&id| {
                following.is_none_or(|c| {
                    crate::checkpoints::reaches_avoided(log, &BTreeSet::from([id]), &[c]).is_none()
                })
            })
            .collect()
    }

    /// The checkpoints concurrent with the one this device follows, and
    /// the space events it has not opened ([`Self::unopened_beside`]),
    /// beside which it passes over events ([`Self::passes_over`]).
    fn passed_over_beside(&self) -> BTreeSet<EventId> {
        #[cfg(test)]
        if CITES_WHAT_IT_PASSES_OVER.with(std::cell::Cell::get) {
            return BTreeSet::new();
        }
        let mut beside = self.checkpoints.facts.concurrent.clone();
        if let Some(log) = self.log.as_ref() {
            beside.extend(self.unopened_beside(log));
        }
        beside
    }

    /// Whether `id` is an event the device may cite in the place of a head:
    /// it reaches no checkpoint of `avoided`, and the device does not pass
    /// over it ([`Self::passes_over`]).
    fn clear(&self, log: &Log, avoided: &BTreeSet<EventId>, id: EventId) -> bool {
        crate::checkpoints::reaches_avoided(log, avoided, &[id]).is_none()
            && !self.passes_over(log, id)
    }

    /// The walk down from the citable heads that avoids the checkpoints
    /// the device builds on no event of, and passes over the events of
    /// [`Self::passes_over`], when there are any
    /// ([`crate::checkpoints::clear_below`]).
    fn walk(&self) -> Option<crate::checkpoints::Walked> {
        let log = self.log.as_ref()?;
        let (citable, heads) = self.citable.as_ref()?;
        let avoid = self.checkpoints.facts.avoided();
        let concurrent = self.passed_over_beside();
        if avoid.is_empty() && concurrent.is_empty() {
            return None;
        }
        let clear = |id| self.clear(log, &avoid, id);
        let space = crate::checkpoints::clear_space(log, clear, &space_events(log, citable));
        let kept = crate::checkpoints::clear_below(log, clear, heads.iter().copied(), &space);
        Some(crate::checkpoints::Walked {
            avoid,
            concurrent,
            space,
            kept,
        })
    }

    /// What a device cites as parents: the heads of the view of events
    /// accepted in full, every space event maximal among the space events
    /// of that view (units.md, "What a writer does", item 3), and `prev`.
    pub fn parents(&self, prev: Option<EventId>) -> Vec<EventId> {
        let Some(log) = &self.log else {
            return Vec::new();
        };
        let current = self.citable_at == (log.placed_count(), log.revision());
        let (citable, mut parents) = match &self.citable {
            Some((citable, heads)) if current => (Cow::Borrowed(citable), heads.clone()),
            _ => {
                let citable = self.citable_view(log).0;
                let heads = log.heads_in(&citable).into_iter().collect();
                (Cow::Owned(citable), heads)
            }
        };
        let space_events = space_events(log, &citable);
        // A device cites nothing after a checkpoint it builds on no event
        // of: one that drops it as an administrator, whose record it has not
        // agreed with, or, as an administrator, whose cut a peer it reaches
        // does not hold yet (roster.md, 3.15.7 "Following" and "Voting",
        // section 4); nor an event it passes over beside a checkpoint
        // concurrent with the one it follows ([`Self::passes_over`]). It
        // cites what came before instead.
        let avoided = self.checkpoints.facts.avoided();
        let concurrent = self.passed_over_beside();
        let parents = if avoided.is_empty() && concurrent.is_empty() {
            for id in &space_events {
                if !space_events
                    .iter()
                    .any(|other| other != id && log.precedes(*id, *other))
                {
                    parents.insert(*id);
                }
            }
            parents.extend(prev);
            parents.into_iter().collect()
        } else {
            let clear = |id| self.clear(log, &avoided, id);
            let space = crate::checkpoints::clear_space(log, clear, &space_events);
            let kept = match &self.walked {
                Some(walked)
                    if current
                        && walked.avoid == avoided
                        && walked.concurrent == concurrent
                        && walked.space == space =>
                {
                    Cow::Borrowed(&walked.kept)
                }
                _ => Cow::Owned(crate::checkpoints::clear_below(log, clear, parents, &space)),
            };
            crate::checkpoints::avoiding(log, &kept, &space, prev)
        };
        // A device that follows a checkpoint cites nothing concurrent with
        // it (roster.md, 3.15.7, "Following").
        let mut parents =
            crate::checkpoints::fence(log, self.checkpoints.facts.following, prev, parents);
        // At most 256 parents (events.md, "Limits"): keep the space events
        // and prev, then the newest heads.
        if parents.len() > frasil_events::kind::MAX_PARENTS {
            parents.sort_by_key(|id| {
                let space = log.event(*id).is_some_and(|e| e.kind() == kind::SPACE);
                (
                    !(space || Some(*id) == prev),
                    std::cmp::Reverse(log.height(*id)),
                )
            });
            parents.truncate(frasil_events::kind::MAX_PARENTS);
        }
        parents
    }

    /// Whether a device forked its chain in this space (events.md, "Chains
    /// and evidence of a fork").
    pub fn forked(&self, author: &DeviceId) -> bool {
        self.forks.iter().any(|(forked, _)| forked == author)
    }

    /// The heads of the view this device may cite: events accepted in
    /// full, with their past (events.md, "Accepted in full, and what is
    /// cited").
    pub fn citable_heads(&self) -> Vec<EventId> {
        let Some(log) = &self.log else {
            return Vec::new();
        };
        if let Some((_, heads)) = &self.citable
            && self.citable_at == (log.placed_count(), log.revision())
        {
            return heads.iter().copied().collect();
        }
        let citable = self.citable_view(log).0;
        log.heads_in(&citable)
    }

    /// The space events of the view this device may cite that no other
    /// space event of that view follows: what a grant of this space names
    /// of it as its known past (roster.md, 3.11 "Known past"). A device of
    /// a granting space that holds this space's log holds these; a unit of
    /// this space reaches only its members.
    pub(crate) fn citable_space_heads(&self) -> Vec<EventId> {
        let Some(log) = &self.log else {
            return Vec::new();
        };
        let citable = match &self.citable {
            Some((citable, _)) if self.citable_at == (log.placed_count(), log.revision()) => {
                Cow::Borrowed(citable)
            }
            _ => Cow::Owned(self.citable_view(log).0),
        };
        let space = space_events(log, &citable);
        space
            .iter()
            .copied()
            .filter(|id| {
                !space
                    .iter()
                    .any(|other| other != id && log.precedes(*id, *other))
            })
            .collect()
    }

    /// The heads of the valid roster events of the merged view, a
    /// checkpoint that roots its world among them: what a unit cites of a
    /// space it writes through after its path there ended once (units.md,
    /// 2.5, "Refs").
    pub fn roster_heads(&self) -> Vec<EventId> {
        self.log
            .as_ref()
            .map(|log| log.heads_in(&self.roster_events))
            .unwrap_or_default()
    }

    /// The heads of everything placed: what this replica tells another in
    /// `Heads`.
    pub fn heads(&self) -> Vec<EventId> {
        self.log.as_ref().map(Log::heads).unwrap_or_default()
    }

    /// The parents the replica waits for, and at a partial replica the
    /// events it fetches to learn heights, and the events it fetches again
    /// because it collected them ([`Self::fetched_again`]).
    pub fn wanted(&self) -> Vec<EventId> {
        let mut wanted = self.wanted_plain();
        if self.log.is_some() {
            wanted.extend(self.fetched_again());
            wanted.sort_unstable();
            wanted.dedup();
        }
        wanted
    }

    /// What [`Self::wanted`] lists but what the replica fetches again
    /// because it collected it.
    fn wanted_plain(&self) -> Vec<EventId> {
        match &self.log {
            Some(log) => {
                let mut wanted = log.wanted();
                // Nothing that only a unit a stub of the base stands for
                // waits for, at a device not entitled to the space's past.
                let behind = self.pending_behind_base_stubs(log);
                if !behind.is_empty() {
                    let needed: BTreeSet<EventId> = log
                        .pending()
                        .filter(|event| !behind.contains(&event.id()))
                        .flat_map(|event| event.parents().iter().copied())
                        .collect();
                    wanted.retain(|id| needed.contains(id));
                }
                // An event known only through a stub its unit's judgement
                // may take back.
                wanted.extend(log.provisional_stubs());
                // The events behind stubs of the base that events of other
                // logs name (units.md, 3.9 "A base", "Named elsewhere").
                wanted.extend(self.stubs_asked());
                wanted.extend(
                    self.heights_wanted
                        .iter()
                        .filter(|id| !log.contains(**id) && log.witnessed(**id).is_none()),
                );
                // The parents not yet here of the units of its streams it
                // witnessed before it opened them.
                wanted.extend(
                    self.witnessed_held
                        .iter()
                        .filter_map(|id| log.witnessed(*id))
                        .flat_map(|event| event.parents().iter().copied())
                        .filter(|parent| {
                            log.height(*parent).is_none()
                                && !log.is_pending(*parent)
                                && !log.is_dropped(*parent)
                        }),
                );
                // The carriers of stubs a `Missing` named, and not the
                // events they stub, which the other side cannot serve.
                wanted.retain(|id| !self.carried.values().any(|ids| ids.contains(id)));
                wanted.extend(self.carried.keys().filter(|c| !self.holds(**c)));
                // What a replica that started from a snapshot's checkpoint
                // fetches of the frame before its world: the cut, then the
                // roots and enrolments it names.
                wanted.extend(crate::checkpoints::start_fetches(log, &self.checkpoints));
                // The past of a rival of the kept checkpoint, fetched from a
                // member or peer that kept it (roster.md, 3.15.6), and the
                // events of a checkpoint's past it collected (units.md,
                // 3.7 Collecting, "A checkpoint's past").
                wanted.extend(
                    self.checkpoints
                        .facts
                        .rival_wanted
                        .iter()
                        .chain(&self.checkpoints.facts.past_wanted)
                        .filter(|id| !log.contains(**id)),
                );
                wanted.sort_unstable();
                wanted.dedup();
                wanted
            }
            None => vec![self.space],
        }
    }

    /// At a device not entitled to the space's past, the pending events
    /// that only units a stub of the base stands for wait for: each such
    /// unit that waits for its past, and each pending event of that past
    /// that no other pending event waits for. The device asks for nothing
    /// they wait for (units.md, 3.9 "A base", "Entitled to the past").
    fn pending_behind_base_stubs(&self, log: &Log) -> BTreeSet<EventId> {
        let mut behind = BTreeSet::new();
        let Some(base) = self.base.as_ref().filter(|_| !self.entitled_to_past) else {
            return behind;
        };
        let stubbed = |id: &EventId| {
            base.stubs
                .get(id)
                .is_some_and(|stub| stub.kind == kind::UNIT)
        };
        let mut next: Vec<EventId> = log
            .pending()
            .map(Event::id)
            .filter(|id| stubbed(id))
            .collect();
        behind.extend(next.iter().copied());
        while let Some(id) = next.pop() {
            for parent in log
                .pending_event(id)
                .map(Event::parents)
                .unwrap_or_default()
            {
                if log.is_pending(*parent) && behind.insert(*parent) {
                    next.push(*parent);
                }
            }
        }
        // An event another pending event waits for is not only in that past.
        loop {
            let waited: Vec<EventId> = log
                .pending()
                .filter(|event| !behind.contains(&event.id()))
                .flat_map(|event| event.parents().iter().copied())
                .filter(|parent| behind.contains(parent) && !stubbed(parent))
                .collect();
            if waited.is_empty() {
                return behind;
            }
            for id in waited {
                behind.remove(&id);
            }
        }
    }

    /// The persisted state of an event, for its `event` record.
    pub(crate) fn event_state(&self, id: &EventId) -> (EventState, Option<&'static str>) {
        match self.statuses.get(id) {
            Some(Status::Valid(_)) => (EventState::Valid, None),
            Some(Status::Void { class, .. }) => match class.sort() {
                Sort::Final => (EventState::Refused, Some(class.name())),
                Sort::Held => (EventState::HeldSealed, None),
                _ if class.name() == "NoHybridKey" => (EventState::PendingNoHybridKey, None),
                _ => (EventState::Pending, None),
            },
            None => (EventState::Pending, None),
        }
    }

    /// Whether every signature half of an event verified.
    pub(crate) fn verified(&self, id: &EventId) -> bool {
        self.verified.contains_key(id)
    }

    /// An event whose every signature half verified: what reads its body
    /// to act on it takes it from here (events.md, 3.3 The ML-DSA-65 half).
    pub(crate) fn verified_event(&self, id: &EventId) -> Option<&VerifiedEvent> {
        self.verified.get(id)
    }

    // -- Streams

    /// The streams the replica reads, with their adapter types: every
    /// stream a unit named, and none opened for a lent document and not yet
    /// written in, which exists from its first unit.
    pub fn streams(&self) -> impl Iterator<Item = (&StreamId, &'static str)> {
        self.streams
            .iter()
            .filter(|(_, s)| !s.is_empty())
            .map(|(id, s)| (id, s.adapter_type()))
    }

    /// Opens a stream's runtime before its first unit, for a document lent
    /// to the application: an empty state the lent document is a reference
    /// to. A stream that exists already is left as it is. `false` for an
    /// adapter type the registry lacks.
    #[cfg(feature = "adapter-loro")]
    pub(crate) fn open_stream(
        &mut self,
        stream: StreamId,
        adapter_type: &str,
        registry: &AdapterRegistry,
    ) -> bool {
        match self.streams.entry(stream) {
            std::collections::btree_map::Entry::Occupied(_) => true,
            std::collections::btree_map::Entry::Vacant(entry) => {
                match registry.stream(adapter_type) {
                    Some(runtime) => {
                        entry.insert(runtime);
                        true
                    }
                    None => false,
                }
            }
        }
    }

    /// A stream's runtime.
    pub fn stream(&self, stream: &StreamId) -> Option<&dyn StreamRuntime> {
        self.streams.get(stream).map(|s| &**s)
    }

    /// What became of a unit's content.
    pub fn content_outcome(&self, id: &EventId) -> Option<ContentOutcome> {
        if let Some(class) = self.refused_content.get(id) {
            return Some(ContentOutcome::Refused(class));
        }
        if let Some(outcome) = self.unreached.get(id) {
            return Some(*outcome);
        }
        let handed = self.handed.get(id)?;
        self.streams.get(&handed.stream)?.outcome(&id.0)
    }

    /// The units of a stream this device wrote, newest last, for its
    /// `stream_prev`.
    /// The units that carried supersessions and that this replica refused:
    /// by the write rule, as content, or as a snapshot whose check failed
    /// (ext-file-versions.md, 3.10 A superseding unit refused). Each with
    /// its stream and the handles of the current entries whose objects it
    /// superseded, which a peer may collect while this replica shows them.
    #[cfg(feature = "ext-file-versions")]
    pub(crate) fn refused_superseding(&self) -> Vec<(EventId, StreamId, Vec<[u8; 16]>)> {
        self.superseding
            .iter()
            .filter(|(id, _)| {
                self.refused_content.contains_key(*id)
                    || self.bad_compactions.contains(*id)
                    || (self.handed.get(*id).is_some_and(|handed| !handed.valid)
                        && !matches!(self.unreached.get(*id), Some(ContentOutcome::Waiting(_))))
                    || matches!(
                        self.content_outcome(id),
                        Some(ContentOutcome::Refused(_) | ContentOutcome::Counted)
                    )
            })
            .map(|(id, (stream, predecessors))| {
                let handles = self
                    .streams
                    .get(stream)
                    .and_then(|runtime| {
                        runtime
                            .as_any()
                            .downcast_ref::<frasil_units::runtime::Stream<frasil_adapter_blobs::Blobs>>()
                    })
                    .map(|blobs| {
                        blobs
                            .state()
                            .current()
                            .filter(|(_, entry)| predecessors.contains(&entry.object))
                            .map(|(handle, _)| *handle)
                            .collect()
                    })
                    .unwrap_or_default();
                (*id, *stream, handles)
            })
            .collect()
    }

    /// The Blobs streams that have supersessions at all, so that the cadence
    /// reads the log for those alone.
    #[cfg(feature = "ext-file-versions")]
    pub(crate) fn supersession_streams(&self) -> Vec<StreamId> {
        self.streams
            .iter()
            .filter(|(_, runtime)| {
                runtime
                    .as_any()
                    .downcast_ref::<frasil_units::runtime::Stream<frasil_adapter_blobs::Blobs>>()
                    .is_some_and(|blobs| !blobs.state().versions().set().is_empty())
            })
            .map(|(stream, _)| *stream)
            .collect()
    }

    /// `first` of ext-file-versions.md, section 3.11: this device's first
    /// sight of the earliest log unit of a stream, outside every snapshot's
    /// cover, that carries a supersession.
    #[cfg(feature = "ext-file-versions")]
    pub(crate) fn first_supersession(&self, stream: &StreamId) -> Option<Reading> {
        let log = self.log.as_ref()?;
        let units: Vec<Unit> = log
            .events()
            .filter(|event| event.kind() == kind::UNIT)
            .filter_map(|event| Unit::from_event(event.clone()).ok())
            .filter(|unit| unit.body.stream == *stream)
            .collect();
        let of = |id: EventId| crate::compaction::stream_of(log, id);
        let covered: BTreeSet<EventId> = units
            .iter()
            .filter_map(|unit| unit.body.compacts.as_ref())
            .flat_map(|compacts| {
                frasil_units::compaction::cover_set(log, of, &compacts.covers, stream)
            })
            .collect();
        units
            .iter()
            .filter(|unit| !unit.is_snapshot() && !unit.body.supersedes.is_empty())
            .filter(|unit| !covered.contains(&unit.id()))
            .filter_map(|unit| self.first_sight(&unit.id()).copied())
            .min_by_key(|reading| reading.timeline)
    }

    pub(crate) fn last_unit_in(&self, stream: &StreamId, author: &DeviceId) -> Option<EventId> {
        let log = self.log.as_ref()?;
        log.chain_rev(author).find(|id| {
            log.event(*id)
                .and_then(|e| self.unit_reads.unit(e).ok())
                .is_some_and(|u| u.body.stream == *stream)
        })
    }
}

/// An object's ID: the first half of its locator (units.md, "Objects").
pub(crate) fn object_id(locator: &Locator) -> [u8; 32] {
    let mut id = [0; 32];
    id.copy_from_slice(&locator[..32]);
    id
}

/// An object's stored length by its header (units.md, "Objects"): the
/// header with its length, and each sealed chunk. `None` for bytes that do
/// not read as a header.
pub(crate) fn stored_length(header: &[u8]) -> Option<u64> {
    let read = frasil_units::objects::Header::read(header).ok()?;
    let chunk = frasil_units::limits::CHUNK_BYTES as u64;
    let sealed = frasil_units::limits::SEALED_CHUNK_BYTES as u64;
    let count = frasil_units::objects::chunk_count(read.size, chunk);
    Some(
        (4 + header.len() as u64)
            .saturating_add(read.size)
            .saturating_add(count.saturating_mul(sealed - chunk)),
    )
}

/// A unit that opened, with what its adapter needs.
/// A snapshot unit's stream, declaration, `excluded` and parents.
type SnapshotCandidate = (
    StreamId,
    frasil_units::body::Compacts,
    Vec<EventId>,
    Vec<EventId>,
);

/// An author's key at a unit's place, the place given by its heads.
type AuthorAtUnit = (EventId, [u8; 32]);

struct OpenedUnit {
    id: EventId,
    stream: StreamId,
    /// The unit's own type: a move unit's is `frasil:move`.
    type_: String,
    adapter_type: String,
    opening: Option<frasil_units::stream::Opening>,
    /// A snapshot unit's declaration, `excluded` and parents.
    snapshot: Option<(frasil_units::body::Compacts, Vec<EventId>, Vec<EventId>)>,
    check: Result<(), UnitError>,
    /// Whether it is valid by the write rule.
    valid: bool,
    /// Its height in the log.
    height: u64,
    /// Its author's capabilities at its place.
    capabilities: Capabilities,
    /// For a valid unit whose author's capabilities were not found, what
    /// becomes of its content: it waits, or is refused; for a unit handed
    /// before whose verdict is undecided, it waits.
    unreached: Option<ContentOutcome>,
    /// Whether its key reference carries a restricted space's parent state.
    #[cfg(feature = "ext-restricted-spaces")]
    restricted: bool,
    unit: Arc<Unit>,
    inner: Arc<frasil_units::Inner>,
}

impl OpenedUnit {
    /// The unit as its stream receives it: its context and content are
    /// built only when it is handed over.
    fn stream_unit(&self) -> StreamUnit {
        let context = frasil_units::runtime::context(
            &self.unit,
            &self.inner,
            self.height,
            self.capabilities.clone(),
        );
        #[cfg(feature = "ext-restricted-spaces")]
        let context = context.with_restricted(self.restricted);
        StreamUnit {
            context,
            content: self.inner.content.to_vec(),
            // A unit whose author's capabilities were not found is counted,
            // never applied.
            valid: self.valid && self.unreached.is_none(),
        }
    }
}

fn class_name(class: UnitError) -> &'static str {
    class.name()
}

/// The capabilities a unit's author holds at its place, and, when none was
/// found, what becomes of the unit's content (units.md, 3.17 "Capability
/// checks"): it waits (`Pending`) while a path cannot be judged for lack of
/// a log, and is refused (`CapabilityRefused`) otherwise. Never the
/// capabilities of an unnarrowed writer.
fn unit_capabilities(reach: AuthorReach) -> (Capabilities, Option<ContentOutcome>) {
    match reach {
        AuthorReach::Reached(reach) => (capabilities_from(Some(&reach)), None),
        AuthorReach::Unjudged => (
            Capabilities::default(),
            Some(ContentOutcome::Waiting(ErrorClass::Pending.name())),
        ),
        AuthorReach::Unreached => (
            Capabilities::default(),
            Some(ContentOutcome::Refused(
                ErrorClass::CapabilityRefused.name(),
            )),
        ),
    }
}

/// The capabilities an adapter's checks read from how a writer reaches a
/// space: none when no path holds.
pub(crate) fn capabilities_from(reach: Option<&Reach>) -> Capabilities {
    let Some(reach) = reach else {
        return Capabilities::default();
    };
    let extends = reach
        .extends
        .iter()
        .map(|name| Capability::new(name.clone(), Mode::Extends));
    let narrows = reach
        .narrows
        .iter()
        .map(|name| Capability::new(name.clone(), Mode::Narrows));
    Capabilities::new(extends.chain(narrows))
}

/// What one pass of taking keys found.
#[derive(Default)]
struct Taken {
    rotations: BTreeMap<EventId, RotationSecrets>,
    states: BTreeMap<RotationSet, Secret>,
}

impl Taken {
    fn is_empty(&self) -> bool {
        self.rotations.is_empty() && self.states.is_empty()
    }

    /// Keeps only what this device lacks: a slot of a rotation, or the key
    /// of a state, that it does not hold yet.
    fn drop_held(
        &mut self,
        held: &BTreeMap<EventId, RotationSecrets>,
        held_states: &BTreeMap<RotationSet, Secret>,
    ) {
        self.rotations
            .retain(|id, secrets| held.get(id).cloned().unwrap_or_default().merge(secrets));
        self.states
            .retain(|state, _| !held_states.contains_key(state));
    }
}

/// The events of a view, whatever their verdict, whose opened body grants a
/// device member `administer` or changes one to it, with those devices; and
/// the space events of the view that stayed unopened, whose changes nobody
/// here can read (roster.md, 3.15.6 Forgetting).
fn administer_named(
    space: &Space<'_>,
    log: &Log,
) -> (BTreeMap<EventId, BTreeSet<DeviceId>>, BTreeSet<EventId>) {
    let mut named = BTreeMap::new();
    let mut unopened = BTreeSet::new();
    for &id in space.view() {
        let Some(opened) = space.opened(id) else {
            if log
                .event(id)
                .is_some_and(|event| event.kind() == kind::SPACE)
            {
                unopened.insert(id);
            }
            continue;
        };
        let devices: BTreeSet<DeviceId> = opened
            .changes()
            .iter()
            .filter(|change| {
                matches!(
                    change.op,
                    frasil_space::Op::Grant | frasil_space::Op::Change
                ) && change.level == Some(Level::Administer)
            })
            .filter_map(|change| change.member)
            .filter(|member| member.kind == MemberType::Device)
            .map(|member| DeviceId(member.id))
            .collect();
        if !devices.is_empty() {
            named.insert(id, devices);
        }
    }
    (named, unopened)
}

/// The devices that administered in a view: its founder, or with a
/// checkpoint's world the administrators its record names, and each device
/// that a valid roster event names at `administer`, removed since or not
/// (units.md, 3.15 Partial replicas, "Keeping what it placed").
fn administered(space: &Space<'_>) -> BTreeSet<DeviceId> {
    space.administered().into_iter().map(DeviceId).collect()
}

/// The `Path`s a partial replica asks for (units.md, "Partial replicas",
/// "Proven order"): for each event its resolution holds pending on an event
/// whose order against it is not proven, a path each way; the peer answers
/// the one that exists.
fn paths_wanted(space: &Space<'_>, log: &Log) -> BTreeSet<(EventId, EventId)> {
    let mut out = BTreeSet::new();
    for &id in space.view() {
        let Some(Status::Void {
            class,
            by: Some(by),
        }) = space.status(id)
        else {
            continue;
        };
        if Class::name(*class) != "Pending" || !log.contains(*by) && log.witnessed(*by).is_none() {
            continue;
        }
        if log.proves_before(id, *by) || log.proves_before(*by, id) {
            continue;
        }
        out.insert((id, *by));
        out.insert((*by, id));
    }
    out
}

/// Resolves the log as the replica does: every event placed, but those
/// resting on a stub that a pending snapshot unit gave of its own, which
/// are held apart from the view until the replica judges that unit
/// (units.md, "Where stubs come from"). For each such unit the log placed,
/// whole, also returns whether the write rule finds it valid or refuses
/// it; one it does neither for is not listed. The whole is judged with its
/// checkpoints (roster.md, 3.15.5, "Verdicts"), in whose world such a unit
/// has its verdict when it follows one, as a checkpoint may itself rest on
/// its stubs.
fn resolve_held_apart<'a>(
    log: &'a Log,
    options: Options<'a>,
    partial: bool,
    held: &crate::checkpoints::Held,
    me: &DeviceId,
) -> (Result<Space<'a>, RosterClass>, Apart) {
    let resolve = |view: Option<&BTreeSet<EventId>>| {
        #[cfg(feature = "partial-replicas")]
        {
            Space::resolve_as(
                log,
                view,
                options,
                if partial {
                    frasil_space::Replica::Partial
                } else {
                    frasil_space::Replica::Full
                },
            )
        }
        #[cfg(not(feature = "partial-replicas"))]
        {
            let _ = partial;
            Space::resolve(log, view, options)
        }
    };
    let apart = log.resting_on_provisional();
    if apart.is_empty() {
        return (resolve(None), Apart::default());
    }
    let mut verdicts = BTreeMap::new();
    let mut checkpoints = BTreeMap::new();
    if let Ok(whole) = resolve(None) {
        let judged = crate::checkpoints::judge(log, options, &whole, held, me);
        for source in log.provisional_sources() {
            let status = match &judged {
                Some(judged) => judged.statuses.get(&source),
                None => whole.status(source),
            };
            match status {
                Some(status) if status.is_valid() => {
                    verdicts.insert(source, true);
                }
                Some(status) if status.class().map(Class::sort) == Some(Sort::Final) => {
                    verdicts.insert(source, false);
                }
                _ => {}
            }
        }
        if let Some(judged) = judged {
            checkpoints = judged.facts.parts;
            checkpoints.retain(|id, _| apart.contains(id));
        }
    }
    let view: BTreeSet<EventId> = log
        .canonical()
        .into_iter()
        .filter(|id| !apart.contains(id))
        .collect();
    (
        resolve(Some(&view)),
        Apart {
            verdicts,
            checkpoints,
        },
    )
}

/// What [`resolve_held_apart`] finds of the events it holds apart.
#[derive(Default)]
struct Apart {
    /// Whether the write rule finds each snapshot unit whose own stubs
    /// placed events valid (`true`) or refuses it (`false`).
    verdicts: BTreeMap<EventId, bool>,
    /// The checkpoints that rest on such stubs, with their roster parts:
    /// the replica reads their records to judge those units.
    checkpoints: BTreeMap<EventId, frasil_space::CheckpointPart>,
}

/// A provisional space snapshot read again under the device's keys
/// (units.md, "The space snapshot", "Using it", step 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SnapshotCheck {
    /// No keys that hash to the sender's `kc` yet.
    Provisional,
    /// Its ML-DSA-65 half verifies.
    Verified,
    /// Its ML-DSA-65 half fails: it was never its sender's.
    Failed,
}

/// The stubs that snapshot units placed and `valid` hold for `wanted`, the
/// parents pending events wait for, each with its signer (units.md, "Where
/// stubs come from"): an event kept after its parent was collected, such as
/// a unit written over that parent before the collection, places on the
/// stub of the snapshot that covers the parent.
fn snapshot_stubs(
    log: &Log,
    reads: &UnitReads,
    wanted: &[EventId],
    valid: impl Fn(EventId) -> bool,
) -> Vec<(DeviceId, frasil_units::Stub)> {
    if wanted.is_empty() {
        return Vec::new();
    }
    let wanted: BTreeSet<EventId> = wanted.iter().copied().collect();
    let mut out = Vec::new();
    for event in log.events() {
        if event.kind() != kind::UNIT || !valid(event.id()) {
            continue;
        }
        let Ok(unit) = reads.unit(event) else {
            continue;
        };
        let Some(compacts) = unit.body.compacts.as_ref() else {
            continue;
        };
        out.extend(
            compacts
                .stubs
                .iter()
                .filter(|stub| wanted.contains(&stub.id))
                .map(|stub| (*event.author(), *stub)),
        );
    }
    out
}

/// The stubs that snapshot units a `Missing` named carry (units.md,
/// "Sync", step 4), each with its signer: a snapshot unit's `stubs`, under
/// its compactor's signature ("Placing against stubs"). Only the stubs of
/// the events each carrier was named for, and only from a carrier placed
/// and `valid`: a stub counts only from a source the replica has judged
/// ("Where stubs come from").
fn carried_stubs(
    log: &Log,
    reads: &UnitReads,
    carried: &BTreeMap<EventId, BTreeSet<EventId>>,
    valid: impl Fn(EventId) -> bool,
) -> Vec<(DeviceId, frasil_units::Stub)> {
    let mut out = Vec::new();
    for (carrier, ids) in carried {
        let Some(event) = log.event(*carrier).filter(|_| valid(*carrier)) else {
            continue;
        };
        let Ok(unit) = reads.unit(event) else {
            continue;
        };
        let stubs = unit
            .body
            .compacts
            .as_ref()
            .map(|compacts| compacts.stubs.clone())
            .unwrap_or_default();
        out.extend(
            stubs
                .into_iter()
                .filter(|stub| ids.contains(&stub.id))
                .map(|stub| (*event.author(), stub)),
        );
    }
    out
}

/// The body keys `frasil:body-keys` units of the system stream carry
/// (units.md, "Frasil's own units"), from every such unit this device
/// opens, whatever its verdict: a key is checked against its event's
/// commitment before use, and serves only provisionally.
fn take_body_keys(
    log: &Log,
    reads: &UnitReads,
    keys: &impl UnitKeys,
    system: Option<&StreamId>,
) -> Vec<(EventId, [u8; 32])> {
    body_key_units(log, reads, keys, system)
        .into_iter()
        .flat_map(|(_, pairs)| pairs)
        .collect()
}

/// For each event, the `frasil:body-keys` units of the system stream this
/// device opens that carry its body key.
fn body_key_carriers(
    log: &Log,
    reads: &UnitReads,
    keys: &impl UnitKeys,
    system: Option<&StreamId>,
) -> BTreeMap<EventId, Vec<EventId>> {
    let mut out: BTreeMap<EventId, Vec<EventId>> = BTreeMap::new();
    for (unit, pairs) in body_key_units(log, reads, keys, system) {
        for (id, key) in pairs {
            // A pair whose key is not the space event's own carries nothing
            // (keys.md, "Body keys"): a replica that takes it drops it, so
            // it must not count as handed.
            if log
                .event(id)
                .and_then(visible)
                .is_some_and(|part| frasil_keys::derive::body_commitment(&key) != part.commitment)
            {
                continue;
            }
            out.entry(id).or_default().push(unit);
        }
    }
    out
}

/// Each `frasil:body-keys` unit of the system stream this device opens,
/// with the pairs it carries.
fn body_key_units(
    log: &Log,
    reads: &UnitReads,
    keys: &impl UnitKeys,
    system: Option<&StreamId>,
) -> Vec<(EventId, Vec<frasil_units::own::BodyKey>)> {
    let mut out = Vec::new();
    for event in log.events() {
        if event.kind() != kind::UNIT {
            continue;
        }
        let Ok(unit) = reads.unit(event) else {
            continue;
        };
        if system.is_some_and(|system| unit.body.stream != *system) {
            continue;
        }
        let Ok(inner) = reads.open(&unit, keys, system) else {
            continue;
        };
        // Until the genesis opens, the replica does not know the system
        // stream, which the genesis names: a member granted with history
        // after a break holds only states it cannot open the genesis with,
        // and the genesis's body key is in a `frasil:body-keys` unit of the
        // system stream (admission.md, "The newcomer's snapshot"). A unit
        // of the system stream is the one kind with no stream opening
        // (units.md, "The sealed part"), so such a unit is taken here; each
        // key is checked against its event's commitment before use.
        if inner.type_ != frasil_units::types::BODY_KEYS
            || (system.is_none() && inner.opening.is_some())
        {
            continue;
        }
        if let Ok(pairs) = frasil_units::own::read_body_keys(&inner.content) {
            out.push((event.id(), pairs));
        }
    }
    out
}

/// Who wrote a unit valid by the write rule: its attribution at its place
/// (roster.md, 3.11, "Attribution"), each path left after step 5 with its
/// label there, by type then ID. The same at every device: one that kept
/// everything reads it at the unit's place, one that forgot that place
/// from what it froze, and neither reads the current roster for it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Authorship {
    /// The paths, with their labels at the unit's place.
    pub(crate) paths: Vec<(MemberRef, Option<String>)>,
}

impl Authorship {
    /// The label of the author's own device path, when the roster granted
    /// the device directly there.
    #[cfg(any(feature = "adapter-loro", feature = "adapter-records"))]
    pub(crate) fn device_name(&self, device: &DeviceId) -> Option<String> {
        self.paths
            .iter()
            .find(|(member, _)| *member == MemberRef::device(*device))
            .and_then(|(_, label)| label.clone())
    }

    /// The person paths, with their labels, by ID.
    #[cfg(any(feature = "adapter-loro", feature = "adapter-records"))]
    pub(crate) fn persons(&self) -> Vec<([u8; 32], Option<String>)> {
        self.paths
            .iter()
            .filter(|(member, _)| member.kind == MemberType::Person)
            .map(|(member, label)| (member.id, label.clone()))
            .collect()
    }
}

/// Where each list event reached the space: the first `frasil:list` unit
/// of the system stream, in canonical order, that carries it.
fn list_copy_places(
    log: &Log,
    reads: &UnitReads,
    keys: &impl UnitKeys,
    system: Option<&StreamId>,
) -> BTreeMap<EventId, EventId> {
    let Some(system) = system else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for id in log.canonical() {
        let Some(event) = log.event(id) else {
            continue;
        };
        if event.kind() != kind::UNIT {
            continue;
        }
        let Ok(unit) = reads.unit(event) else {
            continue;
        };
        if unit.body.stream != *system {
            continue;
        }
        let Ok(inner) = reads.open(&unit, keys, Some(system)) else {
            continue;
        };
        if inner.type_ != frasil_units::types::LIST {
            continue;
        }
        if let Ok(events) = frasil_units::own::read_list_copy(&inner.content) {
            for copied in events {
                out.entry(copied.id()).or_insert(id);
            }
        }
    }
    out
}

/// What a judgement read of each unit of the past of its last checkpoint,
/// in the view that judged it ([`crate::checkpoints::Judgement::past_units`]).
fn past_units_read(
    judgement: Option<&crate::checkpoints::Judgement>,
) -> Option<Arc<BTreeMap<EventId, frasil_space::FrozenUnit>>> {
    #[cfg(test)]
    if READS_PAST_IN_WHOLE_VIEW.with(std::cell::Cell::get) {
        return None;
    }
    judgement?
        .past_units
        .as_ref()
        .map(|read| Arc::clone(&read.units))
}

/// The events that void each unit among `among` that the write rule voids
/// in `space` (roster.md, 3.14).
fn unit_voiders(
    space: &Space<'_>,
    among: impl Iterator<Item = EventId>,
) -> BTreeMap<EventId, Vec<EventId>> {
    among
        .filter(|&id| {
            space
                .log()
                .event(id)
                .is_some_and(|e| e.kind() == kind::UNIT)
                && space.status(id).is_some_and(|status| !status.is_valid())
        })
        .map(|id| (id, space.voiders(id)))
        .filter(|(_, voiders)| !voiders.is_empty())
        .collect()
}

/// Each unit's authorship (`Authorship`) among `among`: its attribution
/// at its own place, for a unit valid by the write rule that some path
/// reached ([`Space::attribution`]).
fn authorship(
    space: &Space<'_>,
    among: impl Iterator<Item = EventId>,
) -> BTreeMap<EventId, Authorship> {
    among
        .filter_map(|id| {
            let paths = space.attribution(id)?;
            Some((id, Authorship { paths }))
        })
        .collect()
}

/// The list events `frasil:list` units of the system stream carry
/// (identity.md, "Sealed list copies"), from every such unit this device
/// opens: each is checked as a list event where it is placed.
fn take_list_copies(
    log: &Log,
    reads: &UnitReads,
    keys: &impl UnitKeys,
    system: Option<&StreamId>,
) -> Vec<Vec<u8>> {
    let Some(system) = system else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for event in log.events() {
        if event.kind() != kind::UNIT {
            continue;
        }
        let Ok(unit) = reads.unit(event) else {
            continue;
        };
        if unit.body.stream != *system {
            continue;
        }
        let Ok(inner) = reads.open(&unit, keys, Some(system)) else {
            continue;
        };
        if inner.type_ != frasil_units::types::LIST {
            continue;
        }
        if let Ok(events) = frasil_units::own::read_list_copy(&inner.content) {
            out.extend(events.iter().map(Event::signed));
        }
    }
    out
}

/// The copies `frasil:granted` units of the system stream carry (units.md,
/// 3.11 "Granted copies"), from every such unit this device opens, whatever
/// its verdict: each copy is handed once, and once more when its unit turns
/// valid, as `handed` records. A copy's content is read once each time,
/// and the class of content its checks refuse is kept in `read` as
/// [`Replica::hand_units`] keeps it; refused content hands nothing.
fn take_granted_copies(
    log: &Log,
    reads: &UnitReads,
    keys: &impl UnitKeys,
    system: Option<&StreamId>,
    read: &mut BTreeMap<EventId, Option<&'static str>>,
    handed: &mut BTreeMap<EventId, bool>,
    valid: impl Fn(EventId) -> bool,
) -> Vec<ReadCopy> {
    let Some(system) = system else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for event in log.events() {
        if event.kind() != kind::UNIT {
            continue;
        }
        let id = event.id();
        let is_valid = valid(id);
        if let Some(was) = handed.get(&id) {
            seen.insert(id);
            if *was || !is_valid {
                continue;
            }
        }
        let Ok(unit) = reads.unit(event) else {
            continue;
        };
        if unit.body.stream != *system {
            continue;
        }
        let Ok(inner) = reads.open(&unit, keys, Some(system)) else {
            continue;
        };
        if inner.type_ != frasil_units::types::GRANTED {
            continue;
        }
        seen.insert(id);
        if read.get(&id).is_some_and(Option::is_some) {
            handed.insert(id, true);
            continue;
        }
        match frasil_units::granted::read_granted_copy(&inner.content) {
            Ok(copy) => {
                read.insert(id, None);
                handed.insert(id, is_valid);
                out.push(ReadCopy {
                    author: *event.author(),
                    copy,
                });
            }
            Err(class) => {
                read.insert(id, Some(class.name()));
                handed.insert(id, true);
            }
        }
    }
    handed.retain(|id, _| seen.contains(id));
    out
}

/// The space principals in force in the merged roster, each with the grant
/// key the notice that admitted it names (keys.md, "Notices and space
/// principals"). A notice for the same pair that failed its checks admits
/// nothing, and nothing is sealed to the key it names: the key is read from
/// the notices that admitted the principal, and only where none of their
/// events is open here, as a checkpoint's record stands for them, from the
/// newest notice for the pair.
fn principals_in_force<H: frasil_space::keygraph::History>(
    space: &Space<'_>,
    log: &Log,
    graph: &frasil_space::keygraph::KeyGraph<'_, H>,
) -> Vec<(
    EventId,
    EventId,
    Box<[u8; frasil_crypto::sizes::XWING_PUBLIC]>,
    Level,
)> {
    let mut out = Vec::new();
    let checks = GrantedNotices::new(space.options().others);
    for (member, membership) in graph.members(Kind::Content) {
        let frasil_space::keygraph::Member::Principal(principal) = member else {
            continue;
        };
        // An event may carry several notices for the pair: only one that
        // passes the checks names the key (keys.md, 3.4, check 3).
        let notice_at = |id: EventId, admitting: bool| {
            // The root of a checkpoint's world carries its record's
            // notices as its own, each by the author the record names
            // (roster.md, 3.15.5, "Granted spaces").
            if let Some(world) = space.world().filter(|world| world.root == id) {
                return world
                    .notices
                    .iter()
                    .find(|(granted, n)| {
                        *granted == principal.space
                            && n.rotation == principal.rotation
                            && (!admitting || checks.admits(&n.author.0, &n.notice(*granted)))
                    })
                    .map(|(_, n)| n.public.clone());
            }
            let author = log.event(id)?.author().0;
            space.opened(id).and_then(|opened| {
                opened
                    .inner
                    .notices
                    .iter()
                    .find(|n| {
                        n.space == principal.space
                            && n.rotation == principal.rotation
                            && (!admitting || checks.admits(&author, n))
                    })
                    .map(|n| n.public.clone())
            })
        };
        let canonical = log.canonical();
        let public = canonical
            .iter()
            .rev()
            .filter(|id| membership.grants.binary_search(id).is_ok())
            .find_map(|id| notice_at(*id, true))
            .or_else(|| canonical.iter().rev().find_map(|id| notice_at(*id, false)));
        if let Some(public) = public {
            out.push((
                principal.space,
                principal.rotation,
                public,
                membership.level,
            ));
        }
    }
    out
}

/// Trial decryption of space wraps (keys.md, "Reading key names, bundles,
/// wraps and links"): a device of a granted space tries each space wrap
/// with the grant keys it holds of that space's rotations. A wrap's info
/// names the granted space and its grantee rotation, so a key of another
/// space or rotation fails as `Decrypt`; the device tries them before it
/// can open the notice that names the rotation. A delivery of a state
/// whose key the device holds, of one rotation or of several, is not tried:
/// it would hand back that key at every pass.
#[allow(clippy::too_many_arguments)]
fn take_space_wraps(
    space: Option<&Space<'_>>,
    log: &Log,
    parts: &VisibleParts,
    grant_seeds: &BTreeMap<EventId, BTreeMap<EventId, [u8; 32]>>,
    held: &BTreeMap<EventId, RotationSecrets>,
    held_states: &BTreeMap<RotationSet, Secret>,
    taken: &mut Taken,
    tried: &mut SpaceWrapsTried,
) {
    let space_id = log.id();
    let keys: Vec<(EventId, EventId, frasil_keys::derive::GrantKey)> = grant_seeds
        .iter()
        .filter(|(t, _)| **t != space_id)
        .flat_map(|(t, seeds)| {
            seeds
                .iter()
                .map(move |(r, seed)| (*t, *r, GrantKey::derive(seed)))
        })
        .collect();
    if keys.is_empty() {
        return;
    }
    for id in log.canonical() {
        let Some(event) = log.event(id) else {
            continue;
        };
        let Some(visible_part) = parts.of(event) else {
            continue;
        };
        for (index, delivery) in visible_part.deliveries.iter().enumerate() {
            if delivery.space_wraps.is_empty() {
                continue;
            }
            let Some(key_name) = &delivery.key_name else {
                continue;
            };
            let Some(state) = state_of(key_name, id) else {
                continue;
            };
            if let [rotation] = state.ids()
                && (held.get(rotation).is_some_and(|s| s.content.is_some())
                    || taken
                        .rotations
                        .get(rotation)
                        .is_some_and(|s| s.content.is_some()))
            {
                continue;
            }
            if state.ids().len() > 1
                && (held_states.contains_key(&state) || taken.states.contains_key(&state))
            {
                continue;
            }
            // A grant key that opened none of this delivery's space wraps
            // never tries them again.
            let trial = |(t, r, key): &(EventId, EventId, GrantKey)| {
                (
                    id,
                    index,
                    *t,
                    *r,
                    frasil_crypto::primitives::sha256(&[&key.public[..]]),
                )
            };
            let live: Vec<&(EventId, EventId, GrantKey)> = keys
                .iter()
                .filter(|key| !tried.contains(&trial(key)))
                .collect();
            let opened = delivery.space_wraps.iter().find_map(|wrap| {
                live.iter().find_map(|(t, r, key)| {
                    frasil_keys::wraps::open_space_wrap(
                        wrap,
                        &space_id.0,
                        Some(key_name),
                        delivery.grant_name.as_ref(),
                        t,
                        r,
                        &key.xwing_seed,
                    )
                    .ok()
                })
            });
            if opened.is_none() {
                tried.extend(live.iter().map(|key| trial(key)));
            }
            let Some(bundle) = opened else {
                continue;
            };
            match state.ids() {
                [rotation] => {
                    if let Some((keys, is_break)) = rotation_facts(space, log, parts, *rotation) {
                        let slots = take_rotation(&bundle, &keys, is_break);
                        taken.rotations.entry(*rotation).or_default().merge(&slots);
                    }
                }
                _ => {
                    if let Some(content) = bundle.content() {
                        taken
                            .states
                            .entry(state.clone())
                            .or_insert_with(|| Zeroizing::new(*content));
                    }
                }
            }
        }
    }
}

/// Trial decryption for removal wraps (keys.md, "Trial decryption"): each
/// rotation this device holds `Sealed`, lacking its key, has its own
/// deliveries tried once for a removal wrap naming this device. Rotations
/// in the past of an event this device opened are skipped: a device
/// admitted "from now on" cannot open the rotations before its admission,
/// and none of them removes it. Returns the body keys found, each matched
/// against its event's commitment.
fn take_removal_wraps(
    space: &Space<'_>,
    log: &Log,
    parts: &VisibleParts,
    me: &Me,
    held: &BTreeMap<EventId, RotationSecrets>,
    bodies: &BTreeMap<EventId, Vec<Secret>>,
    tried: &mut BTreeSet<EventId>,
) -> Vec<(EventId, Secret)> {
    let canonical = log.canonical();
    let candidates: Vec<(EventId, Arc<VisiblePart>)> = canonical
        .iter()
        .filter(|id| {
            !tried.contains(id)
                && space.opened(**id).is_none()
                && !bodies.contains_key(id)
                && held.get(id).is_none_or(|s| s.content.is_none())
        })
        .filter_map(|id| {
            let visible = parts.of(log.event(*id)?)?;
            visible.rotates().then_some((*id, visible))
        })
        .collect();
    if candidates.is_empty() {
        return Vec::new();
    }
    let space_id = log.id();
    let mut out = Vec::new();
    // Each rotation the device holds sealed, once, whatever later event
    // it opened: what it reads of the rotation does not hang on the order
    // its events came in (keys.md, "Trial decryption").
    for (id, visible) in candidates {
        tried.insert(id);
        let found = visible
            .deliveries
            .iter()
            .filter(|d| matches!(d.key_name, Some(KeyName::SelfRef(_))))
            .find_map(|delivery| {
                frasil_keys::wraps::find_removal_wrap(
                    &delivery.wraps,
                    &space_id.0,
                    delivery.key_name.as_ref()?,
                    delivery.grant_name.as_ref(),
                    &me.device,
                    &me.xwing_seed,
                    &visible.commitment,
                )
            });
        if let Some((_, key)) = found {
            out.push((id, key));
        }
    }
    out
}

/// The key name's state: a self reference names the carrying event's own
/// rotation.
fn state_of(name: &KeyName, carrying: EventId) -> Option<RotationSet> {
    match name {
        KeyName::SelfRef(_) => Some(RotationSet::single(carrying)),
        other => other.as_set().cloned(),
    }
}

/// A rotation's visible keys and its `break`, as far as this device can
/// read them.
fn rotation_facts(
    space: Option<&Space<'_>>,
    log: &Log,
    parts: &VisibleParts,
    rotation: EventId,
) -> Option<(RotationKeys, Option<bool>)> {
    let event = log.event(rotation)?;
    let keys = *parts.of(event)?.rotation()?;
    let is_break = space
        .and_then(|space| space.opened(rotation))
        .map(|o| o.inner.is_break);
    Some((keys, is_break))
}

/// Keys.md, "Taking a key": every delivery that names a state this device
/// lacks is tried, and every link under a state it holds is followed.
fn take_keys(
    space: Option<&Space<'_>>,
    log: &Log,
    parts: &VisibleParts,
    me: &Me,
    held: &BTreeMap<EventId, RotationSecrets>,
    held_states: &BTreeMap<RotationSet, Secret>,
    tried: &mut WrapsTried,
) -> Taken {
    let mut taken = Taken::default();
    let space_id = log.id();
    let content_of = |taken: &Taken, id: &EventId| -> Option<[u8; 32]> {
        held.get(id)
            .and_then(|s| s.content.as_deref().copied())
            .or_else(|| {
                taken
                    .rotations
                    .get(id)
                    .and_then(|s| s.content.as_deref().copied())
            })
    };
    let grant_of = |taken: &Taken, id: &EventId| -> Option<[u8; 32]> {
        held.get(id)
            .and_then(|s| s.grant.as_deref().copied())
            .or_else(|| {
                taken
                    .rotations
                    .get(id)
                    .and_then(|s| s.grant.as_deref().copied())
            })
    };
    let secret = |taken: &Taken, state: &RotationSet, kind: SecretKind| -> Option<Secret> {
        let inputs: Option<Zeroizing<Vec<[u8; 32]>>> = state
            .ids()
            .iter()
            .map(|id| match kind {
                SecretKind::Grant => grant_of(taken, id),
                _ => content_of(taken, id),
            })
            .collect::<Option<Vec<_>>>()
            .map(Zeroizing::new);
        match inputs {
            Some(inputs) => state_secret(kind, &space_id, state, &inputs).ok(),
            None if kind == SecretKind::Content => held_states
                .get(state)
                .or_else(|| taken.states.get(state))
                .cloned(),
            None => None,
        }
    };
    // Whether this device writes in the space as resolved, asked only once
    // a delivery could bring an upload seed it lacks: a member raised from
    // `read` holds the content key already, and receives the upload seed
    // beside it (keys.md, "Checks against the event and its place").
    let mut writes: Option<bool> = None;
    let mut writes_here = || {
        *writes.get_or_insert_with(|| {
            space.is_some_and(|space| {
                space
                    .effective_at(space.valid_roster(), 0, &[])
                    .get(&me.device.0)
                    .is_some_and(|(level, _)| *level >= Level::Write)
            })
        })
    };
    for id in log.canonical() {
        let Some(event) = log.event(id) else {
            continue;
        };
        // Deliveries are visible: a device tries them before it can open
        // anything (keys.md, "Trial decryption").
        let Some(visible_part) = parts.of(event) else {
            continue;
        };
        let opened = space.and_then(|space| space.opened(id));
        let genesis_nonce;
        let log_bytes: &[u8] = if id == space_id {
            genesis_nonce = visible_part.nonce.unwrap_or_default();
            &genesis_nonce
        } else {
            &space_id.0
        };
        // Deliveries.
        for (index, delivery) in visible_part.deliveries.iter().enumerate() {
            let Some(key_name) = &delivery.key_name else {
                continue;
            };
            let Some(state) = state_of(key_name, id) else {
                continue;
            };
            let grant_state = delivery.grant_name.as_ref().and_then(|n| state_of(n, id));
            let lacks_content = secret(&taken, &state, SecretKind::Content).is_none();
            let lacks_grant = grant_state
                .as_ref()
                .is_some_and(|g| secret(&taken, g, SecretKind::Grant).is_none());
            // Trial decryption only where the named rotations are events of
            // the log this device holds.
            let in_log = state.ids().iter().all(|r| log.contains(*r))
                && grant_state
                    .as_ref()
                    .is_none_or(|g| g.ids().iter().all(|r| log.contains(*r)));
            // A slot it lacks of a single rotation whose content key it
            // holds: the upload seed (keys.md, "Taking a key").
            let lacks_upload = || match state.ids() {
                [rotation] => {
                    held.get(rotation).is_none_or(|s| s.upload.is_none())
                        && taken
                            .rotations
                            .get(rotation)
                            .is_none_or(|s| s.upload.is_none())
                }
                _ => false,
            };
            if !in_log || !(lacks_content || lacks_grant || (lacks_upload() && writes_here())) {
                continue;
            }
            let Some((_, bundle)) = me.find_wrap(
                &delivery.wraps,
                log_bytes,
                Some(key_name),
                delivery.grant_name.as_ref(),
                (id, index),
                tried,
            ) else {
                continue;
            };
            match state.ids() {
                [rotation] => {
                    let Some((keys, is_break)) = rotation_facts(space, log, parts, *rotation)
                    else {
                        continue;
                    };
                    let slots = take_rotation(&bundle, &keys, is_break);
                    let entry = taken.rotations.entry(*rotation).or_default();
                    entry.merge(&slots);
                }
                _ => {
                    if let Some(content) = bundle.content() {
                        taken
                            .states
                            .entry(state.clone())
                            .or_insert_with(|| Zeroizing::new(*content));
                    }
                }
            }
            // A grant state of one rotation named apart from the content
            // state: its grant seed, checked against its commitment.
            if let (Some(grant_state), Some(seed)) = (&grant_state, bundle.grant())
                && grant_state != &state
                && let [rotation] = grant_state.ids()
                && let Some((keys, is_break)) = rotation_facts(space, log, parts, *rotation)
                && grant_matches(seed, &keys, is_break)
            {
                taken.rotations.entry(*rotation).or_default().grant = Some(Zeroizing::new(*seed));
            }
        }
        // Links are sealed: followed once the event opens. While the space
        // does not resolve, a rotation whose own key this device holds is
        // opened here: a device reached only by a rotation made after the
        // genesis's state, such as a person's device a cascade reaches,
        // follows its link back, without which it never opens the genesis
        // (keys.md, "Links"). Each state a link reaches is checked against
        // its rotation's commitment, as below.
        let unresolved;
        let inner = match opened {
            Some(opened) => &opened.inner,
            None if space.is_none() => {
                let Some(keys) = visible_part.rotation() else {
                    continue;
                };
                let Some(content) = content_of(&taken, &id) else {
                    continue;
                };
                if read_credential(&content).public != keys.read {
                    continue;
                }
                let key =
                    frasil_keys::derive::body_key(&content, log_bytes, event.author(), event.seq());
                let Ok(inner) = visible_part.open(&key, log_bytes, event.author(), event.seq())
                else {
                    continue;
                };
                unresolved = inner;
                &unresolved
            }
            None => continue,
        };
        for link in &inner.links {
            let Some(under) = state_of(&link.under, id) else {
                continue;
            };
            let reaches = &link.reaches;
            let kind = match link.kind {
                LinkKind::Content => SecretKind::Content,
                LinkKind::Grant => SecretKind::Grant,
            };
            if secret(&taken, reaches, kind).is_some() {
                continue;
            }
            let Some(under_secret) = secret(&taken, &under, kind) else {
                continue;
            };
            let Ok(reached) = link.open_read(log_bytes, &under_secret) else {
                continue;
            };
            match (reaches.ids(), kind) {
                ([rotation], SecretKind::Content) => {
                    if let Some((keys, _)) = rotation_facts(space, log, parts, *rotation)
                        && read_credential(&reached).public == keys.read
                    {
                        taken.rotations.entry(*rotation).or_default().content = Some(reached);
                    }
                }
                ([rotation], SecretKind::Grant) => {
                    if let Some((keys, is_break)) = rotation_facts(space, log, parts, *rotation)
                        && grant_matches(&reached, &keys, is_break)
                    {
                        taken.rotations.entry(*rotation).or_default().grant = Some(reached);
                    }
                }
                (_, SecretKind::Content) => {
                    taken.states.entry(reaches.clone()).or_insert(reached);
                }
                _ => {}
            }
        }
    }
    // Keep only what is new.
    taken.rotations.retain(|id, secrets| {
        let mine = held.get(id);
        let new_content = secrets.content.is_some() && mine.is_none_or(|m| m.content.is_none());
        let new_upload = secrets.upload.is_some() && mine.is_none_or(|m| m.upload.is_none());
        let new_grant = secrets.grant.is_some() && mine.is_none_or(|m| m.grant.is_none());
        new_content || new_upload || new_grant
    });
    taken
        .states
        .retain(|state, _| !held_states.contains_key(state));
    taken
}

/// Whether a pending space event delivers the key of its own rotation, and
/// no other state, in a wrap this device's own key opens, with a content key
/// that matches the rotation's commitment (units.md, 3.15 Partial replicas,
/// "Keeping what it placed"): what [`take_keys`] would take from it once
/// the event is placed, whatever it holds by then, as the trial and the
/// check read only the event and this device's key.
fn delivers_own_key(log: &Log, parts: &VisibleParts, me: &Me, id: EventId) -> bool {
    let Some(event) = log.pending_event(id) else {
        return false;
    };
    let Some(visible_part) = parts.of(event) else {
        return false;
    };
    let Some(keys) = visible_part.rotation() else {
        return false;
    };
    let own = RotationSet::single(id);
    visible_part.deliveries.iter().any(|delivery| {
        let Some(key_name) = &delivery.key_name else {
            return false;
        };
        if state_of(key_name, id).as_ref() != Some(&own)
            || delivery
                .grant_name
                .as_ref()
                .and_then(|name| state_of(name, id))
                .is_some_and(|grant| grant != own)
        {
            return false;
        }
        find_own_wrap(
            &delivery.wraps,
            &log.id().0,
            Some(key_name),
            delivery.grant_name.as_ref(),
            &me.device,
            &me.xwing_seed,
        )
        .is_some_and(|(_, bundle)| take_rotation(&bundle, keys, None).content.is_some())
    })
}

/// Whether a grant seed matches a rotation's commitment, with its `break`
/// when this device can read it, and otherwise under either value: the
/// commitment binds the grant key whatever the `break`.
fn grant_matches(seed: &[u8; 32], keys: &RotationKeys, is_break: Option<bool>) -> bool {
    let key = GrantKey::derive(seed);
    match is_break {
        Some(is_break) => key.commitment(is_break) == keys.grant_commitment,
        None => {
            key.commitment(false) == keys.grant_commitment
                || key.commitment(true) == keys.grant_commitment
        }
    }
}

/// A single rotation's bundle, slot by slot (keys.md, "Taking a key").
fn take_rotation(
    bundle: &frasil_keys::bundle::Bundle,
    keys: &RotationKeys,
    is_break: Option<bool>,
) -> RotationSecrets {
    let slots = take_slots(bundle, keys, is_break.unwrap_or(false));
    let mut secrets = RotationSecrets {
        content: slots.content,
        upload: slots.upload,
        grant: slots.grant,
    };
    if secrets.grant.is_none()
        && is_break.is_none()
        && let Some(seed) = bundle.grant()
        && grant_matches(seed, keys, None)
    {
        secrets.grant = Some(Zeroizing::new(*seed));
    }
    // An upload seed is only ever taken beside its content key.
    if secrets.content.is_none() {
        secrets.upload = None;
    }
    secrets
}

#[cfg(all(test, debug_assertions, feature = "adapter-loro"))]
mod cache_tests;

#[cfg(all(test, debug_assertions, feature = "adapter-loro"))]
mod roster_cache_tests;

#[cfg(all(test, debug_assertions, feature = "adapter-loro"))]
mod checkpoint_cache_tests;

#[cfg(all(test, feature = "adapter-loro"))]
mod forget_content_tests;

#[cfg(all(test, feature = "adapter-loro"))]
mod list_places_tests;

#[cfg(all(test, feature = "adapter-loro"))]
mod withhold_tests;

#[cfg(all(test, feature = "adapter-loro"))]
mod key_ring_tests;

#[cfg(test)]
mod base_tests;

#[cfg(test)]
mod kept_envelopes_tests;

#[cfg(test)]
mod stub_listing_tests;

#[cfg(all(test, feature = "adapter-loro"))]
mod validity_seed_tests;

#[cfg(test)]
mod held_ack_tests;

#[cfg(all(test, feature = "adapter-loro"))]
mod snapshot_stream_tests;

#[cfg(all(test, feature = "adapter-loro"))]
mod second_checkpoint_tests;

#[cfg(test)]
thread_local! {
    /// Lets a test plan the deliveries of a view rooted at a checkpoint
    /// without the states before it, as a replica that does not deliver
    /// them does, to see what a member it admitted is later given.
    pub(crate) static LEAVES_OUT_STATES_BEFORE_CHECKPOINT: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
    /// Lets a test read the units of the past of the last checkpoint in
    /// effect in the view with no checkpoint, to compare what else that
    /// reading derives with the judged view's.
    pub(crate) static READS_PAST_IN_WHOLE_VIEW: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(all(test, feature = "adapter-loro"))]
mod forget_one_walk_tests;

#[cfg(test)]
thread_local! {
    /// Lets a test have [`Replica::forget_past`] ask the log, for each
    /// event, whether it orders that event before the checkpoint, to
    /// compare what it forgets with what it forgets from one walk.
    pub(crate) static FORGETS_ASKING_EACH_EVENT: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// How many events [`ordered_before_one_by_one`] was asked of.
    pub(crate) static ASKED_ONE_BY_ONE: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Whether the log orders `id` before `c`, asked of the log for that one
/// event: a walk of the log per event, the answer the one walk of
/// [`Replica::forget_past`] must give for every event.
#[cfg(test)]
fn ordered_before_one_by_one(log: &Log, id: EventId, c: EventId) -> bool {
    ASKED_ONE_BY_ONE.with(|asked| asked.set(asked.get() + 1));
    log.precedes(id, c)
}

#[cfg(test)]
mod mark_tests;

/// Adds the snapshot units among `units` that are stable in the merged
/// view, so that a candidate settles by stability at the refresh that hands
/// it over (units.md, "Settling").
fn stable_snapshot_units(space: &Space<'_>, units: &[OpenedUnit], stable: &mut BTreeSet<EventId>) {
    for unit in units {
        if unit.snapshot.is_some() && !stable.contains(&unit.id) && space.stable(&[unit.id]) {
            stable.insert(unit.id);
        }
    }
}

#[cfg(test)]
mod following_state_tests;

/// Notes in `index` the cuts an event declares while its verdict is void,
/// and takes its notes back once it is valid ([`Replica::refresh`],
/// events.md, 3.11 Cuts): what a fast refresh reads to tell that a unit it
/// adds is named in the cuts of a void event.
fn note_void_cuts(
    index: &mut BTreeMap<EventId, BTreeSet<EventId>>,
    event: Option<&Event>,
    status: &Status,
) {
    let Some(event) = event else {
        return;
    };
    for cut in event.cuts() {
        if status.is_valid() {
            if let Some(declaring) = index.get_mut(cut) {
                declaring.remove(&event.id());
                if declaring.is_empty() {
                    index.remove(cut);
                }
            }
        } else {
            index.entry(*cut).or_default().insert(event.id());
        }
    }
}

/// Whether a base stub and the unit it names differ in author, `seq` or
/// kind, or the stub carries a cut the unit does not declare: a stub that
/// contradicts its base (units.md, 3.9 Placing against stubs, "A base"). A
/// stub carries the cuts its unit hands down, which the replica cannot
/// read without the unit's past, so a declared cut the stub leaves out
/// contradicts nothing. A unit's height is not compared: the replica holds
/// no past below the base to compute it from.
fn stub_differs(stub: &UnitStub, event: &Event) -> bool {
    stub.author != *event.author()
        || stub.seq != event.seq()
        || stub.kind != event.kind()
        || !(stub.cuts.is_empty() || stub.cuts.as_slice() == event.cuts())
}
