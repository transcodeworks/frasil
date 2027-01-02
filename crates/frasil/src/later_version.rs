//! Whether each space needs a later version than this build, now or soon,
//! kept as the device judges them.
//!
//! **Now**: the space uses a hook this build lacks (roster.md, "The space
//! descriptor", 2.8 The checkpoint record, step 3, and 3.16), and the
//! device signs nothing more there. **Soon**: an administrator's feature
//! statement names a feature this build lacks (units.md, 3.11 "Feature
//! statements"); it only informs, and nothing is refused, held, delayed or
//! reordered because of it.
//!
//! Each replica is looked at again wherever it is judged (at load and at
//! each settle) or dropped, and each change is sent to the event holders,
//! so that one is told whatever brought the change: new events, a
//! checkpoint's record object arriving after its checkpoint, a statement,
//! a member's level, or a judgement made again.
//!
//! The device states the features it implements in each space where it
//! writes (units.md, 3.11 "Feature statements"): in a `frasil:features`
//! unit that goes in the commit of its next unit there and just before it,
//! when the latest statement of its own that the replica holds does not
//! state them; it repeats the needs that statement names. It looks for
//! that statement in the units it holds, placed or pending, so a statement
//! no longer held, as one collected under a `frasil:system` snapshot, is
//! written again with the next unit.

use crate::device::{Engine, State};
use crate::error::{Error, Result};
use crate::replica::{ReadStatement, Replica};
use frasil_crypto::device::DeviceId;
use frasil_crypto::schemes::Scheme;
use frasil_events::EventId;
use frasil_space::Level;
use frasil_units::features::{self, Feature, FeatureStatement, Needs, ReadUnit};
use frasil_units::types;
use std::collections::BTreeMap;
use tokio::sync::broadcast;

/// How soon a space needs a later version of Frasil than this build.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UpdateNeed {
    /// Nothing this build lacks is used or announced.
    #[default]
    None,
    /// An administrator announced that the space is going to need a
    /// feature this build lacks. Reading and writing go on as before.
    Soon,
    /// The space uses something this build lacks: the device reads what it
    /// judged before, and each write there fails with
    /// [`Error::NeedsLaterVersion`](crate::Error::NeedsLaterVersion).
    Now,
}

impl UpdateNeed {
    /// Its name in the bindings: `"none"`, `"soon"` or `"now"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Soon => "soon",
            Self::Now => "now",
        }
    }
}

/// Whether a space needs a later version of Frasil than this build, and
/// why (units.md, 3.11 "Feature statements"; roster.md, 3.16).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct UpdateState {
    /// How soon.
    pub need: UpdateNeed,
    /// The feature numbers (overview.md, 5.6) that administrators announced
    /// and this build lacks, ascending. Empty with
    /// [`UpdateNeed::Now`] when nothing was announced.
    pub missing: Vec<u16>,
    /// The administrators' devices whose statements name a missing
    /// feature, ascending.
    pub asked_by: Vec<crate::MemberId>,
}

/// The features a device of a space states it implements (units.md, 3.11
/// "Feature statements").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DeviceFeatures {
    /// The device.
    pub device: crate::MemberId,
    /// Its level in this device's view of the space.
    pub level: Level,
    /// The feature numbers (overview.md, 5.6) its latest statement says it
    /// implements, ascending; `None` when this device holds no statement
    /// of it, or its latest one says nothing of them. A device states
    /// nothing until it writes a unit in the space, and a build that writes
    /// no statements never does.
    pub stated: Option<Vec<u16>>,
    /// The feature numbers the space is going to need, by its
    /// administrators' statements, that `stated` leaves out, ascending:
    /// every one of them when `stated` is `None`, since such a device is not
    /// known to implement any feature. Empty when the space announces no
    /// need, or the device states all of it. A device with any is one that
    /// has not confirmed it is ready.
    pub missing: Vec<u16>,
}

/// What the device tracks of one space: [`UpdateState`] in the engine's
/// terms.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Update {
    /// How soon.
    pub(crate) need: UpdateNeed,
    /// The features announced that this build lacks.
    pub(crate) missing: Vec<Feature>,
    /// The administrators that announced them.
    pub(crate) asked_by: Vec<DeviceId>,
}

impl Update {
    /// The state an application reads.
    pub(crate) fn public(&self) -> UpdateState {
        UpdateState {
            need: self.need,
            missing: self.missing.clone(),
            asked_by: self
                .asked_by
                .iter()
                .map(|device| crate::MemberId::from_bytes(device.0))
                .collect(),
        }
    }

    /// Whether the space needs a later version now.
    pub(crate) fn now(&self) -> bool {
        self.need == UpdateNeed::Now
    }
}

/// The features this build implements, of those numbered (overview.md,
/// 5.6).
fn implemented() -> Vec<Feature> {
    [
        (cfg!(feature = "ext-invite-links"), features::INVITE_LINKS),
        (
            cfg!(feature = "ext-restricted-spaces"),
            features::RESTRICTED_SPACES,
        ),
        (
            cfg!(feature = "ext-unhosted-spaces"),
            features::UNHOSTED_SPACES,
        ),
        (true, features::ADMINISTRATOR_SLOTS),
    ]
    .into_iter()
    .filter_map(|(built, feature)| built.then_some(feature))
    .collect()
}

/// The statements a replica reads (units.md, 3.11 "Feature statements"):
/// of units it keeps, whatever their verdict, whose content reads.
fn read_statements(replica: &Replica) -> Vec<ReadStatement> {
    let Some(log) = replica.log() else {
        return Vec::new();
    };
    replica
        .feature_statements()
        .into_iter()
        .filter_map(|(id, statement)| {
            let event = log.event(id)?;
            // A unit the replica keeps, whatever its verdict.
            replica.status(&id)?;
            crate::key_sets::kept(replica, event).then_some(statement)
        })
        .collect()
}

/// What the space is going to need by `statements`, as the replica reads
/// them (units.md, 3.11 "Feature statements"): of each device that did not
/// fork, its latest statement's needs, while it holds `administer` in the
/// replica's view.
fn needs_of(replica: &Replica, statements: &[ReadStatement]) -> Needs<DeviceId> {
    Needs::of_read(statements.iter().map(|statement| {
        let device = statement.device;
        ReadUnit {
            device,
            seq: statement.seq,
            needs: &statement.needs,
            administers: replica.level_of(&device) == Some(Level::Administer),
            forked: replica.forked(&device),
        }
    }))
}

/// What a replica's statements and judgement say: whether the space needs a
/// later version than a build of `implemented`, now or soon.
pub(crate) fn update_of(replica: &Replica, implemented: &[Feature]) -> Update {
    let now = replica.needs_later_version();
    let needs = needs_of(replica, &read_statements(replica));
    let (missing, asked_by) = needs.lacking(implemented);
    let need = if now {
        UpdateNeed::Now
    } else if missing.is_empty() {
        UpdateNeed::None
    } else {
        UpdateNeed::Soon
    };
    Update {
        need,
        missing,
        asked_by: asked_by.into_iter().collect(),
    }
}

/// Of each device that did not fork, key 1 of the latest of `statements`,
/// by `seq`.
fn latest_has(
    replica: &Replica,
    statements: Vec<ReadStatement>,
) -> BTreeMap<DeviceId, Option<Vec<Feature>>> {
    let mut latest: BTreeMap<DeviceId, ReadStatement> = BTreeMap::new();
    for statement in statements {
        if replica.forked(&statement.device) {
            continue;
        }
        if latest
            .get(&statement.device)
            .is_some_and(|held| held.seq >= statement.seq)
        {
            continue;
        }
        latest.insert(statement.device, statement);
    }
    latest
        .into_iter()
        .map(|(device, statement)| (device, statement.has))
        .collect()
}

/// The features each device that reaches the space states it implements,
/// by the statements the replica reads, by device, with those the space is
/// going to need that it does not state.
pub(crate) fn device_features_of(replica: &Replica) -> Vec<DeviceFeatures> {
    let statements = read_statements(replica);
    let needs = needs_of(replica, &statements);
    let stated = latest_has(replica, statements);
    let mut devices = replica.devices();
    devices.sort_unstable_by_key(|(device, _)| *device);
    devices
        .into_iter()
        .map(|(device, level)| {
            let stated = stated.get(&device).cloned().flatten();
            let (missing, _) = needs.lacking(stated.as_deref().unwrap_or_default());
            DeviceFeatures {
                device: crate::MemberId::from_bytes(device.0),
                level,
                stated,
                missing,
            }
        })
        .collect()
}

/// Whether `me` owes a statement of `implemented` in the space: the latest
/// statement of its own whose unit the replica holds, of any verdict or
/// pending on a parent, does not state exactly those features. When it
/// owes one, the needs that latest statement names, which the new
/// statement repeats: a device's statement of what it implements
/// withdraws no need.
fn statement_due(
    replica: &Replica,
    me: &DeviceId,
    implemented: &[Feature],
) -> Option<Vec<Feature>> {
    let own = replica
        .feature_statements()
        .into_iter()
        .map(|(_, statement)| statement)
        .filter(|statement| statement.device == *me)
        .chain(replica.pending_feature_statements(me))
        .max_by_key(|statement| statement.seq);
    match own {
        Some(statement) if statement.has.as_deref() == Some(implemented) => None,
        Some(statement) => Some(statement.needs),
        None => Some(Vec::new()),
    }
}

/// A unit that carries this device's feature statement, signed to go in the
/// commit of its next unit in a space and just before it.
pub(crate) struct FeaturesUnit {
    /// The unit, signed.
    pub(crate) signed: Vec<u8>,
    /// Its ID.
    pub(crate) id: EventId,
}

impl Engine {
    /// The unit that carries this device's feature statement, signed to go
    /// just before its next unit in `space`, in the same commit (units.md,
    /// 3.11 "Feature statements"), if one is due: unless the latest
    /// statement of its own that the replica holds states the features
    /// this build implements. It names the needs that statement names, and
    /// no other. The unit takes `seq`, `prev`, `parents` and
    /// `cuts` as the next unit would, and `stream_prev` in the system
    /// stream; that unit follows it.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`]; the platform's, for the nonce.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn features_unit(
        &self,
        state: &State,
        space: &EventId,
        key_reference: &[u8],
        key: &frasil_keys::derive::Secret,
        seq: u64,
        prev: Option<EventId>,
        parents: &[EventId],
        cuts: &[EventId],
        stream_prev: Option<EventId>,
    ) -> Result<Option<FeaturesUnit>> {
        let replica = state.replicas.get(space).ok_or(Error::UnknownSpace)?;
        let Some(system) = replica.system_stream() else {
            return Ok(None);
        };
        let me = self.device_id();
        let implemented = state.later.implemented();
        if !state.later.writes {
            return Ok(None);
        }
        let Some(needs) = statement_due(replica, &me, implemented) else {
            return Ok(None);
        };
        let statement = FeatureStatement {
            has: Some(implemented.to_vec()),
            needs,
        };
        let mut inner = frasil_units::Inner::new(types::FEATURES, statement.encode());
        inner.refs = Self::unit_refs(state, space, &me);
        let draft = frasil_units::unit::Draft {
            log: *space,
            seq,
            prev,
            parents: parents.to_vec(),
            scheme: Scheme::Ed25519,
            stream: system,
            key_reference: key_reference.to_vec(),
            stream_prev,
            objects: Vec::new(),
            compacts: None,
            supersedes: Vec::new(),
        };
        let signed = draft
            .write_with_cuts(
                self.signer(),
                key,
                &inner.encode(),
                &self.platform().nonce::<24>()?,
                cuts,
            )
            .signed;
        let id = frasil_events::decode(&signed).map_err(Error::class)?.id();
        Ok(Some(FeaturesUnit { signed, id }))
    }
}

/// A change of whether a space needs a later version, now or soon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaterNews {
    /// The space.
    pub(crate) space: EventId,
    /// What it needs now.
    pub(crate) update: Update,
    /// Whether the device still holds the space: one it no longer holds
    /// is reported no more.
    pub(crate) held: bool,
    /// The change's number: each change gets the next.
    pub(crate) generation: u64,
}

/// What the spaces of the device need of a later version, those that need
/// anything, with the number of the last change, which every change sends.
#[derive(Debug)]
pub(crate) struct LaterVersions {
    spaces: BTreeMap<EventId, Update>,
    generation: u64,
    news: broadcast::Sender<LaterNews>,
    /// The features this build implements.
    implemented: Vec<Feature>,
    /// Whether the device writes its feature statements: always, but in
    /// tests of what a device that writes none does.
    writes: bool,
}

impl LaterVersions {
    pub(crate) fn new(news: broadcast::Sender<LaterNews>) -> Self {
        Self {
            spaces: BTreeMap::new(),
            generation: 0,
            news,
            implemented: implemented(),
            writes: true,
        }
    }

    /// Notes what `space` needs now, `held` or no longer held, and sends
    /// the change if it is one.
    fn note(&mut self, space: EventId, update: Update, held: bool) {
        let changed = if update == Update::default() {
            self.spaces.remove(&space).is_some()
        } else {
            self.spaces.insert(space, update.clone()).as_ref() != Some(&update)
        };
        if changed {
            self.generation += 1;
            let _ = self.news.send(LaterNews {
                space,
                update,
                held,
                generation: self.generation,
            });
        }
    }

    /// What `space` needs, as last judged.
    pub(crate) fn of(&self, space: &EventId) -> Update {
        self.spaces.get(space).cloned().unwrap_or_default()
    }

    /// The spaces that need anything, and the number of the last change
    /// they reflect.
    pub(crate) fn now(&self) -> (BTreeMap<EventId, Update>, u64) {
        (self.spaces.clone(), self.generation)
    }

    /// The features this build implements.
    pub(crate) fn implemented(&self) -> &[Feature] {
        &self.implemented
    }

    /// Makes the device write its feature statements or not: for tests of
    /// what a device that writes none does.
    #[cfg(test)]
    pub(crate) fn write_statements(&mut self, writes: bool) {
        self.writes = writes;
    }

    /// Counts `feature` as implemented, as a build that has it would.
    #[cfg(test)]
    pub(crate) fn implement(&mut self, feature: Feature) {
        if !self.implemented.contains(&feature) {
            self.implemented.push(feature);
            self.implemented.sort_unstable();
        }
    }
}

impl State {
    /// Looks again at what `space` needs of a later version, as its replica
    /// is judged now, or not held.
    pub(crate) fn note_later_version(&mut self, space: &EventId) {
        let replica = self.replicas.get(space);
        let update = replica
            .map(|replica| update_of(replica, self.later.implemented()))
            .unwrap_or_default();
        self.later.note(*space, update, replica.is_some());
    }
}
