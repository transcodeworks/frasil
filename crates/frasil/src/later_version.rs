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

use crate::device::State;
use crate::replica::Replica;
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::Level;
use frasil_units::features::{self, Feature, Needs, ReadUnit};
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
    ]
    .into_iter()
    .filter_map(|(built, feature)| built.then_some(feature))
    .collect()
}

/// What a replica's statements and judgement say: whether the space needs a
/// later version than a build of `implemented`, now or soon.
pub(crate) fn update_of(replica: &Replica, implemented: &[Feature]) -> Update {
    let now = replica.needs_later_version();
    let statements = replica.feature_statements();
    let needs = match replica.log() {
        Some(log) => Needs::of_read(statements.iter().filter_map(|(id, statement)| {
            let event = log.event(*id)?;
            // A unit the replica keeps, whatever its verdict.
            replica.status(id)?;
            if !crate::key_sets::kept(replica, event) {
                return None;
            }
            let device = statement.device;
            Some(ReadUnit {
                device,
                seq: statement.seq,
                needs: &statement.needs,
                administers: replica.level_of(&device) == Some(Level::Administer),
                forked: replica.forked(&device),
            })
        })),
        None => Needs::default(),
    };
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
}

impl LaterVersions {
    pub(crate) fn new(news: broadcast::Sender<LaterNews>) -> Self {
        Self {
            spaces: BTreeMap::new(),
            generation: 0,
            news,
            implemented: implemented(),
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

    /// Counts `feature` as implemented, as a build that has it would.
    #[cfg(test)]
    pub(crate) fn implement(&mut self, feature: Feature) {
        if !self.implemented.contains(&feature) {
            self.implemented.push(feature);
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
