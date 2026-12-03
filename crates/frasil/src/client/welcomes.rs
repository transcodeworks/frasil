//! Welcomes held for the application (admission.md, 3.10 Welcomes, "A
//! welcome held for the application"): the spaces a device opened with
//! [`WelcomePolicy::HoldUnrequested`](crate::WelcomePolicy::HoldUnrequested)
//! holds rather than keeps, and the application's answers.

use super::{ChangeId, Device, MemberId, PersonId, Space, SpaceId};
use crate::error::Result;
use crate::holding::HeldFacts;
use frasil_space::{HistoryMode, Level, Via};
use std::time::Duration;

/// A space a welcome brought that the device holds for the application:
/// its checks passed, and the device neither lists it nor syncs it until
/// the application [accepts](Device::accept_welcome) or
/// [ignores](Device::ignore_welcome) it. Every fact here is one the device
/// verified, by the space's roster and descriptor, but for `label` and
/// `via`, which the granter wrote and nothing checks.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HeldWelcome {
    /// The space.
    pub space: SpaceId,
    /// The grant by which the space's roster reaches this device: the most
    /// senior grant in force of this device, or else of its person.
    pub grant: ChangeId,
    /// The device that signed that grant.
    pub granter: Option<MemberId>,
    /// The person whose device list vouches for the granter, among the
    /// lists this device holds.
    pub granter_person: Option<PersonId>,
    /// Whether the grant is of this device's person, rather than of this
    /// device.
    pub through_person: bool,
    /// The level at which the space reaches this device.
    pub level: Level,
    /// The grant's history mode: whether this device reads what was
    /// written before it.
    pub history: HistoryMode,
    /// The name the grant gave this device or its person, if any: shown,
    /// never checked.
    pub label: Option<String>,
    /// How the granter says it learned this device's keys: shown, never
    /// checked.
    pub via: Via,
    /// The kind of space the application made it, from its descriptor
    /// ([`Space::kind`]).
    pub kind: Option<String>,
    /// Whether the space's descriptor marks it unhosted
    /// ([`Space::is_unhosted`]).
    pub unhosted: bool,
    /// How long the device has held it, on its timeline.
    pub held_for: Duration,
    /// Whether the space was on the forgotten list when the device held it:
    /// this device forgot or ignored it before, and a new grant brought it.
    pub forgotten_before: bool,
}

impl HeldWelcome {
    pub(crate) fn of(facts: HeldFacts) -> Self {
        Self {
            space: SpaceId::of(facts.space),
            grant: ChangeId::from_bytes(facts.grant.0),
            granter: facts.granter.map(MemberId::device),
            granter_person: facts.granter_person.map(MemberId::from_bytes),
            through_person: facts.through_person,
            level: facts.level,
            history: facts.history,
            label: facts.label,
            via: facts.via,
            kind: facts.kind,
            unhosted: facts.unhosted,
            held_for: Duration::from_secs(facts.held_for),
            forgotten_before: facts.was_forgotten,
        }
    }
}

impl Device {
    /// The spaces this device holds for the application, the one held
    /// longest ago first. A device opened with
    /// [`WelcomePolicy::HoldUnrequested`](crate::WelcomePolicy::HoldUnrequested)
    /// holds the space of a welcome nobody asked for once its checks pass:
    /// one collected from its device mailbox at a peer, or handed over a
    /// member connection, unless the application
    /// [expects](Self::expect_space) it, or the grant that reaches the
    /// device was signed by a device of its own person. A held space is
    /// kept at rest and survives a restart, whatever policy the device
    /// opens with next; it is in no list of spaces, signs nothing,
    /// acknowledges nothing, and is shown to no peer: once the member
    /// connection that handed its welcome over offered what it had, the
    /// device learns nothing more of it, its removal included, until it
    /// is accepted. A held space the roster the device holds no longer
    /// shows reaching the device or its person is forgotten, as a welcome
    /// whose checks failed. At most [`MAX_HELD`](crate::MAX_HELD) are
    /// held, checks under way that may end held counted with them: past
    /// it, a welcome the device would hold waits where it is, in the
    /// mailbox or at the device that signed it, and comes again once an
    /// answer frees a slot.
    pub async fn held_welcomes(&self) -> Vec<HeldWelcome> {
        self.engine()
            .held_spaces()
            .await
            .into_iter()
            .map(HeldWelcome::of)
            .collect()
    }

    /// Accepts a space held for the application: it becomes one of this
    /// device's, as if its welcome's checks had just passed, listed,
    /// synced and shown to peers by the rules of any space. It needs no
    /// connection, no peer and nothing more of the device that granted
    /// it. An [`Event::SpaceWelcomed`](super::Event::SpaceWelcomed)
    /// follows.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`](crate::Error::UnknownSpace) when the space
    /// is not held; the store's.
    pub async fn accept_welcome(&self, space: SpaceId) -> Result<Space> {
        self.engine().accept_held(&space.event()).await?;
        self.present(space.event());
        self.space(space).await
    }

    /// Ignores a space held for the application: the device forgets it as
    /// [`Space::forget`] does, onto the forgotten list
    /// ([`Device::forgotten_spaces`]). Nothing is sent, so the device that
    /// granted it learns nothing. A welcome resting on the same grant then
    /// costs no fetch; a new grant's welcome is checked, and held, again.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`](crate::Error::UnknownSpace) when the space
    /// is not held; the store's.
    pub async fn ignore_welcome(&self, space: SpaceId) -> Result<()> {
        self.engine().ignore_held(&space.event()).await
    }

    /// Notes that the application expects `space`, as after it asked for
    /// access to it: its welcome is kept rather than held. The expectation
    /// is kept at rest until a welcome keeps the space, a route of the
    /// device's own (an exchange, an invite link, a space file) follows
    /// it, or 30 days pass on the device's timeline since the application
    /// last named it; at most 4,096 are kept, the oldest out first. Naming
    /// a space the device keeps already expects nothing; naming one it
    /// holds accepts it at once; naming any other takes it off the
    /// forgotten list. Returns whether it was held.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn expect_space(&self, space: SpaceId) -> Result<bool> {
        let held = self.engine().expect_space(&space.event()).await?;
        if held {
            self.present(space.event());
        }
        Ok(held)
    }
}
