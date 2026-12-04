//! Welcomes held for the application (admission.md, 3.10 Welcomes, "A
//! welcome held for the application"): the spaces a device opened with
//! [`WelcomePolicy::HoldUnrequested`](crate::WelcomePolicy::HoldUnrequested)
//! holds rather than keeps, and the application's answers.

use super::{ChangeId, Device, MemberId, PersonId, Space, SpaceId};
use crate::declines::{DeclineFacts, DeclineState as EngineState};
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

/// How a decline of a held space stands
/// ([`Device::decline_welcome`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DeclineState {
    /// Its leave requests are carried: deposited at the space's peers and
    /// handed over member connections with the devices they are sealed to,
    /// until each is acknowledged or 30 days pass.
    Pending,
    /// For each of its leave requests, a device the request was sealed to
    /// acknowledged it. The device holds no roster of the space to check
    /// that the member was removed: it trusts the devices it sealed to,
    /// which were the space's administering devices when it declined.
    Confirmed,
    /// 30 days passed on the device's timeline with a request
    /// unacknowledged: the device carries them no more.
    Unconfirmed,
}

/// A decline of a held space the device keeps
/// ([`Device::declines`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WelcomeDecline {
    /// The space.
    pub space: SpaceId,
    /// The members the decline's leave requests ask to remove: this
    /// device, its person, or both, as the held space's roster reached
    /// the device.
    pub members: Vec<MemberId>,
    /// How it stands.
    pub state: DeclineState,
    /// How long ago, on the device's timeline, the application declined.
    pub declined_for: Duration,
    /// How long ago it was confirmed or unconfirmed, once it was.
    pub settled_for: Option<Duration>,
}

impl WelcomeDecline {
    fn of(facts: DeclineFacts) -> Self {
        Self {
            space: SpaceId::of(facts.space),
            members: facts
                .members
                .iter()
                .map(|member| MemberId::from_bytes(member.id))
                .collect(),
            state: match facts.state {
                EngineState::Pending => DeclineState::Pending,
                EngineState::Confirmed => DeclineState::Confirmed,
                EngineState::Unconfirmed => DeclineState::Unconfirmed,
            },
            declined_for: Duration::from_secs(facts.declined_for),
            settled_for: facts.settled_for.map(Duration::from_secs),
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
    /// answer frees a slot. A space another device of the person declined
    /// is forgotten here once that device's notice arrives
    /// ([`Event::WelcomeDeclinedElsewhere`](super::Event::WelcomeDeclinedElsewhere)).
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

    /// Declines a space held for the application: the device asks the
    /// space to remove it, and forgets the space as
    /// [`Device::ignore_welcome`] does, onto the forgotten list. From the
    /// held space's roster it signs a leave request for each member by
    /// which the space reaches it, this device and its person, as
    /// [`Space::leave`] does; the requests are ordinary leave requests, and
    /// nothing tells the space that they decline a welcome, but for a
    /// device granted `administer`: [`Space::leave`] refuses such a device,
    /// which leaves by lowering itself, while declining asks for its
    /// removal too, so an administering device that opens that request can
    /// tell it comes from a decline. Only an administering device of at
    /// least its rank can act on it. It needs no connection: in one commit
    /// the device keeps the requests, sealed to up to 64 of the space's
    /// administering devices (those that may remove the members first), a
    /// deposit of each at each peer the welcome named (none for an
    /// unhosted space), and the decline's record. The device's upkeep
    /// deposits them under the sender's rule, collects its device mailbox
    /// at those peers for the answers, and each member connection with a
    /// device they are sealed to hands them over, for up to 30 days.
    ///
    /// What it costs, beside ignoring:
    ///
    /// - A request for the device's person asks for the person's
    ///   removal, which takes the space from the person's other devices,
    ///   those that accepted it included. Once the decline is kept, the
    ///   device also writes a signed decline notice in the person's
    ///   personal space, which only the person's devices read: each other
    ///   device whose roster of the space grants it nothing itself, and
    ///   grants the person only grants the decline names, forgets the
    ///   space as [`Device::ignore_welcome`] does when its personal space
    ///   syncs, and
    ///   [`Event::WelcomeDeclinedElsewhere`](super::Event::WelcomeDeclinedElsewhere)
    ///   tells its application; one that has not seen the space yet lists
    ///   it as forgotten, checking its first welcome before the entry
    ///   counts. No notice is written for a decline of the device member
    ///   alone, when the person's most senior grant is not among those the
    ///   decline names, when the person's list vouches for no other device
    ///   or passkey member, for a space kept in memory only, when the
    ///   device knows neither its person, its personal space nor its wall
    ///   clock, or when its random source fails, and a notice that fails
    ///   to be written is not written later.
    /// - Taking the space up again under the same grant ends a pending
    ///   decline, but a request an administering device already took still
    ///   removes the member it names while the member holds the grants it
    ///   names.
    /// - Unlike ignoring, which sends nothing, the device dials the peers
    ///   the welcome's signer named, for up to 30 days or until the decline
    ///   settles, to deposit its requests and collect its answers: those
    ///   peers learn the device's network address, and by its collection
    ///   its device ID, though it never accepted the space. The upkeep
    ///   does not wait for its collections at those it is not connected
    ///   to: at most 8 run at once for all declines, each ends within 30
    ///   seconds, and a peer that failed, refused or did not answer is
    ///   asked again after a wait that grows from a minute to an hour.
    /// - A device granted `administer` is still an administering device of
    ///   the space to the others until one of at least its rank removes
    ///   it: their leavers seal requests to it, which it drops, and with no
    ///   such device its decline ends unconfirmed.
    ///
    /// [`Device::declines`] lists the decline:
    /// [`Event::WelcomeDeclineConfirmed`](super::Event::WelcomeDeclineConfirmed)
    /// tells once that each request was acknowledged, and
    /// [`Event::WelcomeDeclineUnconfirmed`](super::Event::WelcomeDeclineUnconfirmed)
    /// once that 30 days passed without. Each is told at most once, and can
    /// be missed, by an application that does not listen then or by a
    /// device that stops just after the commit that settled it: the
    /// outcome is kept, and [`Device::declines`] shows it. The device
    /// trusts an acknowledgement from any device it sealed the requests
    /// to: it holds no roster of the space once it forgot it. A new
    /// grant's welcome is held again while the decline goes on, and so is
    /// the same grant's once a settled decline's space is taken off the
    /// forgotten list; declining it again replaces the decline; taking the
    /// space up by any route, accepting it or naming it as expected
    /// included, ends a pending decline.
    ///
    /// A device built with member connections that keeps no deposit,
    /// because the welcome named no peer or the space is unhosted, still
    /// declines: its requests then go only over a member connection with a
    /// device they are sealed to, and with none made in 30 days the
    /// decline ends unconfirmed with nothing sent.
    ///
    /// Once the decline is kept, it stands, and this returns `Ok`: a
    /// deposit that fails to go is tried again by the upkeep, and a space
    /// the store failed to forget is held no more, and what is left of it
    /// is forgotten before the space is taken up again or the decline
    /// settles, at the next upkeep, or as the device next opens.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`](crate::Error::UnknownSpace) when the space
    /// is not held. With the space still held and nothing signed or kept:
    /// [`Error::NotAllowed`](crate::Error::NotAllowed) when the device
    /// holds no administering device's keys to seal to, when the requests
    /// would name no grant or more than 64, and when 64 declines are
    /// pending; in a build without the `iroh` feature, which opens no
    /// member connection, [`Error::Connection`](crate::Error::Connection)
    /// when the welcome named no peer, or the space is unhosted. The
    /// store's, from the commit that keeps the decline.
    pub async fn decline_welcome(&self, space: SpaceId) -> Result<()> {
        let engine = self.engine();
        let space = space.event();
        // A build that opens no connection to a peer keeps no peer to
        // deposit at.
        #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
        let peers = engine.kept_peers(&space).await?.ordered();
        #[cfg(not(any(feature = "server", feature = "iroh", feature = "server-socket")))]
        let peers: Vec<String> = Vec::new();
        let kept = engine.decline_held(space, &peers).await?;
        // The deposits kept, attempted at once at the peers connected now;
        // the device's upkeep attempts the others.
        #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
        {
            let at_rest = kept.at_rest;
            self.drop_unkept(&kept.dropped);
            if !at_rest {
                for (id, record) in &kept.kept {
                    // Kept in memory, which cannot fail.
                    let _ = self.keep_deposit(id, record, false).await;
                }
            }
            let connected: Vec<String> = self
                .peers()
                .iter()
                .filter(|peer| peer.status().connected)
                .map(|peer| crate::links::origin(peer.url()).to_owned())
                .collect();
            for (id, record) in kept.kept {
                if connected.contains(&record.peer) {
                    let _ = self.first_attempt(id, record, at_rest).await;
                }
            }
        }
        #[cfg(not(any(feature = "server", feature = "iroh", feature = "server-socket")))]
        let _ = kept;
        Ok(())
    }

    /// The declines this device keeps, the one declined longest ago first:
    /// each pending one, and each confirmed or unconfirmed in the last 30
    /// days. At most [`MAX_DECLINES`](crate::MAX_DECLINES) are kept: past
    /// it, a new decline takes out the one that settled first, and while
    /// that many are pending the device declines nothing.
    pub async fn declines(&self) -> Vec<WelcomeDecline> {
        self.engine()
            .declines()
            .await
            .into_iter()
            .map(WelcomeDecline::of)
            .collect()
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
