//! A welcome this device receives with no exchange that named its
//! approver: from its device mailbox at a peer, or over a member
//! connection (admission.md, 3.10 Welcomes, "Taking a welcome"). Both
//! routes take a welcome by the same rules here: which welcomes the device
//! follows at all, the checks by its own resolution of the space, and what
//! it does with the space once they ran or the event did not arrive: keep
//! it, forget it, or forget it again as a space on its forgotten list
//! ("The forgotten list").

use crate::device::Engine;
use crate::error::{Error, Result};
use frasil_admission::welcome::Welcome;
use frasil_base::errors::Class;
use frasil_events::EventId;
use frasil_space::{MemberRef, Status};
use std::time::Duration;

/// How long a device waits for a welcome's event to arrive once it follows
/// the welcome's space, before it forgets the space (admission.md, 3.10
/// Welcomes, "Taking a welcome").
pub(crate) const WELCOME_DEADLINE: Duration = Duration::from_secs(60);

/// The route a welcome came by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    /// The device's own device mailbox at a peer.
    Mailbox,
    /// A member connection, from the welcome's approver.
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    Member,
}

/// What became of a welcome once its checks ran, or its event did not
/// arrive in time.
#[derive(Debug, Clone)]
pub(crate) enum Outcome {
    /// The checks passed: the device keeps the space, and takes it off the
    /// forgotten list if it was there.
    Kept,
    /// The checks passed, but the space is on the forgotten list and the
    /// welcome rests on the grants it was forgotten under: the device
    /// forgets it again, and remembers the welcome's event.
    Forgotten,
    /// The checks failed, and the roster does not reach the device, or
    /// the space is on the forgotten list: it forgets the space.
    Failed(Error),
    /// The checks failed, but the space's roster reaches the device all
    /// the same, or the space is being restored after the device's
    /// erasure: the space stays as it is.
    Stays(Error),
}

impl Outcome {
    /// Whether the device forgets the space for this outcome.
    pub(crate) fn forgets(&self) -> bool {
        matches!(self, Self::Forgotten | Self::Failed(_))
    }
}

impl Engine {
    /// Of the welcomes this device received with no exchange that named
    /// their approver: how many opened over member connections from their
    /// approver, how many it followed to check by either route, the most it
    /// checked at once over member connections, and how many it is
    /// checking over them now. For tests.
    #[doc(hidden)]
    pub fn welcome_counts_now(&self) -> (u64, u64, usize, usize) {
        use std::sync::atomic::Ordering::Relaxed;
        let counts = self.welcome_counts();
        (
            counts.received.load(Relaxed),
            counts.followed.load(Relaxed),
            counts.peak.load(Relaxed),
            counts.checking.load(Relaxed),
        )
    }

    /// Whether to follow a welcome's space to check it, and if so whether
    /// the space is being restored after this device's erasure. Not for a
    /// space the device follows already, unless it is being restored. Over
    /// a member connection, not for a space it dropped for its erasure at
    /// all; from its mailbox, only for one whose erasure asked for a
    /// welcome. Neither for a space whose welcomes it ignores since its
    /// erasure ended, nor for a welcome its forgotten list knows to rest on
    /// the grants it forgot the space under, which costs no fetch
    /// (admission.md, 3.10 Welcomes, "Taking a welcome" and "The forgotten
    /// list").
    pub(crate) async fn may_take_welcome(&self, welcome: &Welcome, route: Route) -> Option<bool> {
        let space = EventId(welcome.space);
        let restoring = self.erasing().await.contains(&space);
        if self.read(&space, |_| ()).await.is_ok() && !restoring {
            return None;
        }
        let (ignored, residue) = {
            let state = self.lock().await;
            (
                state.ignored_erasure_welcomes.contains(&space),
                state.erasing.contains_key(&space),
            )
        };
        if ignored {
            return None;
        }
        match route {
            Route::Member if residue => return None,
            Route::Mailbox if restoring && !self.erasure_awaiting_welcome(&space).await => {
                return None;
            }
            _ => {}
        }
        if self.forgotten_knows(&space, &welcome.event).await {
            return None;
        }
        Some(restoring)
    }

    /// Follows a welcome's space to check it ([`Self::begin_received`]),
    /// counted. Returns the space.
    ///
    /// # Errors
    ///
    /// As [`Self::begin_received`].
    pub(crate) async fn follow_to_check(&self, welcome: &Welcome) -> Result<EventId> {
        let space = self.begin_received(welcome).await?;
        self.welcome_counts()
            .followed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(space)
    }

    /// admission.md, 3.10 Welcomes, "Taking a welcome": checks 1 to 4, in
    /// order, by this device's own resolution of the space. `Pending` until
    /// the event has arrived and resolved.
    ///
    /// # Errors
    ///
    /// The failed check's class; `Pending` or `Sealed` while the event has
    /// not arrived or resolved.
    pub(crate) async fn check_welcome(&self, welcome: &Welcome) -> Result<()> {
        let me = self.device_id();
        let person = self.person().await;
        self.read(&EventId(welcome.space), |replica| {
            let event = replica
                .event(welcome.event)
                .ok_or(Error::Class("Pending"))?;
            if event.kind() != frasil_events::kind::SPACE || event.is_genesis() {
                return Err(Error::Class("Malformed"));
            }
            match replica.status(&welcome.event) {
                Some(Status::Valid(_)) => {}
                Some(Status::Void { class, .. }) => return Err(Error::Class(class.name())),
                None => return Err(Error::Class("Pending")),
            }
            if *event.author() != welcome.approver
                || !replica.authored_as_administrator(&welcome.event)
            {
                return Err(Error::Class("WrongApprover"));
            }
            // A valid event's signature verified in full.
            let verified = replica
                .verified_event(&welcome.event)
                .ok_or(Error::Class("Pending"))?;
            let visible =
                frasil_keys::body::VisiblePart::read(verified.body(), event.author(), event.seq())
                    .map_err(Error::class)?;
            let holds = visible.deliveries.iter().any(|delivery| {
                delivery
                    .key_name
                    .as_ref()
                    .is_some_and(|name| name.encode() == welcome.key_name)
                    && delivery
                        .grant_name
                        .as_ref()
                        .map(|name| name.encode())
                        .unwrap_or_default()
                        == welcome.grant_name
                    && delivery.wraps.contains(&welcome.wrap)
            });
            if !holds {
                return Err(Error::Class("Malformed"));
            }
            let direct = replica.roster().state(&MemberRef::device(me)).is_some();
            let through_person =
                person.is_some_and(|p| replica.roster().state(&MemberRef::person(p)).is_some());
            if !(direct || through_person) || replica.level_of(&me).is_none() {
                return Err(Error::Class("WrongMember"));
            }
            Ok(())
        })
        .await?
    }

    /// Whether this device holds `space`'s log and its roster reaches the
    /// device.
    async fn welcome_admitted(&self, space: &EventId) -> bool {
        let me = self.device_id();
        self.read(space, |replica| {
            replica.log().is_some() && replica.level_of(&me).is_some()
        })
        .await
        .unwrap_or(false)
    }

    /// What becomes of a welcome whose checks gave `result`: `Timeout` for
    /// one whose event did not arrive within [`WELCOME_DEADLINE`]. Changes
    /// nothing; [`Self::settle_welcome`] acts on it.
    pub(crate) async fn welcome_outcome(&self, welcome: &Welcome, result: Result<()>) -> Outcome {
        let space = EventId(welcome.space);
        match result {
            // Forgotten meanwhile, by the application: nothing to keep, and
            // its forgotten list stays as the forget left it.
            Ok(()) if self.read(&space, |_| ()).await.is_err() => {
                Outcome::Stays(Error::UnknownSpace)
            }
            Ok(()) if self.rests_on_forgotten(&space).await => Outcome::Forgotten,
            Ok(()) => Outcome::Kept,
            // A space on the forgotten list comes back only once every check
            // passes: a failed one forgets it whatever its roster says.
            Err(error) if self.lock().await.forgotten.get(&space).is_some() => {
                Outcome::Failed(error)
            }
            Err(error)
                if self.welcome_admitted(&space).await
                    || self.lock().await.erasing.contains_key(&space) =>
            {
                Outcome::Stays(error)
            }
            Err(error) => Outcome::Failed(error),
        }
    }

    /// Acts on a welcome's outcome (admission.md, 3.10 Welcomes, "Taking a
    /// welcome"): a space kept leaves the forgotten list and keeps the
    /// welcome's peer hints; a space that failed is forgotten, which leaves
    /// nothing of it, its state from the wrap and what was stored of it
    /// included; one that rests on the grants it was forgotten under is
    /// forgotten again, and its entry remembers the welcome's event.
    ///
    /// # Errors
    ///
    /// `Forgotten` for a welcome that rests on the grants the space was
    /// forgotten under; the class of the check that failed; `Timeout`.
    pub(crate) async fn settle_welcome(&self, welcome: &Welcome, outcome: Outcome) -> Result<()> {
        let space = EventId(welcome.space);
        match outcome {
            Outcome::Kept => {
                let _ = self.unforget(&space).await;
                let _ = self.keep_peer_hints(&space, &welcome.peers).await;
                Ok(())
            }
            Outcome::Forgotten => {
                let _ = self.forget_space(&space).await;
                let _ = self.remember_forgotten(&space, welcome.event).await;
                Err(Error::Class(
                    frasil_admission::AdmissionClass::Forgotten.name(),
                ))
            }
            Outcome::Failed(error) => {
                let _ = self.forget_space(&space).await;
                Err(error)
            }
            Outcome::Stays(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    //! The forgotten list's judgement, once a welcome's checks passed
    //! (admission.md, 3.10 Welcomes, "The forgotten list").

    use super::Outcome;
    use crate::device::Engine;
    use crate::{Device, Level, Options, Storage};
    use frasil_admission::welcome::Welcome;
    use frasil_events::EventId;
    use frasil_space::{HistoryMode, MemberRef, Via};

    /// A welcome of `space` naming `event`: only its space and event are
    /// read once its checks passed.
    fn welcome(space: EventId, event: EventId, approver: &Engine) -> Welcome {
        Welcome {
            space: space.0,
            event,
            key_name: vec![1],
            grant_name: Vec::new(),
            wrap: Vec::new(),
            approver: approver.device_id(),
            peers: Vec::new(),
            snapshot: None,
        }
    }

    /// `to` follows `space` and takes every event `from` holds of it.
    async fn carry(from: &Engine, to: &Engine, space: EventId) {
        to.follow(space).await;
        to.ingest(space, from.events(&space).await).await.unwrap();
    }

    /// A welcome that names an event the entry does not know, such as a
    /// later key delivery, but rests on the grant the device forgot the
    /// space under, forgets the space again, and the entry remembers its
    /// event, so the same welcome is refused next time with nothing
    /// fetched. A welcome of a new grant, signed after the forget, keeps
    /// the space and deletes the entry.
    #[tokio::test]
    async fn only_a_new_grant_brings_a_forgotten_space_back() {
        let options = || Options::new().never_restored();
        let granter = Device::open_with(Storage::Memory, &[21; 32], options())
            .await
            .unwrap();
        let member = Device::open_with(Storage::Memory, &[22; 32], options())
            .await
            .unwrap();
        let (engine, theirs) = (granter.engine(), member.engine());
        let id = theirs.device_id();
        let space = engine.create_space().await.unwrap();
        let grant = engine
            .grant_device(
                space,
                theirs.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        carry(engine, theirs, space).await;

        theirs.forget_by_choice(&space).await.unwrap();
        assert_eq!(theirs.forgotten_spaces().await, vec![space]);
        assert!(theirs.forgotten_knows(&space, &grant).await);
        let later = EventId([5; 32]);
        assert!(!theirs.forgotten_knows(&space, &later).await);

        // Followed again on a welcome naming another event: the grant that
        // reaches the device is the one it forgot the space under.
        carry(engine, theirs, space).await;
        let rests = welcome(space, later, engine);
        let outcome = theirs.welcome_outcome(&rests, Ok(())).await;
        assert!(matches!(outcome, Outcome::Forgotten), "{outcome:?}");
        assert!(theirs.settle_welcome(&rests, outcome).await.is_err());
        assert!(
            theirs.read(&space, |_| ()).await.is_err(),
            "forgotten again"
        );
        assert!(theirs.forgotten_knows(&space, &later).await);
        assert_eq!(
            theirs.forgotten_entry(&space).await,
            Some((vec![grant], vec![later]))
        );

        // A welcome that fails its checks brings nothing back, though the
        // roster reaches the device.
        carry(engine, theirs, space).await;
        let forged = welcome(space, EventId([6; 32]), engine);
        let outcome = theirs
            .welcome_outcome(&forged, Err(crate::Error::Class("WrongApprover")))
            .await;
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(theirs.settle_welcome(&forged, outcome).await.is_err());
        assert!(
            theirs.read(&space, |_| ()).await.is_err(),
            "forgotten again"
        );
        assert_eq!(
            theirs.forgotten_entry(&space).await,
            Some((vec![grant], vec![later])),
            "as it was"
        );

        // A new grant, after a removal.
        engine.remove(space, MemberRef::device(id)).await.unwrap();
        let again = engine
            .grant_device(
                space,
                theirs.public_keys().clone(),
                Level::Read,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        assert!(!theirs.forgotten_knows(&space, &again).await);
        carry(engine, theirs, space).await;
        let new = welcome(space, again, engine);
        let outcome = theirs.welcome_outcome(&new, Ok(())).await;
        assert!(matches!(outcome, Outcome::Kept), "{outcome:?}");
        theirs.settle_welcome(&new, outcome).await.unwrap();
        assert!(theirs.read(&space, |_| ()).await.is_ok(), "kept");
        assert!(theirs.forgotten_spaces().await.is_empty());

        for device in [granter, member] {
            device.close().await.unwrap();
        }
    }

    /// A space the device forgets once its roster no longer grants it, as
    /// after a removal or a leave, goes on no list.
    #[tokio::test]
    async fn a_space_the_roster_no_longer_grants_goes_on_no_list() {
        let options = || Options::new().never_restored();
        let granter = Device::open_with(Storage::Memory, &[23; 32], options())
            .await
            .unwrap();
        let member = Device::open_with(Storage::Memory, &[24; 32], options())
            .await
            .unwrap();
        let (engine, theirs) = (granter.engine(), member.engine());
        let space = engine.create_space().await.unwrap();
        engine
            .grant_device(
                space,
                theirs.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        engine
            .remove(space, MemberRef::device(theirs.device_id()))
            .await
            .unwrap();
        carry(engine, theirs, space).await;
        theirs.forget_by_choice(&space).await.unwrap();
        assert!(theirs.forgotten_spaces().await.is_empty());
        for device in [granter, member] {
            device.close().await.unwrap();
        }
    }
}
