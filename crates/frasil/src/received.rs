//! A welcome this device receives with no exchange that named its
//! approver: from its device mailbox at a peer, or over a member
//! connection (admission.md, 3.10 Welcomes, "Taking a welcome"). Both
//! routes take a welcome by the same rules here: which welcomes the device
//! follows at all, the checks by its own resolution of the space, and what
//! it does with the space once they ran or the event did not arrive: keep
//! it, forget it, or forget it again as a space on its forgotten list
//! ("The forgotten list"). A route of the device's own takes a space up
//! here too, in every build ([`Engine::take_up`]); the rest is used only
//! where the device has a transport.
#![cfg_attr(
    not(any(feature = "server", feature = "iroh", feature = "server-socket")),
    allow(dead_code, unused_imports)
)]

use crate::at_rest::Batch;
use crate::device::{Engine, State};
use crate::error::{Error, Result};
use crate::replica::Replica;
use frasil_admission::welcome::Welcome;
use frasil_base::errors::Class;
use frasil_events::EventId;
use frasil_keys::{KeyName, RotationSet};
use frasil_space::{MemberRef, Status};
use frasil_store::tables::{LogKind, LogState};
use frasil_store::{Table, TableValue};
use std::time::Duration;
use zeroize::Zeroizing;

/// How long a device waits, once it follows a welcome's space, for the
/// welcome's event to arrive and resolve while nothing more of the space
/// arrives, before it forgets the space (admission.md, 3.10 Welcomes,
/// "Taking a welcome").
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

/// A space this device follows only to check a welcome: the check that
/// decides it, and whether its log is marked at rest as followed only for
/// it (at-rest.md, "Tables", `state` key 10).
#[derive(Debug, Clone)]
pub(crate) struct Checking {
    /// The check's number: only that check settles the space.
    token: u64,
    /// Whether the log's `state` record names the welcome's event.
    at_rest: bool,
    /// The route the welcome came by: a space checked for a welcome from
    /// the mailbox is presented to peers, to be fetched from them.
    route: Route,
}

impl Checking {
    /// Whether the space is presented to peers: only for a welcome
    /// collected from a mailbox, which is fetched from them.
    pub(crate) fn presented(&self) -> bool {
        self.route == Route::Mailbox
    }
}

/// A welcome taken to be checked: its space, whether that space is being
/// restored after this device's erasure, and the check's number.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Taken {
    /// The welcome's space.
    pub(crate) space: EventId,
    /// Whether the space is being restored after the device's erasure.
    pub(crate) restoring: bool,
    /// The check's number, which [`Engine::settle_received`] takes.
    pub(crate) token: u64,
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

/// A route of the device's own taking a space up ([`Engine::take_up`]):
/// while it lives, no welcome received with no exchange is checked for
/// that space.
#[must_use = "the space is taken up only while this lives"]
#[derive(Debug)]
pub struct TakingUp {
    engine: Engine,
    space: EventId,
}

impl Drop for TakingUp {
    fn drop(&mut self) {
        let mut taking = self
            .engine
            .taking_up()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = taking.get_mut(&self.space) {
            *count -= 1;
            if *count == 0 {
                taking.remove(&self.space);
            }
        }
    }
}

/// The rotation set and content key a welcome's wrap holds.
type Opened = (RotationSet, Zeroizing<[u8; 32]>);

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

    /// Opens a welcome's wrap: the rotation set it names and the content
    /// key it holds.
    ///
    /// # Errors
    ///
    /// `Malformed` for key names that do not read; the wrap's class.
    pub(crate) fn open_wrap(&self, welcome: &Welcome) -> Result<Opened> {
        let whole = |bytes: &[u8]| match KeyName::read(bytes, true) {
            Ok((name, [])) => Ok(name),
            _ => Err(Error::Class("Malformed")),
        };
        let key = whole(&welcome.key_name)?;
        let grant = if welcome.grant_name.is_empty() {
            None
        } else {
            Some(whole(&welcome.grant_name)?)
        };
        let bundle = frasil_keys::wraps::open_bundle_wrap(
            &welcome.wrap,
            &welcome.space,
            Some(&key),
            grant.as_ref(),
            &self.device_id(),
            self.xwing_seed(),
        )
        .map_err(Error::class)?;
        let content = *bundle.content().ok_or(Error::Class("Malformed"))?;
        let set = match key {
            KeyName::Set(set) => set,
            KeyName::SelfRef(_) => RotationSet::single(welcome.event),
        };
        Ok((set, Zeroizing::new(content)))
    }

    /// A route of the device's own, such as an exchange's Result, a
    /// compared code, an invite link, a space file or a batch admission,
    /// takes `space` up (admission.md, 3.10 Welcomes, "Taking a welcome"
    /// and "The forgotten list"): a welcome being checked for it no longer
    /// decides it, and what that check followed goes, so the route starts
    /// afresh; the space leaves the forgotten list; and while the returned
    /// guard lives, no welcome received with no exchange is checked for
    /// it. The route keeps the guard until it follows the space.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn take_up(&self, space: EventId) -> Result<TakingUp> {
        *self
            .taking_up()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(space)
            .or_default() += 1;
        let guard = TakingUp {
            engine: self.clone(),
            space,
        };
        let mut state = self.lock().await;
        if state.checking.contains_key(&space) {
            // A space followed only for a check holds no object of the
            // application's.
            let _ = self.take_held(&mut state, &space);
            self.forget_in(&mut state, &space).await?;
        }
        crate::forgotten::take_off(&mut state, &space).await?;
        Ok(guard)
    }

    /// Whether a welcome may be taken to be checked, by `state`, and if so
    /// whether its space is being restored after this device's erasure.
    /// Not for a space the device follows already, unless it is being
    /// restored, nor one being checked or taken up by a route of the
    /// device's own. Over a member connection, not for a space it dropped
    /// for its erasure at all; from its mailbox, only for one whose
    /// erasure asked for a welcome. Neither for a space whose welcomes it
    /// ignores since its erasure ended, nor for a welcome its forgotten
    /// list knows to rest on the grants it forgot the space under, which
    /// costs no fetch (admission.md, 3.10 Welcomes, "Taking a welcome" and
    /// "The forgotten list").
    fn may_take_in(&self, state: &State, welcome: &Welcome, route: Route) -> Option<bool> {
        let space = EventId(welcome.space);
        let residue = state.erasing.get(&space);
        let restoring = residue.is_some_and(|residue| !residue.refetching);
        if (state.replicas.contains_key(&space) && !restoring)
            || state.checking.contains_key(&space)
            || state.ignored_erasure_welcomes.contains(&space)
            || self
                .taking_up()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(&space)
        {
            return None;
        }
        match route {
            Route::Member if residue.is_some() => return None,
            Route::Mailbox
                if restoring
                    && residue.is_none_or(|residue| residue.welcome_requested.is_none()) =>
            {
                return None;
            }
            _ => {}
        }
        if state
            .forgotten
            .get(&space)
            .is_some_and(|entry| entry.knows(&welcome.event))
        {
            return None;
        }
        Some(restoring)
    }

    /// Takes a welcome to be checked, unless it may not be taken
    /// ([`Self::may_take_in`]), all in one step: follows its space, keeps
    /// the state its wrap holds, which the device presents to peers until
    /// the space's log arrives, and the snapshot it names, which the device
    /// fetches and uses before the space's events, and records the check
    /// that decides the space. The space's `log` record and a `state`
    /// record naming the welcome's event go in one commit (at-rest.md,
    /// "Tables", `state` key 10), unless it is being restored or kept in
    /// memory only. The forgotten list is left as it is: the welcome is
    /// judged against it once checked. `None` when it is not taken.
    ///
    /// # Errors
    ///
    /// The wrap's class; the store's.
    pub(crate) async fn take_received(
        &self,
        welcome: &Welcome,
        route: Route,
    ) -> Result<Option<Taken>> {
        if self
            .may_take_in(&*self.lock().await, welcome, route)
            .is_none()
        {
            return Ok(None);
        }
        let (set, content) = self.open_wrap(welcome)?;
        #[cfg(feature = "partial-replicas")]
        let partial = self.is_partial();
        let space = EventId(welcome.space);
        let mut state = self.lock().await;
        let Some(restoring) = self.may_take_in(&state, welcome, route) else {
            return Ok(None);
        };
        let at_rest = !restoring && !state.vault.is_memory_only(&space.0);
        if at_rest {
            let mut batch = Batch::default();
            state.vault.add_log(&mut batch, &space.0, LogKind::Space)?;
            let kept = crate::device::log_state(&state.vault, &space.0).await?;
            state.vault.put(
                &mut batch,
                &space.0,
                Table::State,
                &[],
                &TableValue::State(LogState {
                    checking: Some(welcome.event.0),
                    ..kept
                }),
            )?;
            state.vault.commit(batch).await?;
        }
        #[cfg_attr(not(feature = "partial-replicas"), allow(unused_variables))]
        let replica = state
            .replicas
            .entry(space)
            .or_insert_with(|| Replica::new(space));
        #[cfg(feature = "partial-replicas")]
        if partial {
            replica.make_partial();
        }
        replica.keep_bootstrap_state(set, content);
        // Admitted "from now on": the snapshot comes first (admission.md,
        // "The newcomer's snapshot").
        if let Some(snapshot) = welcome.snapshot {
            replica.await_snapshot(snapshot);
        }
        state.outboxes.entry(space).or_default();
        let token = state.next_check;
        state.next_check += 1;
        state.checking.insert(
            space,
            Checking {
                token,
                at_rest,
                route,
            },
        );
        drop(state);
        self.welcome_counts()
            .followed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Some(Taken {
            space,
            restoring,
            token,
        }))
    }

    /// Records a check of `space`, which the device follows already, as
    /// [`Self::take_received`] does, with nothing marked at rest. For
    /// tests.
    #[cfg(test)]
    pub(crate) async fn check_followed(&self, space: EventId) -> Taken {
        let mut state = self.lock().await;
        let token = state.next_check;
        state.next_check += 1;
        state.checking.insert(
            space,
            Checking {
                token,
                at_rest: false,
                route: Route::Member,
            },
        );
        Taken {
            space,
            restoring: false,
            token,
        }
    }

    /// Whether the device follows `space` only to check a welcome.
    pub(crate) async fn is_checking(&self, space: &EventId) -> bool {
        self.lock().await.checking.contains_key(space)
    }

    /// How much of a space being checked has arrived: the events its log
    /// places. A check's deadline starts again whenever this grows.
    pub(crate) async fn welcome_progress(&self, space: &EventId) -> usize {
        self.read(space, |replica| replica.log().map_or(0, |log| log.len()))
            .await
            .unwrap_or(0)
    }

    /// admission.md, 3.10 Welcomes, "Taking a welcome": checks 1 to 4, in
    /// order, by this device's own resolution of the space. `Pending` until
    /// the event has arrived and resolved.
    ///
    /// # Errors
    ///
    /// The failed check's class; `Pending` or `Sealed` while the event has
    /// not arrived or resolved.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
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

    /// What becomes of a welcome whose checks gave `result`, by `state`:
    /// `Timeout` for one whose event did not arrive in time. Changes
    /// nothing; [`Self::settle_received`] acts on it.
    fn outcome_in(
        &self,
        state: &State,
        welcome: &Welcome,
        result: Result<()>,
        person: Option<[u8; 32]>,
    ) -> Outcome {
        let space = EventId(welcome.space);
        let me = self.device_id();
        let replica = state.replicas.get(&space);
        let listed = state.forgotten.get(&space);
        match result {
            // Forgotten meanwhile: nothing to keep, and the forgotten list
            // stays as the forget left it.
            Ok(()) if replica.is_none() => Outcome::Stays(Error::UnknownSpace),
            // Every grant that reaches the device now is one the entry
            // names: the admission the device forgot the space under.
            Ok(())
                if listed.is_some_and(|entry| {
                    replica.is_some_and(|replica| {
                        crate::forgotten::grants_reaching(replica, &me, person)
                            .iter()
                            .all(|grant| entry.grants.contains(grant))
                    })
                }) =>
            {
                Outcome::Forgotten
            }
            Ok(()) => Outcome::Kept,
            // A space on the forgotten list comes back only once every check
            // passes: a failed one forgets it whatever its roster says.
            Err(error) if listed.is_some() => Outcome::Failed(error),
            Err(error)
                if replica.is_some_and(|replica| {
                    replica.log().is_some() && replica.level_of(&me).is_some()
                }) || state.erasing.contains_key(&space) =>
            {
                Outcome::Stays(error)
            }
            Err(error) => Outcome::Failed(error),
        }
    }

    /// Settles the check `taken` of a welcome whose checks gave `result`
    /// (admission.md, 3.10 Welcomes, "Taking a welcome"), whatever became
    /// of the connection it came over, in one step with the state locked,
    /// and only while that check still decides the space: not once a
    /// route of the device's own took the space up, or the space was
    /// forgotten meanwhile. A space kept leaves the forgotten list, its
    /// log is no longer marked as followed only for the check, and it
    /// keeps the welcome's peer hints; a space that failed is forgotten,
    /// which leaves nothing of it, its state from the wrap and what was
    /// stored of it included; one that rests on the grants it was
    /// forgotten under is forgotten again, and its entry remembers the
    /// welcome's event. Returns the welcome's result, and whether the
    /// device forgot the space for it.
    ///
    /// # Errors
    ///
    /// In the result: `Forgotten` for a welcome that rests on the grants
    /// the space was forgotten under; the class of the check that failed;
    /// `Timeout`; the store's.
    pub(crate) async fn settle_received(
        &self,
        welcome: &Welcome,
        taken: &Taken,
        result: Result<()>,
    ) -> (Result<()>, bool) {
        let space = taken.space;
        let person = self.person().await;
        let mut state = self.lock().await;
        let Some(checking) = state
            .checking
            .get(&space)
            .filter(|checking| checking.token == taken.token)
            .cloned()
        else {
            return (result, false);
        };
        let outcome = self.outcome_in(&state, welcome, result, person);
        let forgets = outcome.forgets();
        let settled = match outcome {
            Outcome::Kept | Outcome::Stays(_) => {
                state.checking.remove(&space);
                let unmarked = if checking.at_rest {
                    unmark(&mut state, &space).await
                } else {
                    Ok(())
                };
                match outcome {
                    Outcome::Kept => match unmarked {
                        Ok(()) => crate::forgotten::take_off(&mut state, &space)
                            .await
                            .map(|_| ()),
                        Err(error) => Err(error),
                    },
                    Outcome::Stays(error) => Err(error),
                    _ => unreachable!("kept or stays"),
                }
            }
            Outcome::Forgotten | Outcome::Failed(_) => {
                // A space followed only for a check holds no object of the
                // application's.
                let _ = self.take_held(&mut state, &space);
                let forgot = self.forget_in(&mut state, &space).await;
                match (outcome, forgot) {
                    (_, Err(error)) => Err(error),
                    (Outcome::Forgotten, Ok(())) => {
                        match crate::forgotten::remember_in(&mut state, &space, welcome.event).await
                        {
                            Ok(()) => Err(Error::Class(
                                frasil_admission::AdmissionClass::Forgotten.name(),
                            )),
                            Err(error) => Err(error),
                        }
                    }
                    (Outcome::Failed(error), Ok(())) => Err(error),
                    _ => unreachable!("forgotten or failed"),
                }
            }
        };
        drop(state);
        #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
        if settled.is_ok() {
            let _ = self.keep_peer_hints(&space, &welcome.peers).await;
        }
        (settled, forgets)
    }
}

/// Puts a space's `state` record again without key 10: its log is no
/// longer followed only for a check (at-rest.md, "Tables").
async fn unmark(state: &mut State, space: &EventId) -> Result<()> {
    if !state.vault.has_log(&space.0) {
        return Ok(());
    }
    let kept = crate::device::log_state(&state.vault, &space.0).await?;
    let without = LogState {
        checking: None,
        ..kept
    };
    let mut batch = Batch::default();
    if without == LogState::default() {
        state.vault.delete(&mut batch, &space.0, Table::State, &[]);
    } else {
        state.vault.put(
            &mut batch,
            &space.0,
            Table::State,
            &[],
            &TableValue::State(without),
        )?;
    }
    state.vault.commit(batch).await
}

#[cfg(all(
    test,
    any(feature = "server", feature = "iroh", feature = "server-socket")
))]
mod tests {
    //! The forgotten list's judgement, once a welcome's checks passed
    //! (admission.md, 3.10 Welcomes, "The forgotten list").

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
        let taken = theirs.check_followed(space).await;
        let (result, forgot) = theirs.settle_received(&rests, &taken, Ok(())).await;
        assert!(
            matches!(result, Err(crate::Error::Class("Forgotten"))) && forgot,
            "{result:?}"
        );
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
        let taken = theirs.check_followed(space).await;
        let (result, forgot) = theirs
            .settle_received(&forged, &taken, Err(crate::Error::Class("WrongApprover")))
            .await;
        assert!(result.is_err() && forgot, "{result:?}");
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
        let taken = theirs.check_followed(space).await;
        let (result, forgot) = theirs.settle_received(&new, &taken, Ok(())).await;
        result.unwrap();
        assert!(!forgot);
        assert!(!theirs.is_checking(&space).await);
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
