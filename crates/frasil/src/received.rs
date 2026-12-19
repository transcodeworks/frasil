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
use frasil_store::tables::LogKind;
use std::time::Duration;
use zeroize::Zeroizing;

/// How long a device waits, once it follows a welcome's space, for the
/// welcome's event to arrive and resolve while nothing more of the space
/// arrives, before it forgets the space (admission.md, 3.10 Welcomes,
/// "Taking a welcome"; overview.md, "Every timer",
/// `welcome_check_deadline`).
pub(crate) const WELCOME_DEADLINE: Duration = Duration::from_secs(60);

/// The most a welcome's check lasts on the device's timeline from following
/// its space, whatever arrives meanwhile: ten times [`WELCOME_DEADLINE`]
/// (overview.md, "Every timer", `welcome_check_limit`).
pub(crate) const WELCOME_CHECK_LIMIT: Duration = Duration::from_secs(600);

/// The route a welcome came by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    /// The device's own device mailbox at a peer.
    Mailbox,
    /// A member connection, from the welcome's approver.
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    Member,
}

/// Whether a welcome taken by `route` is fetched from peers while it is
/// checked: one collected from the mailbox, and one handed over a member
/// connection that does not say its space is unhosted (key 10) and names
/// peers (key 8). Any other is fetched over the member connection alone
/// (admission.md, 3.10 Welcomes, "Taking a welcome"; ext-unhosted-spaces.md,
/// "Before the genesis").
pub(crate) fn fetched_from_peers(welcome: &Welcome, route: Route) -> bool {
    match route {
        Route::Mailbox => true,
        Route::Member => !welcome.unhosted && !welcome.peers.is_empty(),
    }
}

/// A space this device follows only to check a welcome: the check that
/// decides it, and whether its log is marked at rest as followed only for
/// it (at-rest.md, "Tables", `log` kind 3).
#[derive(Debug, Clone)]
pub(crate) struct Checking {
    /// The check's number: only that check settles the space.
    token: u64,
    /// Whether the log's `log` record is of kind 3.
    at_rest: bool,
    /// Whether the space is being restored after the device's erasure: its
    /// residue is not the check's to forget.
    pub(crate) restoring: bool,
    /// The route the welcome came by.
    route: Route,
    /// Whether the space is fetched from peers while it is checked, and so
    /// presented to them: for a welcome from the mailbox, and for one
    /// handed over a member connection without key 10 that names peers
    /// (admission.md, 3.10 Welcomes, "Taking a welcome").
    fetched: bool,
    /// For a log along the grant path that the snapshot of a space under
    /// check carried, that space: the log is followed under the same check.
    of: Option<EventId>,
    /// For the welcome's space, the logs along its grant path that its
    /// snapshot carried while the check ran, each followed under it.
    adopted: Vec<EventId>,
    /// Whether the space may end held for the application, as the device
    /// judged when it took the welcome: such a check takes a slot of
    /// [`crate::MAX_HELD`] while it runs (admission.md, 3.10 Welcomes, "A
    /// welcome held for the application").
    may_hold: bool,
}

impl Checking {
    /// Whether the space is presented to peers: only for a welcome
    /// fetched from them ([`fetched_from_peers`]), and not a log its
    /// snapshot carried, which the snapshot holds.
    pub(crate) fn presented(&self) -> bool {
        self.fetched && self.of.is_none()
    }

    /// Whether a space's check is restoring it after the device's erasure.
    pub(crate) fn restoring(&self) -> bool {
        self.restoring
    }

    /// Whether the space may end held for the application, as judged when
    /// the welcome was taken.
    pub(crate) fn may_hold(&self) -> bool {
        self.may_hold
    }

    /// The check's number.
    pub(crate) fn token(&self) -> u64 {
        self.token
    }

    /// Whether this is the entry of a log the snapshot of a space under
    /// the same check carried, rather than that of a welcome's space.
    pub(crate) fn is_carried(&self) -> bool {
        self.of.is_some()
    }

    /// The entry of a log along the grant path that the snapshot of
    /// `space`, under this check, carries: followed under the same check,
    /// marked at rest when `at_rest`.
    pub(crate) fn carried(&self, space: EventId, at_rest: bool) -> Self {
        Self {
            token: self.token,
            at_rest,
            restoring: false,
            route: self.route,
            fetched: self.fetched,
            of: Some(space),
            adopted: Vec::new(),
            may_hold: false,
        }
    }

    /// Whether the log is marked at rest as followed only for the check.
    pub(crate) fn at_rest(&self) -> bool {
        self.at_rest
    }

    /// Notes a log along the grant path that the space's snapshot carried,
    /// followed under this check.
    pub(crate) fn adopt(&mut self, log: EventId) {
        self.adopted.push(log);
    }
}

/// The logs a check of `space` follows besides the space: those its
/// snapshot carried that the same check still holds, by `checking`'s
/// entries.
pub(crate) fn carried_by(
    checking: &std::collections::BTreeMap<EventId, Checking>,
    entry: &Checking,
) -> Vec<EventId> {
    entry
        .adopted
        .iter()
        .copied()
        .filter(|log| {
            checking
                .get(log)
                .is_some_and(|carried| carried.token == entry.token && carried.of.is_some())
        })
        .collect()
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

impl TakingUp {
    /// The route followed the space and succeeded: it leaves the forgotten
    /// list (admission.md, 3.10 Welcomes, "The forgotten list"), a pending
    /// decline of it ends ("A declined welcome"), and the application
    /// expects it no more ("A welcome held for the application"). A route
    /// calls this after its last step that can fail, so that one that fails
    /// leaves the list as it was.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn followed(&self) -> Result<()> {
        let mut state = self.engine.lock().await;
        crate::forgotten::take_off(&mut state, &self.space).await?;
        Engine::expected_in(&mut state, &self.space).await
    }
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

/// The clock of a welcome's check: on the device's timeline, when it
/// followed the space and when more of it last arrived, and how much had.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Waiting {
    began: u64,
    since: u64,
    events: usize,
    bytes: u64,
}

impl Waiting {
    /// Whether the check is out of time at `now`, with `events` placed and
    /// `bytes` of the awaited snapshot held: [`WELCOME_DEADLINE`] since
    /// either last grew, or [`WELCOME_CHECK_LIMIT`] since it began.
    fn passed(&mut self, now: u64, events: usize, bytes: u64) -> bool {
        if events > self.events || bytes > self.bytes {
            self.since = now;
        }
        (self.events, self.bytes) = (events, bytes);
        now.saturating_sub(self.began) >= WELCOME_CHECK_LIMIT.as_secs()
            || now.saturating_sub(self.since) >= WELCOME_DEADLINE.as_secs()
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

    /// The content states that the bundle wraps of `events`, signed space
    /// events of `space` as any device holds them, carry for this device:
    /// whom a delivery wrapped for, read from the wraps alone, whatever this
    /// device's own replica makes of them. A rotation's own delivery names
    /// the single state of its event. For tests.
    #[doc(hidden)]
    pub fn states_wrapped_for_me(
        &self,
        space: &EventId,
        events: &[Vec<u8>],
    ) -> std::collections::BTreeSet<RotationSet> {
        let me = self.device_id();
        let mut out = std::collections::BTreeSet::new();
        for bytes in events {
            let Ok(event) = frasil_events::decode(bytes) else {
                continue;
            };
            let Some(visible) = crate::replica::visible(&event) else {
                continue;
            };
            for delivery in &visible.deliveries {
                let Some(name) = &delivery.key_name else {
                    continue;
                };
                let opens = delivery.wraps.iter().any(|wrap| {
                    frasil_keys::wraps::open_bundle_wrap(
                        wrap,
                        &space.0,
                        Some(name),
                        delivery.grant_name.as_ref(),
                        &me,
                        self.xwing_seed(),
                    )
                    .is_ok()
                });
                if opens {
                    out.insert(match name {
                        KeyName::Set(set) => set.clone(),
                        KeyName::SelfRef(_) => RotationSet::single(event.id()),
                    });
                }
            }
        }
        out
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
    /// afresh, but for the residue of the device's own erasure, which a
    /// check restoring the space used and which stays; and while the
    /// returned guard lives, no welcome received with no exchange is
    /// checked for it. The route keeps the guard until it has followed the
    /// space and passed its last step that can fail, and then calls
    /// [`TakingUp::followed`], which takes the space off the forgotten list.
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
        self.end_check_in(&mut state, &space).await?;
        Ok(guard)
    }

    /// Ends the check that follows `space`, if one does, by `state`: the
    /// check no longer decides it, and what the check followed goes, the
    /// logs its snapshot carried included, but for the residue of the
    /// device's own erasure, which a check restoring the space used and
    /// which stays. A space held for the application is forgotten, the
    /// logs held with it included, so that the route starts afresh; a log
    /// held with such a space is forgotten alone, as a log a check carried
    /// is, and the space stays held.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn end_check_in(&self, state: &mut State, space: &EventId) -> Result<()> {
        // What a decline left of the space at rest goes first: the route
        // starts afresh.
        crate::declines::finish_forgets(state).await?;
        match state
            .checking
            .get(space)
            .map(|checking| (checking.restoring, checking.presented()))
        {
            Some((true, _)) => {
                state.checking.remove(space);
            }
            Some((false, presented)) => {
                // A space followed only for a check holds no object of the
                // application's.
                let _ = self.take_held(state, space);
                self.forget_in(state, space).await?;
                // Presented to peers for the check: what they sync of it
                // starts again with the route's.
                if presented {
                    self.note_retaken(*space);
                }
            }
            // Held for the application: the route starts afresh, as for a
            // space under check. A log held with a held space is forgotten
            // alone, and the space stays held without it.
            None if state.holding.contains(space) => {
                // It holds no object of the application's.
                let _ = self.take_held(state, space);
                self.forget_in(state, space).await?;
            }
            None => {}
        }
        Ok(())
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
    /// "The forgotten list"). Nor for an ID whose log the device keeps
    /// already but as a space being restored: a person's device list, or a
    /// log a claim set aside. A log held with a space held for the
    /// application is no such log: it is forgotten alone as the welcome is
    /// taken. Nor once the device is closed.
    fn may_take_in(
        &self,
        state: &State,
        welcome: &Welcome,
        route: Route,
        now: u64,
    ) -> Option<bool> {
        let space = EventId(welcome.space);
        let residue = state.erasing.get(&space);
        let restoring = residue.is_some_and(|residue| !residue.refetching);
        if self.is_closed() || state.lists.contains_key(&space.0) {
            return None;
        }
        let carried = state.holding.is_carried(&space);
        match state.vault.log_kind(&space.0) {
            None => {}
            Some(LogKind::Space) if restoring => {}
            Some(LogKind::Held) if carried => {}
            Some(_) => return None,
        }
        if (state.replicas.contains_key(&space) && !restoring && !carried)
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
        // One the device would hold with as many held as may be: left
        // where it waits, to come again (admission.md, 3.10 Welcomes, "A
        // welcome held for the application").
        if self.held_full_in(state, &space, &welcome.approver, restoring, now) {
            return None;
        }
        Some(restoring)
    }

    /// Takes a welcome to be checked, unless it may not be taken
    /// ([`Self::may_take_in`]), all in one step: follows its space, keeps
    /// the state its wrap holds, and the snapshot it names. Before it reads
    /// the space's genesis, the device presents that state to peers only
    /// when the welcome is fetched from them ([`fetched_from_peers`]): one
    /// collected from a peer's mailbox, or one handed over a member
    /// connection without key 10 that names peers (key 8), which is fetched
    /// from those peers as well as over that connection. A welcome with key
    /// 10, or one over a member connection that names no peer, waits on the
    /// member connection alone (admission.md, 3.10 Welcomes;
    /// ext-unhosted-spaces.md, "Before the genesis"). The device fetches
    /// the snapshot the welcome names and uses it before the space's
    /// events, and records the check that decides the space. The space's
    /// `log` record goes, of kind 3,
    /// in one commit before anything else of the log (at-rest.md,
    /// "Tables", `log`), unless it is being restored or kept in memory
    /// only. The forgotten list is left as it is: the welcome is
    /// judged against it once checked. In the same step, with the state
    /// locked, the welcome counts as followed, and one taken over a member
    /// connection as being checked, whose check counts it off once over: no
    /// one sees the space followed before it is counted. `None` when it is
    /// not taken.
    ///
    /// # Errors
    ///
    /// The wrap's class; the store's.
    pub(crate) async fn take_received(
        &self,
        welcome: &Welcome,
        route: Route,
    ) -> Result<Option<Taken>> {
        {
            let mut state = self.lock().await;
            let now = self.timeline_now(&mut state);
            if self.may_take_in(&state, welcome, route, now).is_none() {
                return Ok(None);
            }
        }
        let (set, content) = self.open_wrap(welcome)?;
        #[cfg(feature = "partial-replicas")]
        let partial = self.is_partial();
        let space = EventId(welcome.space);
        let mut state = self.lock().await;
        let now = self.timeline_now(&mut state);
        // Every slot counted is one the application is shown.
        self.sweep_held(&mut state, now).await?;
        let Some(restoring) = self.may_take_in(&state, welcome, route, now) else {
            return Ok(None);
        };
        let may_hold = self.may_hold_in(&state, &space, &welcome.approver, restoring, now);
        // A log held with a space held for the application: forgotten
        // alone, and its welcome checked afresh.
        if state.holding.is_carried(&space) {
            let _ = self.take_held(&mut state, &space);
            self.forget_in(&mut state, &space).await?;
        }
        let at_rest = !restoring && !state.vault.is_memory_only(&space.0);
        if at_rest {
            let mut batch = Batch::default();
            state
                .vault
                .add_log(&mut batch, &space.0, LogKind::Checking)?;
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
        // A welcome from the mailbox is fetched from peers, and so is one
        // handed over a member connection without key 10 that names
        // peers; any other shows nothing to a peer before its genesis is
        // read (ext-unhosted-spaces.md, "Before the genesis").
        let fetched = fetched_from_peers(welcome, route);
        replica.note_welcome(welcome.unhosted, fetched);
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
                restoring,
                route,
                fetched,
                of: None,
                adopted: Vec::new(),
                may_hold,
            },
        );
        let counts = self.welcome_counts();
        counts
            .followed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if route == Route::Member {
            let now = counts
                .checking
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            counts
                .peak
                .fetch_max(now, std::sync::atomic::Ordering::Relaxed);
        }
        drop(state);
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
                restoring: false,
                route: Route::Member,
                fetched: false,
                of: None,
                adopted: Vec::new(),
                may_hold: false,
            },
        );
        Taken {
            space,
            restoring: false,
            token,
        }
    }

    /// Whether the device follows `space` only to check a welcome.
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn is_checking(&self, space: &EventId) -> bool {
        self.lock().await.checking.contains_key(space)
    }

    /// Whether the check `taken` still decides its space: the device is
    /// open, and no route of its own took the space up, nor was the space
    /// forgotten, since the check began.
    pub(crate) async fn decides(&self, taken: &Taken) -> bool {
        let state = self.lock().await;
        !self.is_closed()
            && state
                .checking
                .get(&taken.space)
                .is_some_and(|checking| checking.token == taken.token)
    }

    /// How much of a space being checked has arrived: the events its log
    /// places, and the bytes it holds of the snapshot it awaits. A check's
    /// deadline starts again whenever either grows.
    pub(crate) async fn welcome_progress(&self, space: &EventId) -> (usize, u64) {
        self.read(space, |replica| {
            let events = replica.log().map_or(0, |log| log.len());
            let snapshot = replica
                .awaited_snapshot()
                .and_then(|locator| replica.object_bytes_held(locator))
                .map_or(0, |(held, _)| held);
            (events, snapshot)
        })
        .await
        .unwrap_or((0, 0))
    }

    /// Starts the clock of a welcome's check of `space`, which the device
    /// follows now (admission.md, 3.10 Welcomes, "Taking a welcome").
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) async fn begin_waiting(&self, space: &EventId) -> Waiting {
        let now = self.welcome_time().await;
        let (events, bytes) = self.welcome_progress(space).await;
        Waiting {
            began: now,
            since: now,
            events,
            bytes,
        }
    }

    /// Whether a welcome's check of `space`, whose event has not arrived
    /// and resolved, is out of time on the device's timeline:
    /// [`WELCOME_DEADLINE`] passed with nothing more of the space arriving,
    /// or [`WELCOME_CHECK_LIMIT`] since it followed the space, whatever
    /// arrived (admission.md, 3.10 Welcomes, "Taking a welcome").
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) async fn out_of_time(&self, waiting: &mut Waiting, space: &EventId) -> bool {
        let now = self.welcome_time().await;
        let (events, bytes) = self.welcome_progress(space).await;
        waiting.passed(now, events, bytes)
    }

    /// Drops from memory the logs followed only for a check whose logs stay
    /// marked at rest, without touching the store.
    fn drop_unkept(&self, state: &mut State, logs: &[EventId]) {
        for log in logs {
            state.checking.remove(log);
            state.replicas.remove(log);
            state.note_later_version(log);
            state.outboxes.remove(log);
            state.pseudonyms.remove(log);
            self.links().forget_welcomes(log);
        }
    }

    /// admission.md, 3.10 Welcomes, "Taking a welcome": checks 1 to 5, in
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
            // Step 2: key 10 agrees with the genesis (admission.md, "The
            // welcome").
            if replica.mark_disagrees(welcome.unhosted) {
                return Err(Error::Class("MarkMismatch"));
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
            // names: the admission the device forgot the space under. An
            // entry a notice made counts only when the roster grants the
            // device member nothing and the person's grant is the entry's
            // (admission.md, 3.10 Welcomes, "The forgotten list").
            Ok(())
                if listed.is_some_and(|entry| {
                    replica.is_some_and(|replica| {
                        let (device, person) =
                            crate::forgotten::senior_grants(replica, &me, person);
                        entry.listed().rests(device, person)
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
    /// log is no longer marked as followed only for the check, nor are
    /// those its snapshot carried, and it keeps the welcome's peer hints; a
    /// space that stays though its checks failed keeps none of the logs its
    /// snapshot carried, which are forgotten; a space that failed is forgotten,
    /// which leaves nothing of it, its state from the wrap and what was
    /// stored of it included; one that rests on the grants it was
    /// forgotten under is forgotten again, and its entry remembers the
    /// welcome's event. Returns the welcome's result, and whether the
    /// device forgot the space for it. A space it keeps whose log it cannot
    /// put again as kept is not kept: it goes from memory too, as the
    /// device forgets it as it next opens. Once the device is closed, it
    /// settles nothing.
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
        let (result, forgets, _) = self.settle_received_held(welcome, taken, result).await;
        (result, forgets)
    }

    /// [`Self::settle_received`], with what the welcome left of its space:
    /// held for the application, or forgotten as one that would be held
    /// with as many held as may be (admission.md, 3.10 Welcomes, "A welcome
    /// held for the application"). Either ends in the result with the
    /// class `Held`; a store's error in holding the space ends in that
    /// error, and holds nothing.
    pub(crate) async fn settle_received_held(
        &self,
        welcome: &Welcome,
        taken: &Taken,
        result: Result<()>,
    ) -> (Result<()>, bool, crate::WelcomeHold) {
        let space = taken.space;
        let person = self.person().await;
        let mut state = self.lock().await;
        if self.is_closed() {
            return (result, false, crate::WelcomeHold::NotHeld);
        }
        let Some(checking) = state
            .checking
            .get(&space)
            .filter(|checking| checking.token == taken.token)
            .cloned()
        else {
            return (result, false, crate::WelcomeHold::NotHeld);
        };
        let mut outcome = self.outcome_in(&state, welcome, result, person);
        let now = self.timeline_now(&mut state);
        // Kept but nobody asked for it: held for the application, unless
        // as many are held as may be, when it goes as one that failed, and
        // its welcomes are not taken until a held space is answered
        // (admission.md, 3.10 Welcomes, "A welcome held for the
        // application").
        let holds = matches!(outcome, Outcome::Kept)
            && self.holds_in(&state, &space, checking.restoring, now);
        let mut hold = crate::WelcomeHold::NotHeld;
        if holds {
            // Every slot counted is one the application is shown.
            if let Err(error) = self.sweep_held(&mut state, now).await {
                outcome = Outcome::Failed(error);
            } else if state.holding.count() >= crate::holding::MAX_HELD {
                outcome =
                    Outcome::Failed(Error::Class(frasil_admission::AdmissionClass::Held.name()));
                state.holding.refuse_full(space);
                hold = crate::WelcomeHold::Full;
            }
        }
        let holds = holds && matches!(outcome, Outcome::Kept);
        let mut forgets = outcome.forgets();
        let mut news = None;
        let settled = match outcome {
            Outcome::Kept if holds => {
                let carried = carried_by(&state.checking, &checking);
                let mut logs = vec![space];
                logs.extend(carried.iter().copied());
                // Held: no longer presented to peers, nor carried by the
                // connection that handed the welcome over.
                forgets = true;
                match self.hold_in(&mut state, space, &carried).await {
                    Ok(()) => {
                        for log in &logs {
                            state.checking.remove(log);
                        }
                        news = Some(crate::device::WelcomeNews::Held(space));
                        hold = crate::WelcomeHold::Held;
                        Err(Error::Class(frasil_admission::AdmissionClass::Held.name()))
                    }
                    // Still marked as under check at rest: what memory
                    // holds of them goes too, as the device forgets them
                    // as it next opens.
                    Err(error) => {
                        let _ = self.take_held(&mut state, &space);
                        self.drop_unkept(&mut state, &logs);
                        Err(error)
                    }
                }
            }
            Outcome::Kept | Outcome::Stays(_) => {
                // The space, and the logs its snapshot carried, which stay
                // with it only when its checks passed: a space that stays
                // though they failed vouches for nothing the welcome
                // brought, so those logs are forgotten.
                let carried = carried_by(&state.checking, &checking);
                let mut logs = vec![space];
                if matches!(outcome, Outcome::Kept) {
                    logs.extend(carried);
                } else {
                    for log in &carried {
                        // Still marked at rest if this fails: forgotten as
                        // the device next opens.
                        if self.forget_in(&mut state, log).await.is_err() {
                            self.drop_unkept(&mut state, &[*log]);
                        }
                    }
                }
                let unmarked = unmark(&mut state, &logs).await;
                match (outcome, unmarked) {
                    // Still marked at rest: what memory holds of them goes
                    // too, so that the device does not hold a space it
                    // forgets as it next opens.
                    (_, Err(error)) => {
                        let _ = self.take_held(&mut state, &space);
                        self.drop_unkept(&mut state, &logs);
                        forgets = true;
                        Err(error)
                    }
                    (Outcome::Kept, Ok(())) => {
                        for log in &logs {
                            state.checking.remove(log);
                        }
                        news = Some(crate::device::WelcomeNews::Kept(space));
                        match crate::forgotten::take_off(&mut state, &space).await {
                            Ok(_) => Self::expected_in(&mut state, &space).await,
                            Err(error) => Err(error),
                        }
                    }
                    (Outcome::Stays(error), Ok(())) => {
                        for log in &logs {
                            state.checking.remove(log);
                        }
                        Err(error)
                    }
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
        // A held space keeps the welcome's peer hints for when it is
        // accepted.
        #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
        if settled.is_ok() || matches!(news, Some(crate::device::WelcomeNews::Held(_))) {
            let _ = self.keep_peer_hints(&space, &welcome.peers).await;
        }
        if let Some(news) = news {
            self.welcome_news(news);
        }
        (settled, forgets, hold)
    }
}

/// Puts the `log` record of each of `logs` marked as followed only for a
/// check again as kind 1, a space, with the same log key, in one commit:
/// they are no longer followed only for it (at-rest.md, "Tables", `log`).
async fn unmark(state: &mut State, logs: &[EventId]) -> Result<()> {
    let marked: Vec<&EventId> = logs
        .iter()
        .filter(|log| state.vault.log_kind(&log.0) == Some(LogKind::Checking))
        .collect();
    if marked.is_empty() {
        return Ok(());
    }
    let mut batch = Batch::default();
    for log in &marked {
        state
            .vault
            .set_log_kind(&mut batch, &log.0, LogKind::Space)?;
    }
    state.vault.commit(batch).await?;
    for log in marked {
        state.vault.kept_log_kind(&log.0, LogKind::Space);
    }
    Ok(())
}

/// A welcome for `space` sealed to `to` with a wrap of its own making,
/// naming `approver`: what any device that knows `to`'s public keys can
/// make for any ID. For tests.
#[cfg(test)]
pub(crate) fn forged(to: &Engine, space: [u8; 32], approver: &Engine) -> Welcome {
    let event = EventId([8; 32]);
    let key = KeyName::Set(RotationSet::single(event));
    let bundle = frasil_keys::bundle::Bundle::new(Some([4; 32]), None, None).unwrap();
    let wrap = frasil_keys::wraps::seal_bundle_wrap_to(
        &space,
        Some(&key),
        None,
        to.public_keys(),
        &bundle,
        &[7; 64],
    )
    .unwrap();
    Welcome {
        space,
        event,
        key_name: key.encode(),
        grant_name: Vec::new(),
        wrap,
        approver: approver.device_id(),
        peers: Vec::new(),
        snapshot: None,
        unhosted: false,
    }
}

#[cfg(all(
    test,
    any(feature = "server", feature = "iroh", feature = "server-socket")
))]
mod tests {
    //! The forgotten list's judgement, once a welcome's checks passed
    //! (admission.md, 3.10 Welcomes, "The forgotten list").

    use super::{Route, Waiting, forged};
    use crate::device::Engine;
    use crate::{Device, Level, Options, Storage};
    use frasil_admission::welcome::Welcome;
    use frasil_events::EventId;
    use frasil_keys::RotationSet;
    use frasil_space::{HistoryMode, MemberRef, Via};
    use frasil_store::tables::LogKind;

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
            unhosted: false,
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

    async fn open(key: u8) -> Device {
        Device::open_with(Storage::Memory, &[key; 32], Options::new().never_restored())
            .await
            .unwrap()
    }

    /// A welcome that names a person's ID as its space names the device's
    /// own device-list log: neither route takes it, and nothing forgets that
    /// log as a space, a check that settles for it included (at-rest.md,
    /// "Tables", `log`).
    #[tokio::test]
    async fn a_welcome_naming_a_device_list_takes_and_forgets_nothing() {
        let device = open(41).await;
        let other = open(42).await;
        let engine = device.engine();
        let person = engine.make_person(&[3; 32]).await.unwrap().person;
        let kind = async || engine.lock().await.vault.log_kind(&person);
        assert_eq!(kind().await, Some(LogKind::DeviceList));
        let welcome = forged(engine, person, other.engine());
        for route in [Route::Mailbox, Route::Member] {
            assert!(
                engine
                    .take_received(&welcome, route)
                    .await
                    .unwrap()
                    .is_none(),
                "{route:?}"
            );
        }
        assert!(!engine.is_checking(&EventId(person)).await);
        // A check of that ID settles as one that failed: the list stays.
        let taken = engine.check_followed(EventId(person)).await;
        let (result, _) = engine
            .settle_received(&welcome, &taken, Err(crate::Error::Timeout))
            .await;
        assert!(result.is_err());
        assert!(engine.forget_space(&EventId(person)).await.is_err());
        assert_eq!(kind().await, Some(LogKind::DeviceList));
        assert!(!engine.list_events(&person).await.is_empty());
        for device in [device, other] {
            device.close().await.unwrap();
        }
    }

    /// A welcome that names a person's ID as its space, taken before the
    /// device keeps that person's list: once the list arrives, the check
    /// ends and its log goes before the list's log is added, so the check's
    /// outcome forgets nothing of the list (at-rest.md, "Tables", `log`).
    #[tokio::test]
    async fn a_list_that_arrives_during_a_check_of_its_id_ends_the_check() {
        let device = open(67).await;
        let other = open(68).await;
        let engine = device.engine();
        let person = other.engine().make_person(&[3; 32]).await.unwrap().person;
        let kind = async || engine.lock().await.vault.log_kind(&person);
        let welcome = forged(engine, person, other.engine());
        let taken = engine
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .expect("no list for that ID yet");
        assert_eq!(kind().await, Some(LogKind::Checking));
        let events = other.engine().list_events(&person).await;
        {
            let mut state = engine.lock().await;
            engine.keep_lists(&mut state, events.clone()).await.unwrap();
        }
        assert!(!engine.decides(&taken).await, "the check ended");
        assert_eq!(kind().await, Some(LogKind::DeviceList));
        let (result, forgot) = engine
            .settle_received(&welcome, &taken, Err(crate::Error::Timeout))
            .await;
        assert!(result.is_err() && !forgot);
        assert_eq!(kind().await, Some(LogKind::DeviceList));
        assert_eq!(engine.list_events(&person).await, events);
        assert!(engine.read(&EventId(person), |_| ()).await.is_err());
        for device in [device, other] {
            device.close().await.unwrap();
        }
    }

    /// The logs along the grant path that a snapshot carries while its
    /// space is under check are followed under that check: of kind 3 at
    /// rest and listed nowhere, forgotten with the space when the check
    /// fails, and kept with it when the check passes (admission.md, 3.10
    /// Welcomes, "Taking a welcome").
    #[tokio::test]
    async fn the_logs_a_snapshot_carries_during_a_check_go_or_stay_with_its_space() {
        let granter = open(70).await;
        let failing = open(71).await;
        let keeping = open(72).await;
        let engine = granter.engine();
        let team = engine.create_space().await.unwrap();
        let project = engine.create_space().await.unwrap();
        engine
            .grant_space(project, team, Level::Write)
            .await
            .unwrap();
        let admitting = engine
            .grant_device(
                project,
                keeping.engine().public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .unwrap();
        let snapshot = engine.newcomer_snapshot(&project, admitting).await.unwrap();
        for (device, keeps) in [(&failing, false), (&keeping, true)] {
            let theirs = device.engine();
            let kind = async |log: EventId| theirs.lock().await.vault.log_kind(&log.0);
            let welcome = forged(theirs, project.0, engine);
            let taken = theirs
                .take_received(&welcome, Route::Member)
                .await
                .unwrap()
                .unwrap();
            theirs
                .adopt_snapshot(project, &snapshot.signed, snapshot.parts())
                .await
                .unwrap();
            assert!(theirs.read(&team, |_| ()).await.is_ok(), "carried");
            assert!(theirs.is_checking(&team).await);
            assert_eq!(kind(team).await, Some(LogKind::Checking));
            assert!(!theirs.spaces().await.contains(&team));
            assert!(!theirs.presentable_spaces().await.contains(&team));
            let result = if keeps {
                Ok(())
            } else {
                Err(crate::Error::Class("WrongApprover"))
            };
            let (result, forgot) = theirs.settle_received(&welcome, &taken, result).await;
            if keeps {
                result.unwrap();
                assert!(!forgot);
                for space in [project, team] {
                    assert!(!theirs.is_checking(&space).await);
                    assert_eq!(kind(space).await, Some(LogKind::Space));
                    assert!(theirs.spaces().await.contains(&space));
                }
            } else {
                assert!(result.is_err() && forgot, "{result:?}");
                for space in [project, team] {
                    assert!(!theirs.is_checking(&space).await);
                    assert_eq!(kind(space).await, None);
                    assert!(theirs.read(&space, |_| ()).await.is_err());
                }
            }
        }
        for device in [granter, failing, keeping] {
            device.close().await.unwrap();
        }
    }

    /// A space `project` that `granter` makes, granted in a space `team`,
    /// so that its snapshot carries `team`'s log, and that snapshot, for
    /// `newcomer`, which `project` grants directly.
    async fn carrying(granter: &Engine, newcomer: &Engine) -> (EventId, EventId, Vec<u8>) {
        let team = granter.create_space().await.unwrap();
        let project = granter.create_space().await.unwrap();
        granter
            .grant_space(project, team, Level::Write)
            .await
            .unwrap();
        let admitting = granter
            .grant_device(
                project,
                newcomer.public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .unwrap();
        let snapshot = granter
            .newcomer_snapshot(&project, admitting)
            .await
            .unwrap();
        (project, team, snapshot.signed)
    }

    /// A forged welcome that names a person's ID as its space, with a
    /// snapshot for that ID carrying the person's list and logs of the
    /// forger's choosing: the list ends the check, and none of the logs is
    /// followed, under a check or as a space.
    #[tokio::test]
    async fn a_list_that_ends_a_check_leaves_the_logs_its_snapshot_carries() {
        let device = open(77).await;
        let forger = open(78).await;
        let other = open(79).await;
        let engine = device.engine();
        let person = other.engine().make_person(&[3; 32]).await.unwrap().person;
        let (project, team, signed) = carrying(forger.engine(), engine).await;
        let welcome = forged(engine, person, forger.engine());
        let taken = engine
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .unwrap();
        let lists = other.engine().list_events(&person).await;
        let adopted =
            crate::snapshots::Adopted::carried_as(EventId(person), project, &signed, lists);
        {
            let mut state = engine.lock().await;
            engine.adopt_granted(&mut state, adopted).await.unwrap();
        }
        assert!(!engine.decides(&taken).await, "the list ended the check");
        assert!(engine.read(&team, |_| ()).await.is_err(), "not followed");
        assert_eq!(engine.lock().await.vault.log_kind(&team.0), None);
        assert!(!engine.spaces().await.contains(&team));
        for device in [device, forger, other] {
            device.close().await.unwrap();
        }
    }

    /// A welcome whose checks fail for a space that stays, as its roster
    /// grants the device all the same: the space stays, and the logs its
    /// snapshot carried under the check are forgotten (admission.md, 3.10
    /// Welcomes, "Taking a welcome").
    #[tokio::test]
    async fn a_space_that_stays_after_a_failed_check_keeps_none_of_what_it_carried() {
        let granter = open(80).await;
        let device = open(81).await;
        let (engine, theirs) = (granter.engine(), device.engine());
        let (project, team, signed) = carrying(engine, theirs).await;
        let welcome = forged(theirs, project.0, engine);
        let taken = theirs
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .unwrap();
        theirs
            .adopt_snapshot(project, &signed, Vec::new())
            .await
            .unwrap();
        theirs
            .ingest(project, engine.events(&project).await)
            .await
            .unwrap();
        assert!(theirs.is_checking(&team).await, "carried");
        let (result, forgot) = theirs
            .settle_received(&welcome, &taken, Err(crate::Error::Class("WrongApprover")))
            .await;
        assert!(result.is_err() && !forgot, "stays: {result:?}");
        let kind = async |log: EventId| theirs.lock().await.vault.log_kind(&log.0);
        assert_eq!(kind(project).await, Some(LogKind::Space));
        assert!(theirs.spaces().await.contains(&project));
        assert!(!theirs.is_checking(&team).await);
        assert_eq!(kind(team).await, None);
        assert!(theirs.read(&team, |_| ()).await.is_err());
        assert!(!theirs.spaces().await.contains(&team));
        for device in [granter, device] {
            device.close().await.unwrap();
        }
    }

    /// A log a route of the device's own is taking up is not followed under
    /// the check of a space whose snapshot carries it: the route follows
    /// it, and the check's failure forgets nothing of it.
    #[tokio::test]
    async fn a_carried_log_a_route_is_taking_up_is_the_routes() {
        let granter = open(82).await;
        let device = open(83).await;
        let (engine, theirs) = (granter.engine(), device.engine());
        let (project, team, signed) = carrying(engine, theirs).await;
        let taking = theirs.take_up(team).await.unwrap();
        let welcome = forged(theirs, project.0, engine);
        let taken = theirs
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .unwrap();
        theirs
            .adopt_snapshot(project, &signed, Vec::new())
            .await
            .unwrap();
        assert!(!theirs.is_checking(&team).await);
        assert!(
            theirs.read(&team, |_| ()).await.is_err(),
            "left to the route"
        );
        theirs.follow(team).await;
        taking.followed().await.unwrap();
        let (result, forgot) = theirs
            .settle_received(&welcome, &taken, Err(crate::Error::Class("WrongApprover")))
            .await;
        assert!(result.is_err() && forgot);
        assert!(theirs.read(&project, |_| ()).await.is_err());
        assert!(theirs.read(&team, |_| ()).await.is_ok(), "the route's");
        assert!(theirs.spaces().await.contains(&team));
        for device in [granter, device] {
            device.close().await.unwrap();
        }
    }

    /// A snapshot of a log that another snapshot carried under a check
    /// follows none of the logs it carries: they would hang on no check
    /// that settles them.
    #[tokio::test]
    async fn a_snapshot_of_a_carried_log_follows_nothing_it_carries() {
        let granter = open(84).await;
        let device = open(85).await;
        let (engine, theirs) = (granter.engine(), device.engine());
        let (project, team, signed) = carrying(engine, theirs).await;
        let (other, beyond, other_signed) = carrying(engine, theirs).await;
        let welcome = forged(theirs, project.0, engine);
        let taken = theirs
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .unwrap();
        theirs
            .adopt_snapshot(project, &signed, Vec::new())
            .await
            .unwrap();
        assert!(theirs.is_checking(&team).await);
        let adopted = crate::snapshots::Adopted::carried_as(team, other, &other_signed, Vec::new());
        {
            let mut state = theirs.lock().await;
            theirs.adopt_granted(&mut state, adopted).await.unwrap();
        }
        assert!(theirs.read(&beyond, |_| ()).await.is_err(), "not followed");
        assert!(!theirs.is_checking(&beyond).await);
        let (result, _) = theirs.settle_received(&welcome, &taken, Ok(())).await;
        result.unwrap();
        assert!(theirs.spaces().await.contains(&team));
        assert_eq!(theirs.lock().await.vault.log_kind(&beyond.0), None);
        for device in [granter, device] {
            device.close().await.unwrap();
        }
    }

    /// A log along the grant path the device holds already as a space is
    /// left as it is by a check whose snapshot carries it: the check's
    /// failure forgets nothing of it.
    #[tokio::test]
    async fn a_carried_log_the_device_holds_is_left_untouched() {
        let granter = open(86).await;
        let device = open(87).await;
        let (engine, theirs) = (granter.engine(), device.engine());
        let (project, team, signed) = carrying(engine, theirs).await;
        carry(engine, theirs, team).await;
        let welcome = forged(theirs, project.0, engine);
        let taken = theirs
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .unwrap();
        theirs
            .adopt_snapshot(project, &signed, Vec::new())
            .await
            .unwrap();
        assert!(!theirs.is_checking(&team).await);
        let (result, forgot) = theirs
            .settle_received(&welcome, &taken, Err(crate::Error::Class("WrongApprover")))
            .await;
        assert!(result.is_err() && forgot);
        assert_eq!(
            theirs.lock().await.vault.log_kind(&team.0),
            Some(LogKind::Space)
        );
        assert!(theirs.spaces().await.contains(&team));
        for device in [granter, device] {
            device.close().await.unwrap();
        }
    }

    /// A route that takes up a log a snapshot carried under a check forgets
    /// that log alone: the check of the space goes on.
    #[tokio::test]
    async fn taking_up_a_carried_log_forgets_just_that_log() {
        let granter = open(88).await;
        let device = open(89).await;
        let (engine, theirs) = (granter.engine(), device.engine());
        let (project, team, signed) = carrying(engine, theirs).await;
        let welcome = forged(theirs, project.0, engine);
        let taken = theirs
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .unwrap();
        theirs
            .adopt_snapshot(project, &signed, Vec::new())
            .await
            .unwrap();
        let taking = theirs.take_up(team).await.unwrap();
        assert!(!theirs.is_checking(&team).await);
        assert!(theirs.read(&team, |_| ()).await.is_err());
        assert_eq!(theirs.lock().await.vault.log_kind(&team.0), None);
        assert!(theirs.decides(&taken).await, "the space's check goes on");
        assert!(theirs.read(&project, |_| ()).await.is_ok());
        drop(taking);
        for device in [granter, device] {
            device.close().await.unwrap();
        }
    }

    /// A restart while a check holds logs its snapshot carried forgets
    /// them with the space as the device opens (at-rest.md, "Tables", `log`
    /// kind 3).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_restart_forgets_the_logs_a_check_carried() {
        let dir =
            std::env::temp_dir().join(format!("frasil-carried-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let stored = || {
            Device::open_with(
                Storage::Directory(dir.clone()),
                &[90; 32],
                Options::new().never_restored(),
            )
        };
        let granter = open(91).await;
        let device = stored().await.unwrap();
        let (engine, theirs) = (granter.engine(), device.engine());
        let (project, team, signed) = carrying(engine, theirs).await;
        let welcome = forged(theirs, project.0, engine);
        theirs
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .unwrap();
        theirs
            .adopt_snapshot(project, &signed, Vec::new())
            .await
            .unwrap();
        assert_eq!(
            theirs.lock().await.vault.log_kind(&team.0),
            Some(LogKind::Checking)
        );
        device.close().await.unwrap();
        drop(device);
        let device = stored().await.unwrap();
        let theirs = device.engine();
        for space in [project, team] {
            assert!(theirs.read(&space, |_| ()).await.is_err());
            assert_eq!(theirs.lock().await.vault.log_kind(&space.0), None);
        }
        for device in [granter, device] {
            device.close().await.unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two collections that take the same welcome at once: one takes it,
    /// the other is refused, as for a space being checked.
    #[tokio::test]
    async fn two_collections_take_a_space_once() {
        let device = open(73).await;
        let other = open(74).await;
        let engine = device.engine();
        let welcome = forged(engine, [75; 32], other.engine());
        let (first, second) = tokio::join!(
            engine.take_received(&welcome, Route::Mailbox),
            engine.take_received(&welcome, Route::Mailbox)
        );
        let (first, second) = (first.unwrap(), second.unwrap());
        assert!(first.is_some() != second.is_some(), "{first:?} {second:?}");
        assert_eq!(engine.welcome_counts_now().1, 1, "followed once");
        for device in [device, other] {
            device.close().await.unwrap();
        }
    }

    /// A welcome taken over a member connection counts as being checked in
    /// the step that follows its space, so a space seen followed for a
    /// check is never seen uncounted; one from the mailbox counts only as
    /// followed.
    #[tokio::test]
    async fn a_space_followed_for_a_check_is_counted_as_it_is_followed() {
        let device = open(93).await;
        let other = open(94).await;
        let engine = device.engine();
        let member = forged(engine, [95; 32], other.engine());
        engine
            .take_received(&member, Route::Member)
            .await
            .unwrap()
            .unwrap();
        assert!(engine.read(&EventId([95; 32]), |_| ()).await.is_ok());
        assert_eq!(engine.welcome_counts_now(), (0, 1, 1, 1));
        let mailbox = forged(engine, [96; 32], other.engine());
        engine
            .take_received(&mailbox, Route::Mailbox)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(engine.welcome_counts_now(), (0, 2, 1, 1));
        for device in [device, other] {
            device.close().await.unwrap();
        }
    }

    /// No event this device signed is committed in a space it follows only
    /// to check a welcome, whatever path signed it.
    #[tokio::test]
    async fn nothing_signed_is_committed_in_a_space_under_check() {
        let device = open(76).await;
        let engine = device.engine();
        let space = engine.create_space().await.unwrap();
        let signed = engine.events(&space).await.remove(0);
        engine.check_followed(space).await;
        let mut state = engine.lock().await;
        assert!(matches!(
            engine.commit_own(&mut state, space, &signed, None).await,
            Err(crate::Error::UnknownSpace)
        ));
        drop(state);
        device.close().await.unwrap();
    }

    /// While a route of the device's own takes a space up, no welcome for
    /// it is taken; once the guard goes, one is (admission.md, 3.10
    /// Welcomes, "Taking a welcome").
    #[tokio::test]
    async fn a_space_being_taken_up_takes_no_welcome() {
        let device = open(43).await;
        let other = open(44).await;
        let engine = device.engine();
        let space = [45; 32];
        let welcome = forged(engine, space, other.engine());
        let taking = engine.take_up(EventId(space)).await.unwrap();
        for route in [Route::Mailbox, Route::Member] {
            assert!(
                engine
                    .take_received(&welcome, route)
                    .await
                    .unwrap()
                    .is_none(),
                "{route:?}"
            );
        }
        drop(taking);
        let taken = engine
            .take_received(&welcome, Route::Mailbox)
            .await
            .unwrap()
            .expect("taken once the route is over");
        assert!(engine.is_checking(&taken.space).await);
        for device in [device, other] {
            device.close().await.unwrap();
        }
    }

    /// A route of the device's own takes up a space being checked: the
    /// check no longer decides it, so its outcome, before the route follows
    /// the space or after, forgets nothing of what the route follows.
    #[tokio::test]
    async fn a_check_a_route_took_over_settles_nothing() {
        let device = open(46).await;
        let other = open(47).await;
        let engine = device.engine();
        for (n, before_follow) in [(48, true), (49, false)] {
            let space = EventId([n; 32]);
            let welcome = forged(engine, space.0, other.engine());
            let taken = engine
                .take_received(&welcome, Route::Member)
                .await
                .unwrap()
                .unwrap();
            assert!(engine.decides(&taken).await);
            let taking = engine.take_up(space).await.unwrap();
            assert!(!engine.decides(&taken).await, "superseded");
            assert!(!engine.is_checking(&space).await);
            let settle = async || {
                engine
                    .settle_received(&welcome, &taken, Err(crate::Error::Class("WrongApprover")))
                    .await
            };
            if before_follow {
                let (result, forgot) = settle().await;
                assert!(result.is_err() && !forgot);
            }
            engine.follow(space).await;
            taking.followed().await.unwrap();
            if !before_follow {
                let (result, forgot) = settle().await;
                assert!(result.is_err() && !forgot);
            }
            assert!(engine.read(&space, |_| ()).await.is_ok(), "the route's");
            assert!(engine.spaces().await.contains(&space));
        }
        // A route that fails before it follows the space; a later welcome's
        // check begins. The first check's outcome is not that one's.
        let space = EventId([60; 32]);
        let welcome = forged(engine, space.0, other.engine());
        let first = engine
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .unwrap();
        drop(engine.take_up(space).await.unwrap());
        let second = engine
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .unwrap();
        let (result, forgot) = engine
            .settle_received(&welcome, &first, Err(crate::Error::Class("WrongApprover")))
            .await;
        assert!(result.is_err() && !forgot);
        assert!(engine.decides(&second).await, "the second check decides");
        assert!(engine.read(&space, |_| ()).await.is_ok());
        for device in [device, other] {
            device.close().await.unwrap();
        }
    }

    /// A route that takes a space up leaves the forgotten list as it was
    /// until it follows the space: one that fails first leaves the space
    /// listed (admission.md, 3.10 Welcomes, "The forgotten list").
    #[tokio::test]
    async fn a_space_leaves_the_forgotten_list_once_a_route_follows_it() {
        let granter = open(50).await;
        let member = open(51).await;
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
        carry(engine, theirs, space).await;
        theirs.forget_by_choice(&space).await.unwrap();
        assert_eq!(theirs.forgotten_spaces().await, vec![space]);

        // A route that fails before it follows the space.
        let taking = theirs.take_up(space).await.unwrap();
        assert_eq!(theirs.forgotten_spaces().await, vec![space]);
        drop(taking);
        assert_eq!(theirs.forgotten_spaces().await, vec![space]);

        let taking = theirs.take_up(space).await.unwrap();
        theirs.follow(space).await;
        taking.followed().await.unwrap();
        assert!(theirs.forgotten_spaces().await.is_empty());
        for device in [granter, member] {
            device.close().await.unwrap();
        }
    }

    /// A route that takes up a space whose check restores it after the
    /// device's erasure leaves the erasure's residue: its log and what the
    /// device keeps of the erasure stay (peers.md, "A device's own
    /// erasure").
    #[tokio::test]
    async fn a_route_leaves_the_residue_a_restoring_check_used() {
        let device = open(52).await;
        let other = open(53).await;
        let engine = device.engine();
        let space = EventId([54; 32]);
        {
            let mut state = engine.lock().await;
            let mut batch = crate::at_rest::Batch::default();
            state
                .vault
                .add_log(&mut batch, &space.0, LogKind::Space)
                .unwrap();
            state.vault.commit(batch).await.unwrap();
            let reading = frasil_base::time::Reading {
                timeline: 1,
                wall: None,
                run: 1,
            };
            state.erasing.insert(
                space,
                crate::erasing::Residue {
                    erasure: None,
                    since: reading,
                    answered: Default::default(),
                    told: false,
                    late_at: Default::default(),
                    refetching: false,
                    welcome_requested: Some(reading),
                    answer: None,
                    peer_error: None,
                },
            );
        }
        let welcome = forged(engine, space.0, other.engine());
        let taken = engine
            .take_received(&welcome, Route::Mailbox)
            .await
            .unwrap()
            .unwrap();
        assert!(taken.restoring);
        let taking = engine.take_up(space).await.unwrap();
        assert!(!engine.decides(&taken).await);
        let state = engine.lock().await;
        assert!(state.erasing.contains_key(&space), "the residue stays");
        assert_eq!(state.vault.log_kind(&space.0), Some(LogKind::Space));
        drop(state);
        drop(taking);
        for device in [device, other] {
            device.close().await.unwrap();
        }
    }

    /// A check is out of time once 60 seconds pass with nothing more of its
    /// space arriving, events or snapshot bytes, and once 600 seconds pass
    /// since it began, whatever arrives (overview.md, "Every timer").
    #[test]
    fn a_check_is_out_of_time_past_its_deadline_or_its_limit() {
        let fresh = Waiting {
            began: 1_000,
            since: 1_000,
            events: 0,
            bytes: 0,
        };
        let mut waiting = fresh;
        assert!(!waiting.passed(1_059, 0, 0));
        assert!(waiting.passed(1_060, 0, 0), "nothing arrived");

        // One event every 59 seconds: the deadline starts again each time,
        // and the limit ends it.
        let mut waiting = fresh;
        let mut now = 1_000;
        let mut events = 0;
        while now + 59 < 1_600 {
            now += 59;
            events += 1;
            assert!(!waiting.passed(now, events, 0), "at {now}");
        }
        assert!(waiting.passed(1_600, events + 1, 0), "the limit");

        // Snapshot bytes count as arriving too.
        let mut waiting = fresh;
        assert!(!waiting.passed(1_059, 0, 4_096));
        assert!(!waiting.passed(1_118, 0, 8_192));
        assert!(waiting.passed(1_178, 0, 8_192));
    }

    /// Once the device is closed, a check settles nothing and no welcome is
    /// taken: a space followed for a check stays as it was, for the store
    /// to decide as the device next opens.
    #[tokio::test]
    async fn a_closed_device_settles_no_check() {
        let device = open(55).await;
        let other = open(56).await;
        let engine = device.engine();
        let space = EventId([57; 32]);
        let welcome = forged(engine, space.0, other.engine());
        let taken = engine
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .unwrap();
        device.close().await.unwrap();
        assert!(!engine.decides(&taken).await);
        let (result, forgot) = engine
            .settle_received(&welcome, &taken, Err(crate::Error::Timeout))
            .await;
        assert!(result.is_err() && !forgot);
        assert!(engine.read(&space, |_| ()).await.is_ok(), "left as it was");
        assert!(engine.lock().await.vault.has_log(&space.0));
        let later = forged(engine, [58; 32], other.engine());
        assert!(
            engine
                .take_received(&later, Route::Member)
                .await
                .unwrap()
                .is_none()
        );
        other.close().await.unwrap();
    }

    /// A space followed only to check a welcome is the application's in no
    /// way, and the device's own in none either: it answers no offer of it
    /// on a member connection, listens for no announcement of it, and
    /// delivers no key in it (admission.md, 3.10 Welcomes, "Taking a
    /// welcome").
    #[tokio::test]
    async fn a_space_being_checked_is_answered_announced_and_delivered_nowhere() {
        let device = open(64).await;
        let other = open(65).await;
        let engine = device.engine();
        let space = EventId([66; 32]);
        let welcome = forged(engine, space.0, other.engine());
        engine
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !engine.offered_states(&space).await.is_empty(),
            "offered on its connection"
        );
        assert!(
            engine
                .candidate_states()
                .await
                .iter()
                .all(|((held, _), _)| *held != space),
            "answered"
        );
        assert!(
            engine
                .listened_states()
                .await
                .iter()
                .all(|(held, _)| *held != space),
            "listened"
        );
        assert!(
            engine
                .announced_states(None)
                .await
                .iter()
                .all(|(held, _)| *held != space)
        );
        assert!(matches!(
            engine.deliver(space, Vec::new()).await,
            Err(crate::Error::UnknownSpace)
        ));
        assert!(matches!(
            engine
                .deliver_state(space, RotationSet::single(welcome.event), Vec::new())
                .await,
            Err(crate::Error::UnknownSpace)
        ));
        for device in [device, other] {
            device.close().await.unwrap();
        }
    }
}
