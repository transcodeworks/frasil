//! Welcomes held for the application (admission.md, 3.10 Welcomes, "A
//! welcome held for the application"). A device whose policy holds keeps a
//! space whose welcome nobody asked for, once its checks pass, as a held
//! space: verified, kept at rest as a log of kind 4 with a `hold` record,
//! and hidden as a space under check is, but offered on no member
//! connection and presented to no peer. The application accepts it, which
//! keeps it as if its checks had just passed, or ignores it, which forgets
//! it onto the forgotten list. A space the application expects, one whose
//! granter is a device of this device's own person, and one restored after
//! the device's erasure are never held. At most [`MAX_HELD`] are held.

use crate::at_rest::Batch;
use crate::device::{Engine, State};
use crate::error::{Error, Result};
use crate::replica::Replica;
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_store::tables::{HoldRecord, LogKind};
use frasil_store::{Table, TableValue};
use std::collections::{BTreeMap, BTreeSet};

/// The most spaces a device holds for its application, the logs held with
/// them not counted. Past it, a welcome the device would hold is not
/// taken, and comes again.
pub const MAX_HELD: usize = 64;

/// The most spaces the application expects at once; past it, the one
/// named longest ago goes.
pub const MAX_EXPECTED: usize = 4_096;

/// How long an expectation lasts on the device's timeline since the
/// application last named the space: `welcome_retention`, the most a
/// signer keeps a welcome waiting (overview.md, "Every timer").
pub const EXPECTED_FOR: u64 = 30 * 24 * 3_600;

/// What a device does with a welcome nobody using it asked for, once the
/// welcome's checks pass: a welcome taken from its device mailbox at a
/// peer, or over a member connection (admission.md, 3.10 Welcomes, "A
/// welcome held for the application").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WelcomePolicy {
    /// Keeps the space of every welcome whose checks pass.
    #[default]
    FollowAll,
    /// Holds the space of a welcome whose checks pass until the
    /// application accepts or ignores it, unless the application expects
    /// the space, or the grant that reaches this device was signed by a
    /// device of its own person.
    HoldUnrequested,
}

/// What a welcome this device received left of its space, beside its
/// result (admission.md, 3.10 Welcomes, "A welcome held for the
/// application").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WelcomeHold {
    /// The space is not held: the device keeps it when the result is `Ok`,
    /// and otherwise as the result says. Always so for what a device sends.
    #[default]
    NotHeld,
    /// The welcome's checks passed and the device holds the space for the
    /// application, until it accepts or ignores it.
    Held,
    /// The welcome's checks passed, but the device held as many spaces as
    /// it may ([`MAX_HELD`]): it forgot the space, onto no list, and takes
    /// the welcome again once the application answered one held space.
    Full,
}

/// One space or log held for the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hold {
    /// The timeline's `T` at which the device held it.
    pub(crate) since: u64,
    /// Whether the space was on the forgotten list as it was held.
    pub(crate) was_forgotten: bool,
    /// For a log a held space's snapshot carried, that space.
    pub(crate) with: Option<EventId>,
    /// Whether its records are at rest: not for a space kept in memory
    /// only.
    pub(crate) at_rest: bool,
}

/// The spaces held for the application, and those it expects.
#[derive(Debug, Default)]
pub(crate) struct Holding {
    held: BTreeMap<EventId, Hold>,
    expected: BTreeMap<EventId, u64>,
    /// Spaces whose welcome's check passed while as many were held as may
    /// be: none of their welcomes is taken until a held space is answered.
    refused_full: BTreeSet<EventId>,
}

impl Holding {
    /// Whether `log` is held, as a space or with one.
    pub(crate) fn contains(&self, log: &EventId) -> bool {
        self.held.contains_key(log)
    }

    /// The held entry of a space, not one of a log held with a space.
    pub(crate) fn space(&self, space: &EventId) -> Option<&Hold> {
        self.held.get(space).filter(|hold| hold.with.is_none())
    }

    /// Whether `log` is held with a space, as a log its snapshot carried.
    pub(crate) fn is_carried(&self, log: &EventId) -> bool {
        self.held.get(log).is_some_and(|hold| hold.with.is_some())
    }

    /// The spaces held, the logs held with them left out, the one held
    /// longest ago first.
    pub(crate) fn spaces(&self) -> Vec<EventId> {
        let mut spaces: Vec<(u64, EventId)> = self
            .held
            .iter()
            .filter(|(_, hold)| hold.with.is_none())
            .map(|(space, hold)| (hold.since, *space))
            .collect();
        spaces.sort();
        spaces.into_iter().map(|(_, space)| space).collect()
    }

    /// How many spaces are held, the logs held with them not counted.
    pub(crate) fn count(&self) -> usize {
        self.held
            .values()
            .filter(|hold| hold.with.is_none())
            .count()
    }

    /// The logs held with `space`.
    pub(crate) fn carried(&self, space: &EventId) -> Vec<EventId> {
        self.held
            .iter()
            .filter(|(_, hold)| hold.with == Some(*space))
            .map(|(log, _)| *log)
            .collect()
    }

    /// Whether the application expects `space` at `now`: it named it less
    /// than [`EXPECTED_FOR`] ago.
    pub(crate) fn expects(&self, space: &EventId, now: u64) -> bool {
        self.expected
            .get(space)
            .is_some_and(|since| now.saturating_sub(*since) < EXPECTED_FOR)
    }

    /// Takes `log` out, if it is held. A space taken out frees a slot: the
    /// welcomes refused while as many were held as may be are taken again.
    pub(crate) fn remove(&mut self, log: &EventId) -> Option<Hold> {
        let hold = self.held.remove(log)?;
        if hold.with.is_none() {
            self.refused_full.clear();
        }
        Some(hold)
    }

    /// Notes that a welcome of `space` passed its checks while as many
    /// spaces were held as may be.
    pub(crate) fn refuse_full(&mut self, space: EventId) {
        self.refused_full.insert(space);
    }

    /// Takes out the expectations named [`EXPECTED_FOR`] or longer ago at
    /// `now`: the spaces taken out.
    fn expire(&mut self, now: u64) -> Vec<EventId> {
        let gone: Vec<EventId> = self
            .expected
            .iter()
            .filter(|(_, since)| now.saturating_sub(**since) >= EXPECTED_FOR)
            .map(|(space, _)| *space)
            .collect();
        for space in &gone {
            self.expected.remove(space);
        }
        gone
    }
}

/// The facts of a held space, each verified: what its roster, its
/// descriptor and the device's own records say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeldFacts {
    /// The space.
    pub(crate) space: EventId,
    /// The grant by which the roster reaches the device: the most senior
    /// grant in force of the device, or else of its person.
    pub(crate) grant: EventId,
    /// That grant's author, when the device holds the grant's event.
    pub(crate) granter: Option<DeviceId>,
    /// The person whose list, among those the device holds, vouches for
    /// the granter.
    pub(crate) granter_person: Option<[u8; 32]>,
    /// Whether the grant is of the device's person rather than of the
    /// device.
    pub(crate) through_person: bool,
    /// The level at which the space reaches the device.
    pub(crate) level: Level,
    /// The grant's history mode.
    pub(crate) history: HistoryMode,
    /// The grant's label, if any: shown, never checked.
    pub(crate) label: Option<String>,
    /// The grant's `via`: shown, never checked.
    pub(crate) via: Via,
    /// The application's kind in the space's descriptor.
    pub(crate) kind: Option<String>,
    /// Whether the descriptor marks the space unhosted.
    pub(crate) unhosted: bool,
    /// How long it has been held, in seconds of the device's timeline.
    pub(crate) held_for: u64,
    /// Whether the space was on the forgotten list, ignored or forgotten
    /// before, as it was held.
    pub(crate) was_forgotten: bool,
}

/// What a held space's checks found of the grant that reaches the device,
/// by `replica`: the grant, its author and whether it is the person's.
fn reaching<'a>(
    replica: &'a Replica,
    me: &DeviceId,
    person: Option<[u8; 32]>,
) -> Option<(
    &'a frasil_space::MemberState,
    EventId,
    Option<DeviceId>,
    bool,
)> {
    let roster = replica.roster();
    let (member, through_person) = match roster.state(&MemberRef::device(*me)) {
        Some(member) => (member, false),
        None => (roster.state(&MemberRef::person(person?))?, true),
    };
    let grant = member.seniority.grant;
    let granter = replica.event(grant).map(|event| *event.author());
    Some((member, grant, granter, through_person))
}

/// The person among the lists `state` holds whose list vouches for
/// `device`.
fn person_of(state: &State, device: &DeviceId) -> Option<[u8; 32]> {
    state
        .lists
        .iter()
        .find(|(_, list)| list.merge().recipients().contains(device))
        .map(|(person, _)| *person)
}

/// Whether `device` is one the device's own person's list vouches for, as
/// the device holds that list.
fn own(state: &State, device: &DeviceId) -> bool {
    state.person.is_some_and(|person| {
        state
            .lists
            .get(&person)
            .is_some_and(|list| list.merge().recipients().contains(device))
    })
}

impl Engine {
    /// Sets the device's welcome policy. A space held stays held whatever
    /// policy is set: the policy decides only what arrives after it.
    pub fn set_welcome_policy(&self, policy: WelcomePolicy) {
        self.holds_unrequested_cell().store(
            policy == WelcomePolicy::HoldUnrequested,
            std::sync::atomic::Ordering::SeqCst,
        );
    }

    /// Whether the device's policy holds unrequested welcomes.
    pub(crate) fn holds_unrequested(&self) -> bool {
        self.holds_unrequested_cell()
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether a welcome for `space` whose approver is `approver`, taken at
    /// `now`, may end held, by `state`: the policy holds, the space is not
    /// being restored after the device's erasure, the application does not
    /// expect it, and its approver is not a device of this device's own
    /// person, or a welcome of the space passed its checks while as many
    /// were held as may be, which a held space answered has not let in
    /// again.
    pub(crate) fn may_hold_in(
        &self,
        state: &State,
        space: &EventId,
        approver: &DeviceId,
        restoring: bool,
        now: u64,
    ) -> bool {
        self.holds_unrequested()
            && !restoring
            && !state.holding.expects(space, now)
            && (!own(state, approver) || state.holding.refused_full.contains(space))
    }

    /// Whether a welcome for `space` whose approver is `approver` may not
    /// be taken because the device would hold it with no slot left: it may
    /// end held ([`Self::may_hold_in`]), and the spaces held and the checks
    /// under way that may end held are [`MAX_HELD`] or more.
    pub(crate) fn held_full_in(
        &self,
        state: &State,
        space: &EventId,
        approver: &DeviceId,
        restoring: bool,
        now: u64,
    ) -> bool {
        let checks = state
            .checking
            .values()
            .filter(|checking| checking.may_hold() && !checking.is_carried())
            .count();
        self.may_hold_in(state, space, approver, restoring, now)
            && state.holding.count() + checks >= MAX_HELD
    }

    /// Whether a space whose checks passed is held rather than kept, by
    /// `state` at `now`: the policy holds, the space is not being restored
    /// after the device's erasure, the application does not expect it, and
    /// the grant that reaches the device was not signed by a device of its
    /// own person (admission.md, 3.10 Welcomes, "A welcome held for the
    /// application").
    pub(crate) fn holds_in(
        &self,
        state: &State,
        space: &EventId,
        restoring: bool,
        now: u64,
    ) -> bool {
        if !self.holds_unrequested() || restoring || state.holding.expects(space, now) {
            return false;
        }
        let me = self.device_id();
        let granter = state
            .replicas
            .get(space)
            .and_then(|replica| reaching(replica, &me, state.person))
            .and_then(|(_, _, granter, _)| granter);
        !granter.is_some_and(|granter| own(state, &granter))
    }

    /// Holds `space`, and `carried`, the logs its snapshot carried under
    /// its check, by `state`, in one commit: each log's `log` record goes
    /// as kind 4 with its `hold` record. The space's entry on the forgotten
    /// list, if it has one, stays until the space is answered. A space
    /// kept in memory only is held in memory only. A space held while a
    /// decline of it is pending is held later than the decline, even in
    /// the same second, so that it is never taken for the hold the decline
    /// was made from ([`Self::declined_already`]).
    ///
    /// # Errors
    ///
    /// The store's; nothing is held then.
    pub(crate) async fn hold_in(
        &self,
        state: &mut State,
        space: EventId,
        carried: &[EventId],
    ) -> Result<()> {
        let mut since = self.timeline_now(state);
        if let Some(declined) = crate::declines::pending_since(state, &space) {
            since = since.max(declined.saturating_add(1));
        }
        since = crate::declined_elsewhere::hold_since(state, &space, since);
        let was_forgotten = state.forgotten.get(&space).is_some();
        let mut batch = Batch::default();
        let mut holds = Vec::new();
        for (log, with) in
            std::iter::once((space, None)).chain(carried.iter().map(|c| (*c, Some(space))))
        {
            let at_rest = state.vault.has_log(&log.0) && !state.vault.is_memory_only(&log.0);
            let hold = Hold {
                since,
                was_forgotten: was_forgotten && with.is_none(),
                with,
                at_rest,
            };
            if at_rest {
                state
                    .vault
                    .set_log_kind(&mut batch, &log.0, LogKind::Held)?;
                state
                    .vault
                    .put(&mut batch, &log.0, Table::Hold, &[], &record(&hold))?;
            }
            holds.push((log, hold));
        }
        state.vault.commit(batch).await?;
        for (log, hold) in holds {
            if hold.at_rest {
                state.vault.kept_log_kind(&log.0, LogKind::Held);
            }
            state.holding.held.insert(log, hold);
        }
        Ok(())
    }

    /// Loads the spaces held for the application and those it expects as
    /// the device opens (at-rest.md, "Tables", `hold` and `expected`): each
    /// log of kind 4 is held as its `hold` record says, a log held with a
    /// space that is not held being held as a space of its own, and a held
    /// space the device cannot show is forgotten ([`Self::sweep_held`]),
    /// and so is one it declined before a restart cut the forget short;
    /// and the `expected` records past their bounds are deleted.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn load_holding(&self) -> Result<()> {
        let mut state = self.lock().await;
        let now = self.timeline_now(&mut state);
        let held: Vec<[u8; 32]> = state
            .vault
            .logs()
            .filter(|(_, kind)| *kind == LogKind::Held)
            .map(|(log, _)| *log)
            .collect();
        for log in held {
            let record = state
                .vault
                .scan(&log, Table::Hold)
                .await?
                .into_iter()
                .find_map(|(_, value)| match value {
                    TableValue::Hold(record) => Some(record),
                    _ => None,
                });
            let hold = match record {
                Some(record) => Hold {
                    since: record.since,
                    was_forgotten: record.was_forgotten,
                    with: record.with.map(EventId),
                    at_rest: true,
                },
                None => Hold {
                    since: now,
                    was_forgotten: false,
                    with: None,
                    at_rest: true,
                },
            };
            state.holding.held.insert(EventId(log), hold);
        }
        let orphans: Vec<EventId> = state
            .holding
            .held
            .iter()
            .filter(|(_, hold)| {
                hold.with
                    .is_some_and(|with| state.holding.space(&with).is_none())
            })
            .map(|(log, _)| *log)
            .collect();
        for log in orphans {
            if let Some(hold) = state.holding.held.get_mut(&log) {
                hold.with = None;
            }
        }
        // A space declined before a restart cut the forget short is
        // forgotten as the decline would have (admission.md, 3.10
        // Welcomes, "A declined welcome").
        let declined: Vec<EventId> = state
            .holding
            .spaces()
            .into_iter()
            .filter(|space| self.declined_already(&state, space))
            .collect();
        for space in declined {
            let _ = self.take_held(&mut state, &space);
            self.forget_in(&mut state, &space).await?;
        }
        // And so is one another device of the person declined, when a
        // restart cut short the forget its notice made (admission.md, 3.10
        // Welcomes, "The person's other devices").
        self.finish_notice_forgets(&mut state).await?;
        self.sweep_held(&mut state, now).await?;
        let mut stale = Batch::default();
        for (item, value) in state.vault.scan_device(Table::Expected).await? {
            let (TableValue::Expected(since), Ok(space)) = (value, <[u8; 32]>::try_from(&item[..]))
            else {
                continue;
            };
            state.holding.expected.insert(EventId(space), since);
        }
        for gone in state.holding.expire(now) {
            state
                .vault
                .delete_device(&mut stale, Table::Expected, &gone.0);
        }
        for gone in trim_expected(&mut state.holding.expected) {
            state
                .vault
                .delete_device(&mut stale, Table::Expected, &gone.0);
        }
        state.vault.commit(stale).await?;
        Ok(())
    }

    /// Forgets, by `state` at `now`, each held space the device cannot show
    /// the application: one whose roster, by the device's own resolution,
    /// no longer reaches the device or its person, with what was held with
    /// it, as a check that failed is (admission.md, 3.10 Welcomes, "A
    /// welcome held for the application"). Every space that takes a slot
    /// is then one [`Self::held_spaces`] lists.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn sweep_held(&self, state: &mut State, now: u64) -> Result<()> {
        let gone: Vec<EventId> = state
            .holding
            .spaces()
            .into_iter()
            .filter(|space| self.held_facts_in(state, space, now).is_none())
            .collect();
        for space in gone {
            // A space held for the application holds no object of the
            // application's ("Held objects").
            let _ = self.take_held(state, &space);
            self.forget_in(state, &space).await?;
        }
        Ok(())
    }

    /// The facts of the space held for the application, if `space` is one,
    /// by `state`.
    pub(crate) fn held_facts_in(
        &self,
        state: &State,
        space: &EventId,
        now: u64,
    ) -> Option<HeldFacts> {
        let hold = state.holding.space(space)?;
        let replica = state.replicas.get(space)?;
        let me = self.device_id();
        let (member, grant, granter, through_person) = reaching(replica, &me, state.person)?;
        Some(HeldFacts {
            space: *space,
            grant,
            granter,
            granter_person: granter.and_then(|granter| person_of(state, &granter)),
            through_person,
            level: replica.level_of(&me).unwrap_or(member.level),
            history: member.history,
            label: member.label.clone(),
            via: member.via,
            kind: replica.application().map(str::to_owned),
            unhosted: replica.is_unhosted(),
            held_for: now.saturating_sub(hold.since),
            was_forgotten: hold.was_forgotten,
        })
    }

    /// The spaces held for the application, the one held longest ago
    /// first, each with its facts. A held space the device cannot show is
    /// forgotten first ([`Self::sweep_held`]); should that fail, it is left
    /// out.
    pub(crate) async fn held_spaces(&self) -> Vec<HeldFacts> {
        let mut state = self.lock().await;
        let now = self.timeline_now(&mut state);
        let _ = self.sweep_held(&mut state, now).await;
        state
            .holding
            .spaces()
            .iter()
            .filter_map(|space| self.held_facts_in(&state, space, now))
            .collect()
    }

    /// The facts of `space` while it is held for the application.
    pub(crate) async fn held_space(&self, space: &EventId) -> Option<HeldFacts> {
        let mut state = self.lock().await;
        let now = self.timeline_now(&mut state);
        self.held_facts_in(&state, space, now)
    }

    /// Whether a member connection may carry `space`: the device follows
    /// it, and does not hold it for the application.
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn attachable(&self, space: &EventId) -> bool {
        let state = self.lock().await;
        state.replicas.contains_key(space) && !state.holding.contains(space)
    }

    /// Whether the device holds every head the other side of `session`
    /// last sent of its space.
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn holds_offered(&self, session: &crate::sync::SyncSession) -> bool {
        let state = self.lock().await;
        state
            .replicas
            .get(&session.space())
            .is_some_and(|replica| session.caught_up(replica))
    }

    /// Whether `log` is held for the application, as a space or with one.
    pub async fn is_held(&self, log: &EventId) -> bool {
        self.lock().await.holding.contains(log)
    }

    /// Whether `space` is no space of the device's own yet: it follows it
    /// only to check a welcome, or holds it for the application.
    pub(crate) async fn is_hidden(&self, space: &EventId) -> bool {
        self.lock().await.hidden(space)
    }

    /// Accepts a space held for the application (admission.md, 3.10
    /// Welcomes, "A welcome held for the application"): in one commit the
    /// `log` record of the space and of each log held with it goes again
    /// as kind 1, with the same log key, their `hold` records are deleted,
    /// and so are the space's `expected` record and its entry on the
    /// forgotten list. The space is then the device's as one whose checks
    /// just passed. Needs no connection.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`] when `space` is not held; the store's.
    pub async fn accept_held(&self, space: &EventId) -> Result<()> {
        let mut state = self.lock().await;
        let heads = self.accept_in(&mut state, space).await?;
        drop(state);
        self.accepted(space, heads);
        Ok(())
    }

    /// Tells the application and the member connections that `space`,
    /// whose heads are `heads`, was accepted.
    fn accepted(&self, space: &EventId, heads: Vec<EventId>) {
        self.welcome_news(crate::device::WelcomeNews::Kept(*space));
        // Member connections look again for the spaces they share.
        let _ = self.notices().send(crate::device::Notice {
            space: *space,
            placed: heads,
            withdrawn: Vec::new(),
            wanted: Vec::new(),
        });
    }

    /// [`Self::accept_held`] with the state locked: the space's heads.
    async fn accept_in(&self, state: &mut State, space: &EventId) -> Result<Vec<EventId>> {
        if state.holding.space(space).is_none() {
            return Err(Error::UnknownSpace);
        }
        // A space held again and accepted ends a pending decline of it
        // (admission.md, 3.10 Welcomes, "A declined welcome").
        crate::declines::end_pending(state, space).await?;
        let logs: Vec<EventId> = std::iter::once(*space)
            .chain(state.holding.carried(space))
            .collect();
        let mut batch = Batch::default();
        let mut marked = Vec::new();
        for log in &logs {
            if state.vault.log_kind(&log.0) == Some(LogKind::Held) {
                state
                    .vault
                    .set_log_kind(&mut batch, &log.0, LogKind::Space)?;
                state.vault.delete(&mut batch, &log.0, Table::Hold, &[]);
                marked.push(*log);
            }
        }
        if state.holding.expected.contains_key(space) {
            state
                .vault
                .delete_device(&mut batch, Table::Expected, &space.0);
        }
        if state
            .forgotten
            .get(space)
            .is_some_and(|entry| entry.at_rest)
        {
            state
                .vault
                .delete_device(&mut batch, Table::Forgotten, &space.0);
        }
        state.vault.commit(batch).await?;
        for log in marked {
            state.vault.kept_log_kind(&log.0, LogKind::Space);
        }
        for log in &logs {
            state.holding.remove(log);
        }
        state.holding.expected.remove(space);
        crate::forgotten::drop_entry(state, space);
        Ok(state
            .replicas
            .get(space)
            .map(Replica::heads)
            .unwrap_or_default())
    }

    /// Ignores a space held for the application, in one step with the
    /// state locked: the device forgets it by its own choice, onto the
    /// forgotten list with the grants by which its roster reaches the
    /// device and the events its entry there remembered, and forgets each
    /// log held with it, which goes on no list. Nothing is sent.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`] when `space` is not held; the store's.
    pub async fn ignore_held(&self, space: &EventId) -> Result<()> {
        let mut state = self.lock().await;
        if state.holding.space(space).is_none() {
            return Err(Error::UnknownSpace);
        }
        self.list_by_choice_in(&mut state, space).await?;
        // A space held for the application holds no object of the
        // application's ("Held objects").
        let _ = self.take_held(&mut state, space);
        self.forget_in(&mut state, space).await
    }

    /// Notes that the application expects `space` (admission.md, 3.10
    /// Welcomes, "A welcome held for the application"): a welcome of it is
    /// kept rather than held, until one is kept or a route of the device's
    /// own follows it, or [`EXPECTED_FOR`] passes. A space the device
    /// holds is accepted at once, and one it keeps already is not
    /// expected; a log held with a held space is forgotten alone, so that
    /// its welcome is taken. Otherwise the space leaves the forgotten list,
    /// and the expectation is put, those past either bound deleted in the
    /// same commit. Whether it was held.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn expect_space(&self, space: &EventId) -> Result<bool> {
        let mut state = self.lock().await;
        if state.holding.space(space).is_some() {
            let heads = self.accept_in(&mut state, space).await?;
            drop(state);
            self.accepted(space, heads);
            return Ok(true);
        }
        if state.holding.is_carried(space) {
            self.forget_in(&mut state, space).await?;
        } else if state.replicas.contains_key(space) && !state.checking.contains_key(space) {
            return Ok(false);
        }
        let since = self.timeline_now(&mut state);
        let mut batch = Batch::default();
        let mut gone = state.holding.expire(since);
        state.holding.expected.insert(*space, since);
        gone.extend(trim_expected(&mut state.holding.expected));
        for gone in gone {
            state
                .vault
                .delete_device(&mut batch, Table::Expected, &gone.0);
        }
        if state.holding.expected.contains_key(space) {
            state.vault.put_device(
                &mut batch,
                Table::Expected,
                &space.0,
                &TableValue::Expected(since),
            )?;
        }
        state.vault.commit(batch).await?;
        crate::forgotten::take_off(&mut state, space).await?;
        Ok(false)
    }

    /// Whether the application expects `space` now.
    pub async fn expects(&self, space: &EventId) -> bool {
        let mut state = self.lock().await;
        let now = self.timeline_now(&mut state);
        state.holding.expects(space, now)
    }

    /// The application expects `space` no more: a welcome kept it, or a
    /// route of the device's own followed it.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn expected_in(state: &mut State, space: &EventId) -> Result<()> {
        if state.holding.expected.remove(space).is_some() {
            let mut batch = Batch::default();
            state
                .vault
                .delete_device(&mut batch, Table::Expected, &space.0);
            state.vault.commit(batch).await?;
        }
        Ok(())
    }
}

/// A `hold` record of `hold`.
fn record(hold: &Hold) -> TableValue {
    TableValue::Hold(HoldRecord {
        since: hold.since,
        was_forgotten: hold.was_forgotten,
        with: hold.with.map(|with| with.0),
    })
}

/// Takes out the expectations past [`MAX_EXPECTED`], the one named longest
/// ago first, then by space ID: the spaces taken out.
fn trim_expected(expected: &mut BTreeMap<EventId, u64>) -> Vec<EventId> {
    let over = expected.len().saturating_sub(MAX_EXPECTED);
    if over == 0 {
        return Vec::new();
    }
    let mut by_age: Vec<(u64, EventId)> = expected.iter().map(|(s, t)| (*t, *s)).collect();
    by_age.sort();
    let gone: Vec<EventId> = by_age.into_iter().take(over).map(|(_, s)| s).collect();
    for space in &gone {
        expected.remove(space);
    }
    gone
}

#[cfg(test)]
mod tests {
    use super::{MAX_EXPECTED, trim_expected};
    use frasil_events::EventId;
    use std::collections::BTreeMap;

    /// The application expects at most 4,096 spaces: one more takes out
    /// the one named longest ago.
    #[test]
    fn expectations_are_bounded_oldest_out() {
        let mut expected = BTreeMap::new();
        for n in 0..=MAX_EXPECTED as u64 {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&n.to_be_bytes());
            expected.insert(EventId(id), 1_000 - n.min(999));
        }
        let gone = trim_expected(&mut expected);
        assert_eq!(gone.len(), 1);
        assert_eq!(expected.len(), MAX_EXPECTED);
        assert!(!expected.contains_key(&gone[0]));
        assert!(trim_expected(&mut expected).is_empty());
    }
}
