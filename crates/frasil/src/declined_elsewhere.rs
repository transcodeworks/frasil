//! Welcomes declined on another device of the person (admission.md, 3.10
//! Welcomes, "The person's other devices").
//!
//! - **Sending** ([`Engine::decline_held`] calls [`Engine::send_notice`]):
//!   once a decline whose requests include one for the person is
//!   committed, the device writes a signed decline notice as a
//!   `frasil:welcome-declined` unit in the system stream of its personal
//!   space, its own commit. [`Engine::notice_for`] lists when it writes
//!   none. A notice not written is not written later.
//! - **Taking** ([`Engine::take_notices`]): the personal space carries the
//!   notice to every device of the person, through peers and over member
//!   connections alike. A device queues each such unit its replica
//!   accepts, and reads every one it finds in the personal space as it
//!   opens, then checks each notice
//!   ([`frasil_admission::notice::on_notice`]) and, in one commit with a
//!   `notice` record of it that says what taking it did, does what its own
//!   state of the space calls for
//!   ([`frasil_admission::notice::notice_effect`]): a held space whose
//!   roster grants this device's own device member nothing, and grants
//!   its person only grants the notice names, is forgotten as ignoring
//!   does, and the application hears it once; a space it does not follow
//!   goes on the forgotten list as an entry a notice made, which the
//!   space's first welcome is checked against before it counts.
//! - **Again**: a unit the device cannot open yet, and a notice refused
//!   for a reason that can pass (a signer its list does not vouch for yet,
//!   no wall clock, an `expires_at` beyond the bound, no room for its
//!   record), are kept to read again, at most [`MAX_AGAIN`], at each
//!   maintenance pass ([`Engine::take_notices_again`]).
//! - **Once**: the `notice` record makes the notice `Replayed` until it is
//!   spent, and it is `Expired` once its `expires_at` has passed. A hold
//!   made while a record of its space is kept is later than the record, so
//!   that it is never taken for the hold the notice forgot. At most
//!   [`MAX_NOTICES`] records are kept that are not spent.

use crate::at_rest::Batch;
use crate::device::{Engine, State, WelcomeNews};
use crate::error::Result;
use crate::forgotten::Entry;
use crate::leave_requests::grants_in_force;
use frasil_admission::notice::{
    DeclineNotice, Listed, MAX_NOTICES, NOTICE_ID_BYTES, NOTICE_LIFETIME, NOTICE_SKEW,
    NoticeEffect, NoticeOutcome, NoticeStanding, notice_effect, on_notice,
};
use frasil_base::Class as _;
use frasil_base::time::Reading;
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::MemberRef;
use frasil_store::{NoticeDid, NoticeRecord, Table, TableValue};
use frasil_units::types::WELCOME_DECLINED;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The most decline-notice units a device queues to take; past it, they
/// are kept to read again, as [`MAX_AGAIN`] allows, and read as it next
/// opens.
const MAX_QUEUED: usize = 4_096;

/// The most units a device keeps to read again while it runs: units of
/// the personal space's system stream it cannot open yet, and notices
/// refused for a reason that can pass. Past it, the one kept longest goes;
/// every unit is read again as the device next opens.
pub(crate) const MAX_AGAIN: usize = 256;

/// The decline notices a device took and those it has yet to read.
#[derive(Debug, Default)]
pub(crate) struct Notices {
    /// The `notice` records, by notice ID.
    taken: BTreeMap<[u8; NOTICE_ID_BYTES], NoticeRecord>,
    /// The personal space's decline-notice units to read, by event ID.
    queued: BTreeSet<EventId>,
    /// The units to read again at the next maintenance pass, the one kept
    /// longest first.
    again: VecDeque<EventId>,
    /// Whether the personal space was read whole for notices in this run.
    scanned: bool,
}

impl Notices {
    /// The latest `T` at which the device took a notice of `space`, if it
    /// keeps a record of one.
    pub(crate) fn latest(&self, space: &EventId) -> Option<u64> {
        self.taken
            .values()
            .filter(|record| record.space == space.0)
            .map(|record| record.since)
            .max()
    }

    /// Keeps `unit` to read again, the one kept longest out past
    /// [`MAX_AGAIN`].
    fn again(&mut self, unit: EventId) {
        if self.again.contains(&unit) {
            return;
        }
        if self.again.len() >= MAX_AGAIN {
            self.again.pop_front();
        }
        self.again.push_back(unit);
    }

    /// The records spent at `reading`, by notice ID.
    fn spent(&self, reading: Reading) -> Vec<[u8; NOTICE_ID_BYTES]> {
        self.taken
            .iter()
            .filter(|(_, record)| spent(record, reading))
            .map(|(id, _)| *id)
            .collect()
    }
}

/// Whether a `notice` record is spent at `reading` (admission.md, 3.10
/// Welcomes, "The person's other devices"): the wall clock is past its
/// `expires_at`, and the timeline is more than `welcome_retention` plus
/// the skew past the `T` at which the notice was taken, so that a wall
/// clock set ahead while the device runs spends nothing early.
fn spent(record: &NoticeRecord, reading: Reading) -> bool {
    reading.wall.is_some_and(|wall| wall > record.expires_at)
        && reading.timeline
            > record
                .since
                .saturating_add(NOTICE_LIFETIME)
                .saturating_add(NOTICE_SKEW)
}

/// Queues the decline-notice units among `accepted`, units the personal
/// space `space` accepted, to take once the device is free to; a unit of
/// its system stream the device cannot open yet is kept to read again.
pub(crate) fn queue(state: &mut State, space: EventId, accepted: Vec<EventId>) {
    let Some(replica) = state.replicas.get(&space) else {
        return;
    };
    let (opened, unopened) = replica.system_units_split(accepted, WELCOME_DECLINED);
    for (id, _) in opened {
        if state.notices.queued.len() >= MAX_QUEUED {
            state.notices.again(id);
        } else {
            state.notices.queued.insert(id);
        }
    }
    for id in unopened {
        state.notices.again(id);
    }
}

/// The `T` a hold of `space` made at `since` takes: later than every
/// `notice` record of the space, even in the same second.
pub(crate) fn hold_since(state: &State, space: &EventId, since: u64) -> u64 {
    match state.notices.latest(space) {
        Some(taken) => since.max(taken.saturating_add(1)),
        None => since,
    }
}

/// A held space's standing for a notice: whether its roster grants this
/// device's own device member a grant in force, and the grants in force of
/// its person, by the device's own resolution.
fn held_standing(state: &State, space: &EventId, me: &DeviceId) -> NoticeStanding {
    let Some(replica) = state.replicas.get(space) else {
        return NoticeStanding::Kept;
    };
    let roster = replica.roster();
    let device = MemberRef::device(*me);
    let device = roster.is_in(&device)
        && grants_in_force(replica, &device).is_some_and(|grants| !grants.is_empty());
    let person = state
        .person
        .map(MemberRef::person)
        .filter(|person| roster.is_in(person))
        .and_then(|person| grants_in_force(replica, &person))
        .map(|grants| grants.into_iter().collect())
        .unwrap_or_default();
    NoticeStanding::Held { device, person }
}

/// Whether a held space is one a `notice` record says taking its notice
/// forgot, as a restart between the notice's commit and the forget leaves:
/// a record of key 5 `1` names the space, and the space was held no later
/// than the record was taken. A record of a notice that did nothing
/// forgets nothing.
fn forgotten_by_notice(state: &State, space: &EventId) -> bool {
    let Some(hold) = state.holding.space(space) else {
        return false;
    };
    state.notices.taken.values().any(|record| {
        record.space == space.0
            && record.did == Some(NoticeDid::Forgot)
            && hold.since <= record.since
    })
}

/// Whether a notice's refusal can pass, so that it is read again: a
/// signer the person's list does not vouch for yet or whose keys it lacks,
/// and an `expires_at` beyond the bound, `Malformed` at step 7 once step 1
/// passed. A notice `Expired` for want of a wall clock is kept apart.
fn passing(class: &frasil_admission::AdmissionClass) -> bool {
    matches!(
        class.name(),
        "UntrustedSigner" | "NoHybridKey" | "Malformed"
    )
}

impl Engine {
    /// The decline notice a decline of the held `space` writes, by `state`
    /// before the decline's commit, with `grants` the grants its requests
    /// name by member and `reading` the decline's (admission.md, 3.10
    /// Welcomes, "The person's other devices", "Sending"). None:
    ///
    /// - when no request names the person, or it names no grant;
    /// - when the person's most senior grant in force in the held roster
    ///   is not among the grants it names;
    /// - when the person's list vouches for no device or passkey member
    ///   but this one, or the device holds no list of its person;
    /// - when the space is held in memory only;
    /// - when the device knows neither its person, its personal space,
    ///   nor its wall clock, or does not follow its personal space;
    /// - when the secure random source gives no notice ID.
    pub(crate) fn notice_for(
        &self,
        state: &State,
        space: &EventId,
        grants: &[(MemberRef, Vec<EventId>)],
        reading: Reading,
    ) -> Option<DeclineNotice> {
        let me = self.device_id();
        let person = state.person?;
        let personal = state.personal_space.filter(|personal| personal != space)?;
        if !state.replicas.contains_key(&personal) {
            return None;
        }
        if !state.vault.has_log(&space.0) || state.vault.is_memory_only(&space.0) {
            return None;
        }
        let wall = reading.wall?;
        let named: Vec<EventId> = grants
            .iter()
            .find(|(member, _)| *member == MemberRef::person(person))
            .map(|(_, grants)| grants.clone())
            .filter(|grants| !grants.is_empty())?;
        let merged = state.lists.get(&person)?.merge();
        if !merged
            .active_members()
            .any(|m| m.device != me && merged.signs_for_person(&m.device))
        {
            return None;
        }
        let senior = state
            .replicas
            .get(space)?
            .roster()
            .state(&MemberRef::person(person))
            .map(|state| state.seniority.grant)
            .filter(|grant| named.contains(grant))?;
        let notice = self.platform().nonce::<NOTICE_ID_BYTES>().ok()?;
        Some(DeclineNotice {
            space: space.0,
            grants: named,
            senior,
            notice,
            person,
            device: me,
            expires_at: wall.saturating_add(NOTICE_LIFETIME),
        })
    }

    /// Writes a decline notice in the personal space, its own commit. A
    /// notice that fails to be written is not written later: the person's
    /// other devices go on holding the space.
    ///
    /// # Errors
    ///
    /// Those of writing a unit in the personal space.
    pub(crate) async fn send_notice(&self, notice: &DeclineNotice) -> Result<EventId> {
        let personal = self
            .lock()
            .await
            .personal_space
            .ok_or(crate::Error::UnknownSpace)?;
        self.write_system(personal, WELCOME_DECLINED, notice.sign(self.signer()))
            .await
    }

    /// Loads the `notice` records as the device opens (at-rest.md,
    /// "Tables", `notice`), deleting, in one commit, those that are spent.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn load_notices(&self) -> Result<()> {
        let mut state = self.lock().await;
        let reading = self.reading_now(&mut state);
        let mut batch = Batch::default();
        for (item, value) in state.vault.scan_device(Table::Notice).await? {
            let (TableValue::Notice(record), Ok(id)) =
                (value, <[u8; NOTICE_ID_BYTES]>::try_from(&item[..]))
            else {
                continue;
            };
            if spent(&record, reading) {
                state.vault.delete_device(&mut batch, Table::Notice, &id);
                continue;
            }
            state.notices.taken.insert(id, record);
        }
        state.vault.commit(batch).await
    }

    /// Forgets, as the device opens, each held space a `notice` record says
    /// taking its notice forgot, held no later than the record, as a
    /// restart between the notice's commit and the forget leaves (at-rest.md,
    /// "Tables", `notice`).
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn finish_notice_forgets(&self, state: &mut State) -> Result<()> {
        let spaces: Vec<EventId> = state
            .holding
            .spaces()
            .into_iter()
            .filter(|space| forgotten_by_notice(state, space))
            .collect();
        for space in spaces {
            let _ = self.take_held(state, &space);
            self.forget_in(state, &space).await?;
        }
        Ok(())
    }

    /// Takes the decline notices the personal space carries that the
    /// device has yet to read (admission.md, 3.10 Welcomes, "The person's
    /// other devices", "Taking"): the first time in a run, every one it
    /// carries; then those its replica accepted since. Each is checked and,
    /// once taken, acts in one commit with its `notice` record; a held
    /// space it forgets is told to the application once. A notice refused
    /// for a reason that can pass, and a unit the device cannot open yet,
    /// are kept for [`Self::take_notices_again`].
    ///
    /// # Errors
    ///
    /// The store's: the notices not taken yet stay queued.
    pub async fn take_notices(&self) -> Result<()> {
        self.take_notices_with(false).await
    }

    /// [`Self::take_notices`], and the units kept to read again, at most
    /// [`MAX_AGAIN`]: the maintenance pass's.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn take_notices_again(&self) -> Result<()> {
        self.take_notices_with(true).await
    }

    async fn take_notices_with(&self, again: bool) -> Result<()> {
        let mut state = self.lock().await;
        // Nothing to read: no lock held longer, no keyring built.
        if state.notices.scanned
            && state.notices.queued.is_empty()
            && (!again || state.notices.again.is_empty())
        {
            return Ok(());
        }
        let told = self.take_notices_in(&mut state, again).await;
        drop(state);
        let told = told?;
        for space in told {
            self.welcome_news(WelcomeNews::DeclinedElsewhere(space));
        }
        Ok(())
    }

    async fn take_notices_in(&self, state: &mut State, again: bool) -> Result<Vec<EventId>> {
        let Some(personal) = state.personal_space else {
            return Ok(Vec::new());
        };
        let Some(person) = state.person else {
            return Ok(Vec::new());
        };
        let Some(replica) = state.replicas.get(&personal) else {
            return Ok(Vec::new());
        };
        let mut ids: Vec<EventId> = if state.notices.scanned {
            std::mem::take(&mut state.notices.queued)
                .into_iter()
                .collect()
        } else {
            state.notices.queued.clear();
            state.notices.again.clear();
            replica
                .log()
                .map(|log| log.canonical().into_iter().collect())
                .unwrap_or_default()
        };
        if again {
            for id in std::mem::take(&mut state.notices.again) {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        state.notices.scanned = true;
        let (units, unopened) = replica.system_units_split(ids, WELCOME_DECLINED);
        for id in unopened {
            state.notices.again(id);
        }
        if units.is_empty() {
            return Ok(Vec::new());
        }
        let me = self.device_id();
        let merged = state
            .lists
            .get(&person)
            .map(crate::lists::PersonList::merge);
        let mut told = Vec::new();
        let mut room = None;
        for (n, (id, signed)) in units.iter().enumerate() {
            let reading = self.reading_now(state);
            // A notice that does not read, one whose ID is taken, and one
            // whose `expires_at` has passed are refused for good before any
            // signature is verified.
            let Ok(read) = DeclineNotice::read(signed) else {
                continue;
            };
            if state.notices.taken.contains_key(&read.notice)
                || reading.wall.is_some_and(|wall| wall > read.expires_at)
            {
                continue;
            }
            // No wall clock, no list of the person, or no room for a
            // record: read again later, unverified.
            let has_room = *room.get_or_insert_with(|| {
                state.notices.taken.len() - state.notices.spent(reading).len() < MAX_NOTICES
            });
            let (true, true, Some(merged)) = (reading.wall.is_some(), has_room, merged.as_ref())
            else {
                state.notices.again(*id);
                continue;
            };
            let taken = &state.notices.taken;
            let notice = match on_notice(signed, &me, &person, merged, reading.wall, |id| {
                taken.contains_key(id)
            }) {
                Ok(NoticeOutcome::Taken(notice)) => notice,
                Ok(NoticeOutcome::Skipped) => continue,
                Err(class) if passing(&class) => {
                    state.notices.again(*id);
                    continue;
                }
                Err(_) => continue,
            };
            match self.take_one(state, &notice, reading).await {
                Ok(space) => {
                    told.extend(space);
                    room_after_take(state, reading, &mut room);
                }
                Err(error) => {
                    // Read again at the next take.
                    state
                        .notices
                        .queued
                        .extend(units[n..].iter().map(|(id, _)| *id));
                    return Err(error);
                }
            }
        }
        Ok(told)
    }

    /// Takes one notice whose checks passed: in one commit, its `notice`
    /// record, saying what taking it did, the spent records deleted, and
    /// what the device's own state of the space calls for; then, for a held
    /// space, the forget. The space it forgot, for the application to
    /// hear.
    async fn take_one(
        &self,
        state: &mut State,
        notice: &DeclineNotice,
        reading: Reading,
    ) -> Result<Option<EventId>> {
        let me = self.device_id();
        let space = EventId(notice.space);
        let spent = state.notices.spent(reading);
        let now = reading.timeline;
        let standing = if state.holding.space(&space).is_some() {
            held_standing(state, &space, &me)
        } else if state.replicas.contains_key(&space) && !state.checking.contains_key(&space) {
            NoticeStanding::Kept
        } else {
            NoticeStanding::Other {
                holds: self.holds_unrequested(),
                expected: state.holding.expects(&space, now),
                entry: state.forgotten.get(&space).map(|entry| Listed {
                    grants: entry.grants.clone(),
                    welcomed: entry.welcomed.clone(),
                    noticed: entry.noticed,
                }),
            }
        };
        let effect = notice_effect(notice, &standing);
        let (entry, did): (Option<Entry>, Option<NoticeDid>) = match effect {
            NoticeEffect::Nothing => (None, None),
            NoticeEffect::Forget => (self.by_choice_entry(state, &space), Some(NoticeDid::Forgot)),
            NoticeEffect::List(grant) => (
                Some(Entry {
                    grants: vec![grant],
                    since: now,
                    welcomed: Vec::new(),
                    at_rest: !state.vault.is_memory_only(&space.0),
                    noticed: true,
                }),
                Some(NoticeDid::Listed),
            ),
        };
        let record = NoticeRecord {
            space: notice.space,
            grants: notice.grants.iter().map(|grant| grant.0).collect(),
            since: now,
            expires_at: notice.expires_at,
            did,
        };
        let mut batch = Batch::default();
        for id in &spent {
            state.vault.delete_device(&mut batch, Table::Notice, id);
        }
        state.vault.put_device(
            &mut batch,
            Table::Notice,
            &notice.notice,
            &TableValue::Notice(record.clone()),
        )?;
        let out = match &entry {
            Some(entry) => crate::forgotten::stage_entry(state, &mut batch, space, entry)?,
            None => Vec::new(),
        };
        state.vault.commit(batch).await?;
        for id in &spent {
            state.notices.taken.remove(id);
        }
        state.notices.taken.insert(notice.notice, record);
        if let Some(entry) = entry {
            crate::forgotten::apply_entry(state, space, entry, &out);
        }
        if effect != NoticeEffect::Forget {
            return Ok(None);
        }
        // Then the space goes, as an ignored one does. A space held for the
        // application holds no object of the application's. A forget a
        // store error cuts short is finished as the device next opens.
        let _ = self.take_held(state, &space);
        let carried = state.holding.carried(&space);
        if self.forget_in(state, &space).await.is_err() {
            for log in std::iter::once(space).chain(carried) {
                state.holding.remove(&log);
                state.checking.remove(&log);
                state.replicas.remove(&log);
                state.note_later_version(&log);
            }
        }
        Ok(Some(space))
    }
}

/// Whether there is room for a record after a take, which deleted the
/// spent ones and kept one.
fn room_after_take(state: &State, reading: Reading, room: &mut Option<bool>) {
    *room = Some(state.notices.taken.len() - state.notices.spent(reading).len() < MAX_NOTICES);
}

#[cfg(test)]
mod tests {
    use super::{MAX_AGAIN, Notices};
    use frasil_events::EventId;

    /// At most 256 units are kept to read again, the one kept longest out
    /// first, each once.
    #[test]
    fn the_units_read_again_are_bounded() {
        let id = |n: usize| {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(n as u64).to_be_bytes());
            EventId(id)
        };
        let mut notices = Notices::default();
        for n in 0..=MAX_AGAIN {
            notices.again(id(n));
        }
        notices.again(id(MAX_AGAIN));
        assert_eq!(notices.again.len(), MAX_AGAIN);
        assert_eq!(notices.again.front(), Some(&id(1)));
        assert_eq!(notices.again.back(), Some(&id(MAX_AGAIN)));
    }
}
