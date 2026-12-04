//! The forgotten list (admission.md, 3.10 Welcomes, "The forgotten list"):
//! the spaces this device forgot by its own choice while their rosters
//! granted it. A welcome brings such a space back only on a new admission
//! of the device: one that names an event the entry knows is refused with
//! nothing fetched, and one that rests on the grants the device forgot the
//! space under forgets it again, its event remembered. Each entry is kept
//! at rest as a `forgotten` record (at-rest.md, "Tables"), or in memory
//! for a space kept in memory only. An entry a decline notice made, for a
//! space the device did not hold, is marked until a welcome's check
//! confirms it, and bounded apart (admission.md, "The person's other
//! devices").

use crate::at_rest::Batch;
use crate::device::{Engine, State};
use crate::error::Result;
use crate::replica::Replica;
use frasil_admission::notice::Listed;
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::MemberRef;
use frasil_store::tables::{LogKind, MAX_FORGOTTEN_WELCOMED};
use frasil_store::{ForgottenRecord, Table, TableValue};
use std::collections::BTreeMap;

/// The most spaces the forgotten list holds that the device forgot
/// itself; past it, the one of those forgotten longest ago goes.
pub const MAX_FORGOTTEN: usize = 4_096;

/// The most entries a decline notice made that the list holds apart from
/// those; past it, the oldest of them goes, never an entry the device made
/// itself.
pub const MAX_FORGOTTEN_BY_NOTICE: usize = 256;

/// One space on the forgotten list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The grants by which the roster reached the device when it forgot
    /// the space, ascending.
    pub(crate) grants: Vec<EventId>,
    /// The timeline's `T` at which the device forgot it.
    pub(crate) since: u64,
    /// The events named by welcomes found to rest on those grants, oldest
    /// first.
    pub(crate) welcomed: Vec<EventId>,
    /// Whether its `forgotten` record is at rest: not for a space kept in
    /// memory only.
    pub(crate) at_rest: bool,
    /// Whether a decline notice made it, for a space the device did not
    /// hold, and no welcome's check has confirmed it since: its one grant
    /// is the notice's word, not the roster's.
    pub(crate) noticed: bool,
}

impl Entry {
    /// The entry as the notice rules read it.
    pub(crate) fn listed(&self) -> Listed {
        Listed {
            grants: self.grants.clone(),
            welcomed: self.welcomed.clone(),
            noticed: self.noticed,
        }
    }

    /// Whether a welcome naming `event` fails step 5 with nothing followed
    /// or fetched: the entry names it, and is not one a notice made that no
    /// welcome has confirmed, whose welcome is always checked.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn knows(&self, event: &EventId) -> bool {
        self.listed().fails_early(event)
    }

    fn record(&self) -> TableValue {
        TableValue::Forgotten(ForgottenRecord {
            grants: self.grants.iter().map(|grant| grant.0).collect(),
            since: self.since,
            welcomed: self.welcomed.iter().map(|event| event.0).collect(),
            noticed: self.noticed,
        })
    }
}

/// The forgotten list, by space.
#[derive(Debug, Default)]
pub(crate) struct Forgotten {
    entries: BTreeMap<EventId, Entry>,
}

impl Forgotten {
    /// The entry of a space.
    pub(crate) fn get(&self, space: &EventId) -> Option<&Entry> {
        self.entries.get(space)
    }

    /// The spaces on the list, the one forgotten longest ago first.
    fn by_age(&self) -> Vec<EventId> {
        self.by_age_of(|_| true)
    }

    /// The spaces on the list of one kind, made by a notice or not, the one
    /// forgotten longest ago first.
    fn by_age_of(&self, kind: impl Fn(&Entry) -> bool) -> Vec<EventId> {
        let mut spaces: Vec<(u64, EventId)> = self
            .entries
            .iter()
            .filter(|(_, entry)| kind(entry))
            .map(|(space, entry)| (entry.since, *space))
            .collect();
        spaces.sort();
        spaces.into_iter().map(|(_, space)| space).collect()
    }

    /// Puts an entry, and takes out the oldest past the bounds. Returns the
    /// spaces taken out, with whether their records were at rest.
    fn put(&mut self, space: EventId, entry: Entry) -> Vec<(EventId, bool)> {
        self.entries.insert(space, entry);
        self.trim(Some(space))
    }

    /// Takes out the oldest entries of each kind past its bound, never
    /// `keep`'s. Returns the spaces taken out, with whether their records
    /// were at rest.
    fn trim(&mut self, keep: Option<EventId>) -> Vec<(EventId, bool)> {
        let mut out = Vec::new();
        for noticed in [false, true] {
            let of_kind = self.by_age_of(|entry| entry.noticed == noticed);
            let over = of_kind.len().saturating_sub(bound(noticed));
            for oldest in of_kind
                .into_iter()
                .filter(|oldest| Some(*oldest) != keep)
                .take(over)
            {
                if let Some(entry) = self.entries.remove(&oldest) {
                    out.push((oldest, entry.at_rest));
                }
            }
        }
        out
    }
}

impl Forgotten {
    /// The entries putting one of `space` of the kind `noticed` takes out:
    /// the oldest of that kind past its bound, never `space`'s own, so an
    /// entry a notice made never takes out one the device made itself.
    fn out_for(&self, space: EventId, noticed: bool) -> Vec<EventId> {
        let of_kind = self.by_age_of(|other| other.noticed == noticed);
        let count = of_kind.iter().filter(|other| **other != space).count() + 1;
        let over = count.saturating_sub(bound(noticed));
        of_kind
            .into_iter()
            .filter(|oldest| *oldest != space)
            .take(over)
            .collect()
    }
}

/// The bound of one kind of entry: made by a notice, or by the device.
fn bound(noticed: bool) -> usize {
    if noticed {
        MAX_FORGOTTEN_BY_NOTICE
    } else {
        MAX_FORGOTTEN
    }
}

/// The grants by which a space's roster reaches this device, directly or
/// through its person: the most senior grant in force of each state
/// (roster.md, 3.2 The roster at a place), which a checkpoint's record
/// keeps by its ID and a change of level keeps. Ascending; empty when the
/// roster grants neither.
pub(crate) fn grants_reaching(
    replica: &Replica,
    device: &DeviceId,
    person: Option<[u8; 32]>,
) -> Vec<EventId> {
    let (device, person) = senior_grants(replica, device, person);
    let mut grants: Vec<EventId> = [device, person].into_iter().flatten().collect();
    grants.sort();
    grants.dedup();
    grants
}

/// The most senior grant in force of this device's own device member and
/// of its person in a space's roster, each `None` when the roster does not
/// grant it.
pub(crate) fn senior_grants(
    replica: &Replica,
    device: &DeviceId,
    person: Option<[u8; 32]>,
) -> (Option<EventId>, Option<EventId>) {
    let roster = replica.roster();
    (
        roster
            .state(&MemberRef::device(*device))
            .map(|state| state.seniority.grant),
        person
            .and_then(|person| roster.state(&MemberRef::person(person)))
            .map(|state| state.seniority.grant),
    )
}

impl Engine {
    /// Loads the forgotten list from the store as the device opens. First
    /// it forgets each log it followed only to check a welcome, which the
    /// load set aside: a check a restart cut short ends as one that failed
    /// (at-rest.md, "Tables", `log` kind 3). Then it deletes, in one
    /// commit, the record of a space whose log the device holds, but as a
    /// space held for the application, as a restart between the record's
    /// commit and the forget leaves (`forgotten`), and the oldest past the
    /// bound.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn load_forgotten(&self) -> Result<()> {
        let mut state = self.lock().await;
        for space in std::mem::take(&mut state.checked_at_open) {
            state.vault.forget(&space.0).await?;
        }
        let mut stale = Vec::new();
        for (item, value) in state.vault.scan_device(Table::Forgotten).await? {
            let (TableValue::Forgotten(record), Ok(space)) =
                (value, <[u8; 32]>::try_from(&item[..]))
            else {
                continue;
            };
            // A space held for the application keeps its entry until it is
            // accepted or ignored (admission.md, 3.10 Welcomes, "A welcome
            // held for the application").
            if state.vault.has_log(&space) && state.vault.log_kind(&space) != Some(LogKind::Held) {
                stale.push(item);
                continue;
            }
            let entry = Entry {
                grants: record.grants.into_iter().map(EventId).collect(),
                since: record.since,
                welcomed: record.welcomed.into_iter().map(EventId).collect(),
                at_rest: true,
                noticed: record.noticed,
            };
            state.forgotten.entries.insert(EventId(space), entry);
        }
        let out = state.forgotten.trim(None);
        stale.extend(out.into_iter().map(|(space, _)| space.0.to_vec()));
        if !stale.is_empty() {
            let mut batch = Batch::default();
            for item in &stale {
                state
                    .vault
                    .delete_device(&mut batch, Table::Forgotten, item);
            }
            state.vault.commit(batch).await?;
        }
        Ok(())
    }

    /// Forgets a space by the application's choice (at-rest.md,
    /// "Forgetting a log, and re-keying"), first putting it on the
    /// forgotten list when its roster still grants this device, directly
    /// or through its person, with the grants it does so by
    /// (admission.md, 3.10 Welcomes, "The forgotten list"). A space kept
    /// in memory only has its entry in memory only.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn forget_by_choice(&self, space: &EventId) -> Result<()> {
        {
            let mut state = self.lock().await;
            self.list_by_choice_in(&mut state, space).await?;
        }
        self.forget_space(space).await
    }

    /// Puts `space` on the forgotten list as [`Self::forget_by_choice`]
    /// does before it forgets the space, by `state`, when its roster still
    /// grants this device: with the grants it does so by, and the events
    /// the space's entry remembered, if it had one, as a space held for the
    /// application keeps (admission.md, 3.10 Welcomes, "A welcome held for
    /// the application"), but those among the grants, the oldest out past
    /// 16.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn list_by_choice_in(&self, state: &mut State, space: &EventId) -> Result<()> {
        match self.by_choice_entry(state, space) {
            Some(entry) => put_entry(state, *space, entry).await,
            None => Ok(()),
        }
    }

    /// The entry [`Self::list_by_choice_in`] puts for `space`, by `state`:
    /// none when its roster no longer grants this device.
    pub(crate) fn by_choice_entry(&self, state: &mut State, space: &EventId) -> Option<Entry> {
        let me = self.device_id();
        let grants = state
            .replicas
            .get(space)
            .filter(|replica| replica.log().is_some())
            .map(|replica| grants_reaching(replica, &me, state.person))
            .unwrap_or_default();
        if grants.is_empty() {
            return None;
        }
        let since = self.timeline_now(state);
        let at_rest = !state.vault.is_memory_only(&space.0);
        let mut welcomed: Vec<EventId> = state
            .forgotten
            .get(space)
            .map(|entry| entry.welcomed.clone())
            .unwrap_or_default();
        welcomed.retain(|event| !grants.contains(event));
        let over = welcomed.len().saturating_sub(MAX_FORGOTTEN_WELCOMED);
        welcomed.drain(..over);
        Some(Entry {
            grants,
            since,
            welcomed,
            at_rest,
            noticed: false,
        })
    }

    /// Whether a welcome for `space` naming `event` is refused with
    /// nothing followed or fetched: the space is on the forgotten list,
    /// and its entry names the event, among its grants or the events it
    /// remembers.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn forgotten_knows(&self, space: &EventId, event: &EventId) -> bool {
        self.lock()
            .await
            .forgotten
            .get(space)
            .is_some_and(|entry| entry.knows(event))
    }

    /// Takes a space off the forgotten list. Whether it was on it.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn unforget(&self, space: &EventId) -> Result<bool> {
        take_off(&mut *self.lock().await, space).await
    }

    /// The spaces on the forgotten list, the one forgotten longest ago
    /// first. A space the device holds again is left out; one it follows
    /// only to check a welcome is not held.
    pub async fn forgotten_spaces(&self) -> Vec<EventId> {
        let state = self.lock().await;
        state
            .forgotten
            .by_age()
            .into_iter()
            .filter(|space| {
                !state.replicas.contains_key(space) || state.checking.contains_key(space)
            })
            .collect()
    }

    /// The events the forgotten list's entry of `space` names: its grants,
    /// then the events it remembers. For tests.
    #[doc(hidden)]
    pub async fn forgotten_entry(&self, space: &EventId) -> Option<(Vec<EventId>, Vec<EventId>)> {
        self.lock()
            .await
            .forgotten
            .get(space)
            .map(|entry| (entry.grants.clone(), entry.welcomed.clone()))
    }
}

/// Takes `space` off the forgotten list, its record deleted, and ends a
/// pending decline of it. Whether it was on it.
///
/// # Errors
///
/// The store's.
pub(crate) async fn take_off(state: &mut State, space: &EventId) -> Result<bool> {
    // A space taken up ends a pending decline of it (admission.md, 3.10
    // Welcomes, "A declined welcome").
    crate::declines::end_pending(state, space).await?;
    let Some(entry) = state.forgotten.entries.remove(space) else {
        return Ok(false);
    };
    if entry.at_rest {
        let mut batch = Batch::default();
        state
            .vault
            .delete_device(&mut batch, Table::Forgotten, &space.0);
        state.vault.commit(batch).await?;
    }
    Ok(true)
}

/// Drops `space`'s entry from memory, if it has one, once a commit deleted
/// its record: a space held for the application was accepted in that
/// commit.
pub(crate) fn drop_entry(state: &mut State, space: &EventId) {
    state.forgotten.entries.remove(space);
}

/// The entry of `space` remembers `event`, a welcome's found to rest on
/// the grants the space was forgotten under, the oldest out past 16. An
/// entry a notice made is confirmed so, and counts as the device's own
/// from then on.
///
/// # Errors
///
/// The store's.
pub(crate) async fn remember_in(state: &mut State, space: &EventId, event: EventId) -> Result<()> {
    let Some(mut entry) = state.forgotten.get(space).cloned() else {
        return Ok(());
    };
    let confirmed = std::mem::take(&mut entry.noticed);
    if entry.grants.contains(&event) || entry.welcomed.contains(&event) {
        if !confirmed {
            return Ok(());
        }
    } else {
        entry.welcomed.push(event);
        let over = entry.welcomed.len().saturating_sub(MAX_FORGOTTEN_WELCOMED);
        entry.welcomed.drain(..over);
    }
    put_entry(state, *space, entry).await
}

/// Stages, in `batch`, `entry` for `space`, at rest unless it is kept in
/// memory, with the deletion of those the bound would take out: for a
/// commit that keeps it with other records. Returns the spaces taken out,
/// for [`apply_entry`] once the commit is made.
///
/// # Errors
///
/// The store's.
pub(crate) fn stage_entry(
    state: &State,
    batch: &mut Batch,
    space: EventId,
    entry: &Entry,
) -> Result<Vec<EventId>> {
    let entries = &state.forgotten.entries;
    let out = state.forgotten.out_for(space, entry.noticed);
    for gone in &out {
        if entries.get(gone).is_some_and(|entry| entry.at_rest) {
            state.vault.delete_device(batch, Table::Forgotten, &gone.0);
        }
    }
    if entry.at_rest {
        state
            .vault
            .put_device(batch, Table::Forgotten, &space.0, &entry.record())?;
    }
    Ok(out)
}

/// Puts `entry` for `space` in memory, and takes out `out`, once the
/// commit [`stage_entry`] staged them in is made.
pub(crate) fn apply_entry(state: &mut State, space: EventId, entry: Entry, out: &[EventId]) {
    for gone in out {
        state.forgotten.entries.remove(gone);
    }
    state.forgotten.entries.insert(space, entry);
}

/// Puts `entry` for `space`, at rest unless it is kept in memory, with the
/// deletion of those the bound takes out, in one commit.
async fn put_entry(state: &mut State, space: EventId, entry: Entry) -> Result<()> {
    let at_rest = entry.at_rest;
    let record = entry.record();
    let out = state.forgotten.put(space, entry);
    let mut batch = Batch::default();
    for (gone, kept) in out {
        if kept {
            state
                .vault
                .delete_device(&mut batch, Table::Forgotten, &gone.0);
        }
    }
    if at_rest {
        state
            .vault
            .put_device(&mut batch, Table::Forgotten, &space.0, &record)?;
    }
    state.vault.commit(batch).await
}

#[cfg(test)]
mod tests {
    use super::{Entry, Forgotten, MAX_FORGOTTEN, MAX_FORGOTTEN_BY_NOTICE};
    use frasil_events::EventId;

    fn entry(since: u64) -> Entry {
        Entry {
            grants: vec![EventId([1; 32])],
            since,
            welcomed: Vec::new(),
            at_rest: true,
            noticed: false,
        }
    }

    /// The list holds 4,096 spaces: one more takes out the one forgotten
    /// longest ago, by `T` then by space ID (admission.md, "The forgotten
    /// list").
    #[test]
    fn the_list_is_bounded_oldest_out() {
        let mut list = Forgotten::default();
        for n in 0..MAX_FORGOTTEN {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(n as u64).to_be_bytes());
            assert!(list.put(EventId(id), entry(100 + n as u64)).is_empty());
        }
        let newest = EventId([0xff; 32]);
        let out = list.put(newest, entry(1_000_000));
        assert_eq!(out, vec![(EventId([0; 32]), true)]);
        assert_eq!(list.entries.len(), MAX_FORGOTTEN);
        assert!(list.get(&newest).is_some());
        // An entry put again in place takes nothing out.
        assert!(list.put(newest, entry(1_000_001)).is_empty());
    }

    fn noticed(since: u64) -> Entry {
        Entry {
            noticed: true,
            ..entry(since)
        }
    }

    fn space(n: u64, tag: u8) -> EventId {
        let mut id = [tag; 32];
        id[..8].copy_from_slice(&n.to_be_bytes());
        EventId(id)
    }

    /// Entries a notice made are bounded apart, at 256, the oldest of them
    /// out first: a flood of them never takes out an entry the device made
    /// itself, and the device's own entries take out none of them.
    #[test]
    fn entries_a_notice_made_are_bounded_apart() {
        let mut list = Forgotten::default();
        for n in 0..MAX_FORGOTTEN as u64 {
            assert!(list.put(space(n, 0), entry(1_000 + n)).is_empty());
        }
        for n in 0..MAX_FORGOTTEN_BY_NOTICE as u64 {
            assert!(list.put(space(n, 1), noticed(n)).is_empty(), "apart");
        }
        // Older than every entry, and still only the oldest noticed goes.
        for n in 0..4_096_u64 {
            let out = list.put(space(n, 2), noticed(500 + n));
            assert_eq!(out.len(), 1);
            assert!(!list.entries.contains_key(&out[0].0));
            assert!(out[0].0.0[31] != 0, "never one of the device's own");
        }
        let own = list.entries.values().filter(|e| !e.noticed).count();
        let by_notice = list.entries.values().filter(|e| e.noticed).count();
        assert_eq!((own, by_notice), (MAX_FORGOTTEN, MAX_FORGOTTEN_BY_NOTICE));
        // One of the device's own takes out its own kind's oldest only.
        let out = list.put(space(9, 3), entry(9_999_999));
        assert_eq!(out, vec![(space(0, 0), true)]);
        assert_eq!(list.out_for(space(10, 3), false), vec![space(1, 0)]);
        assert_eq!(list.out_for(space(10, 4), true).len(), 1);
        assert!(list.out_for(space(9, 3), false).is_empty(), "in place");
    }

    /// Loaded as the device opens, the records are put in unsorted and the
    /// bound applied once: the oldest past 4,096 go, whatever their order.
    #[test]
    fn a_load_past_the_bound_trims_the_oldest_once() {
        let mut list = Forgotten::default();
        for n in (0..=MAX_FORGOTTEN as u64).rev() {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&n.to_be_bytes());
            list.entries.insert(EventId(id), entry(100 + n));
        }
        let out = list.trim(None);
        assert_eq!(out, vec![(EventId([0; 32]), true)]);
        assert_eq!(list.entries.len(), MAX_FORGOTTEN);
        assert!(list.trim(None).is_empty());
    }
}
