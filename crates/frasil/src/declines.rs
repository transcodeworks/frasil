//! Declined welcomes (admission.md, 3.10 Welcomes, "A declined welcome",
//! and 3.17 Leave requests, "At a decliner").
//!
//! - **Declining** ([`Engine::decline_held`]): from a space held for the
//!   application, the device signs a leave request for each member by which
//!   the roster reaches it, as a leaver does, whatever its level, and seals
//!   each to the other administering devices whose keys it holds, at most
//!   64, those that may remove the members first ([`sealing_set`]). In one
//!   commit it keeps a `declined` record of the space (at-rest.md,
//!   "Tables"), a deposit of each item at each peer the space's `peers`
//!   record names (none for an unhosted space), and the space's entry on
//!   the forgotten list; then it forgets the space as ignoring does. The
//!   record is of the device, not of the space's log, which goes.
//! - **Carrying** the requests is a leaver's: the deposits are attempted by
//!   the device's upkeep for up to 30 days, and the items are handed over
//!   each member connection with the device they are sealed to
//!   ([`Engine::leave_items_for`]). The upkeep also collects the device
//!   mailbox at the peers the record names ([`Engine::decline_peers`]),
//!   where an administering device leaves its answer.
//! - **Settling**: an acknowledgement from a device the record lists ends
//!   its request's items, and the decline is confirmed once each request
//!   had one ([`Engine::take_leave_done`]); 30 days after it declined, a
//!   decline still pending is unconfirmed ([`Engine::settle_declines`]).
//!   Either commit keeps the outcome and drops every item, key and
//!   deposit; the application hears it once. A settled decline is kept 30
//!   days more, so that it can be read ([`Engine::declines`]); at most
//!   [`MAX_DECLINES`] are kept.
//! - **Ending**: taking the space up, by any route, ends a pending decline
//!   ([`end_pending`]).
//! - **Telling the person's other devices**: a decline that includes a
//!   request for the person writes a decline notice in the personal space
//!   once it is committed, which the person's other devices take
//!   ([`crate::declined_elsewhere`]).

use crate::at_rest::Batch;
use crate::device::{Engine, State};
use crate::error::{Error, Result};
use crate::leave_done::KEEP_ITEMS;
use crate::leave_requests::{KeptDeposits, Sealed, deposits_of, named_grants, own_members};
use frasil_admission::leave::LeaveDone;
use frasil_crypto::device::{
    DeviceId, DeviceKeys, HybridKeys, IdentityKey, KeySource, KeysCommitment,
};
use frasil_events::EventId;
use frasil_space::MemberRef;
use frasil_store::tables::{
    DeclineOutcome, DeclinedDevice, DeclinedRecord, DeclinedRequest, MAX_LEFT_GRANTS, Table,
    TableValue,
};
use std::collections::{BTreeMap, BTreeSet};

/// The most declines a device keeps, pending and settled: past it, a new
/// decline takes out the settled one that settled first, and with this
/// many pending none is made.
pub const MAX_DECLINES: usize = 64;

/// How long a settled decline is kept, on the timeline from when it
/// settled: `mailbox_retention`, 30 days.
const KEEP_SETTLED: u64 = KEEP_ITEMS;

/// A decline the device keeps.
#[derive(Debug, Clone)]
pub(crate) struct Decline {
    /// Its record.
    pub(crate) record: DeclinedRecord,
    /// Whether the record is at rest: not for a space held in memory only.
    pub(crate) at_rest: bool,
    /// The deposits kept in memory for a space held in memory only: each
    /// ID with its item.
    pub(crate) unkept: Vec<([u8; 16], Vec<u8>)>,
}

impl Decline {
    /// Takes out the IDs of the deposits kept in memory whose item is one
    /// of `items`.
    fn take_unkept(&mut self, items: &BTreeSet<Vec<u8>>) -> Vec<[u8; 16]> {
        let (gone, kept) = std::mem::take(&mut self.unkept)
            .into_iter()
            .partition(|(_, item)| items.contains(item));
        self.unkept = kept;
        gone.into_iter().map(|(id, _)| id).collect()
    }

    /// Takes out the IDs of every deposit kept in memory.
    fn take_all_unkept(&mut self) -> Vec<[u8; 16]> {
        std::mem::take(&mut self.unkept)
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    }

    fn pending(&self) -> bool {
        self.record.settled.is_none()
    }

    /// The items the decline keeps.
    fn items(&self) -> BTreeSet<&[u8]> {
        self.record
            .requests
            .iter()
            .flat_map(|r| r.items.iter().map(|(_, item)| item.as_slice()))
            .collect()
    }
}

/// The declines a device keeps, by space.
#[derive(Debug, Default)]
pub(crate) struct Declines {
    pub(crate) by_space: BTreeMap<EventId, Decline>,
    /// The IDs of deposits kept in memory whose decline ended or settled,
    /// for the client to drop.
    pub(crate) ended_unkept: Vec<[u8; 16]>,
    /// The logs a decline's commit left at rest when forgetting them
    /// failed, by space: forgotten before anything takes the space up
    /// again or the decline settles ([`finish_forgets`]).
    pub(crate) unforgotten: BTreeMap<EventId, Vec<EventId>>,
}

/// When the pending decline of `space` was made, on the device's
/// timeline, if it has one.
pub(crate) fn pending_since(state: &State, space: &EventId) -> Option<u64> {
    state
        .declines
        .by_space
        .get(space)
        .filter(|d| d.pending())
        .map(|d| d.record.since)
}

/// Forgets the logs that declines' commits left at rest when forgetting
/// them failed, as the forget would have: then the device is as if each
/// had finished.
///
/// # Errors
///
/// The store's: what is left stays to be forgotten.
pub(crate) async fn finish_forgets(state: &mut State) -> Result<()> {
    while let Some((space, logs)) = state.declines.unforgotten.pop_first() {
        for (n, log) in logs.iter().enumerate() {
            if state.vault.has_log(&log.0)
                && let Err(error) = state.vault.forget(&log.0).await
            {
                state.declines.unforgotten.insert(space, logs[n..].to_vec());
                return Err(error);
            }
        }
    }
    Ok(())
}

/// How a decline stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeclineState {
    Pending,
    Confirmed,
    Unconfirmed,
}

/// What [`Engine::declines`] lists of a decline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeclineFacts {
    pub(crate) space: EventId,
    pub(crate) members: Vec<MemberRef>,
    pub(crate) state: DeclineState,
    /// Seconds of the device's timeline since it declined.
    pub(crate) declined_for: u64,
    /// Seconds since it settled, once it has.
    pub(crate) settled_for: Option<u64>,
}

/// News of a settled decline, for the application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settled {
    Confirmed(EventId),
    Unconfirmed(EventId),
}

/// The keys a `declined` record keeps of the devices its requests were
/// sealed to, by the listed device ID.
struct Listed(Vec<(DeviceId, DeviceKeys)>);

impl Listed {
    fn of(record: &DeclinedRecord) -> Self {
        Self(
            record
                .devices
                .iter()
                .filter_map(|d| {
                    let keys = HybridKeys::new(&d.mldsa, Some(&d.xwing)).ok()?;
                    Some((
                        DeviceId(d.device),
                        DeviceKeys {
                            ed: IdentityKey(d.ed),
                            keys,
                        },
                    ))
                })
                .collect(),
        )
    }
}

impl KeySource for Listed {
    fn hybrid_keys(&self, kc: &KeysCommitment) -> Option<HybridKeys> {
        self.0
            .iter()
            .find(|(_, keys)| keys.keys.commitment() == kc)
            .map(|(_, keys)| keys.keys.clone())
    }

    fn device_keys(&self, id: &DeviceId) -> Option<DeviceKeys> {
        self.0
            .iter()
            .find(|(device, _)| device == id)
            .map(|(_, keys)| keys.clone())
    }
}

/// Of `sealing`, the other administering devices with their keys, those a
/// decline of `members` seals to (admission.md, 3.10 Welcomes, "A declined
/// welcome"): all of them up to 64; past 64, first those that step 8 of
/// 3.17 Leave requests lets remove each member, then those that it lets
/// remove one of them, then the rest, each group by device ID. Ascending
/// by device ID.
pub(crate) fn sealing_set(
    roster: &frasil_space::Roster,
    members: &[MemberRef],
    sealing: Vec<(DeviceId, DeviceKeys)>,
) -> Vec<(DeviceId, DeviceKeys)> {
    let max = frasil_store::tables::MAX_LEAVE_ITEMS;
    if sealing.len() <= max {
        return sealing;
    }
    let candidates: Vec<BTreeSet<[u8; 32]>> = members
        .iter()
        .map(|member| {
            frasil_space::leave::leave_candidates(roster, member)
                .into_iter()
                .collect()
        })
        .collect();
    let mut ranked: Vec<(usize, (DeviceId, DeviceKeys))> = sealing
        .into_iter()
        .map(|(device, keys)| {
            let may = candidates.iter().filter(|c| c.contains(&device.0)).count();
            let group = if may == candidates.len() {
                0
            } else if may > 0 {
                1
            } else {
                2
            };
            (group, (device, keys))
        })
        .collect();
    ranked.sort_by_key(|(group, (device, _))| (*group, device.0));
    let mut chosen: Vec<(DeviceId, DeviceKeys)> =
        ranked.into_iter().take(max).map(|(_, kept)| kept).collect();
    chosen.sort_by_key(|(device, _)| device.0);
    chosen
}

/// A device as a `declined` record lists it.
fn listed(device: &DeviceId, keys: &DeviceKeys) -> Option<DeclinedDevice> {
    Some(DeclinedDevice {
        device: device.0,
        ed: keys.ed.0,
        mldsa: keys.keys.mldsa().to_vec(),
        xwing: keys.keys.xwing()?.to_vec(),
    })
}

/// Ends a pending decline of `space`, as taking the space up does: its
/// record and the deposits whose item is one of its go in one commit, and
/// its items are handed over no more. A settled decline stays. Logs a
/// decline left at rest are forgotten first ([`finish_forgets`]).
///
/// # Errors
///
/// The store's: then the decline stays.
pub(crate) async fn end_pending(state: &mut State, space: &EventId) -> Result<()> {
    finish_forgets(state).await?;
    let Some(decline) = state.declines.by_space.get(space).filter(|d| d.pending()) else {
        return Ok(());
    };
    let mut batch = Batch::default();
    for id in deposits_of(&state.vault, &decline.items()).await? {
        state.vault.delete_device(&mut batch, Table::Deposit, &id);
    }
    if decline.at_rest {
        state
            .vault
            .delete_device(&mut batch, Table::Declined, &space.0);
    }
    state.vault.commit(batch).await?;
    if let Some(mut gone) = state.declines.by_space.remove(space) {
        let unkept = gone.take_all_unkept();
        state.declines.ended_unkept.extend(unkept);
    }
    Ok(())
}

impl Engine {
    /// Declines a space held for the application (admission.md, 3.10
    /// Welcomes, "A declined welcome"): signs, from the held space's
    /// roster, a leave request for each member by which it reaches this
    /// device, whatever its level, seals each to the administering devices
    /// other than this one whose keys it holds ([`sealing_set`]), and in
    /// one commit keeps the decline's record, with `peers`, a deposit of
    /// each item at each of `peers` (none for an unhosted space), and the
    /// space's entry on the forgotten list; then forgets the space and each
    /// log held with it, as ignoring does. An earlier decline of the space
    /// is replaced, its deposits dropped in the same commit; past
    /// [`MAX_DECLINES`], the settled decline that settled first goes.
    /// Nothing is attempted here: the caller attempts the deposits, and
    /// the device's upkeep attempts again what is due. A space held in
    /// memory only keeps its decline in memory, and the deposits are the
    /// caller's to keep in memory.
    ///
    /// Once the decline's commit is made, the decline stands: a store
    /// error in forgetting the space after it is not returned. The space is
    /// then held no more in memory, and what is left of it at rest is
    /// forgotten before anything takes the space up again, before the
    /// decline settles, at the device's next upkeep, or as it next opens
    /// (at-rest.md, "Tables", `declined`).
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`] when `space` is not held. With the space
    /// still held and nothing signed or kept: [`Error::NotAllowed`] when
    /// the device holds no other administering device's keys, when the
    /// requests would name no grant or more than 64, and when 64 declines
    /// are pending; [`Error::Connection`] when `peers` is empty in a build
    /// that opens no member connection. The store's, from the decline's
    /// commit.
    pub(crate) async fn decline_held(
        &self,
        space: EventId,
        peers: &[String],
    ) -> Result<KeptDeposits> {
        let me = self.device_id();
        let mut state = self.lock().await;
        if state.holding.space(&space).is_none() {
            return Err(Error::UnknownSpace);
        }
        let first = self.read_timeline(&mut state).await?;
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let unhosted = replica.is_unhosted();
        let peers: &[String] = if unhosted { &[] } else { peers };
        if peers.is_empty() && !cfg!(feature = "iroh") {
            return Err(Error::Connection(
                "this device opens no member connection to hand the decline over, and knows no peer of the space to keep it for: nothing was signed, and the space stays held".into(),
            ));
        }
        let members = own_members(replica, &me, state.person);
        if members.is_empty() {
            return Err(Error::NotAllowed(
                "the held roster holds neither this device nor its person: there is nothing to decline",
            ));
        }
        let admins: Vec<DeviceId> = crate::leave_requests::administering(replica)
            .into_iter()
            .filter(|admin| *admin != me)
            .collect();
        let sealing: Vec<(DeviceId, DeviceKeys)> =
            crate::leave_requests::sealing_keys(&state, replica, &admins)
                .into_iter()
                .filter(|(_, keys)| keys.keys.xwing().is_some())
                .collect();
        let sealing = sealing_set(replica.roster(), &members, sealing);
        if sealing.is_empty() {
            return Err(Error::NotAllowed(
                "this device holds no administering device's keys to seal a leave request to: it signs none, and the space stays held",
            ));
        }
        let grants = named_grants(replica, members);
        let named: BTreeSet<[u8; 32]> = grants
            .iter()
            .flat_map(|(_, g)| g.iter().map(|grant| grant.0))
            .collect();
        if named.is_empty() {
            return Err(Error::NotAllowed(
                "the held roster names no grant in force for this device or its person: there is nothing to decline, and the space stays held",
            ));
        }
        if named.len() > MAX_LEFT_GRANTS {
            return Err(Error::NotAllowed(
                "these leave requests would name more grants than the 64 a decline keeps: the space stays held",
            ));
        }
        let pending = state
            .declines
            .by_space
            .iter()
            .filter(|(s, d)| **s != space && d.pending())
            .count();
        if pending >= MAX_DECLINES {
            return Err(Error::NotAllowed(
                "64 declines are pending: the space stays held until one is confirmed or unconfirmed",
            ));
        }
        // Past the bound, the settled decline that settled first goes.
        let others = state
            .declines
            .by_space
            .keys()
            .filter(|s| **s != space)
            .count();
        let evicted = (others >= MAX_DECLINES)
            .then(|| {
                state
                    .declines
                    .by_space
                    .iter()
                    .filter_map(|(s, d)| d.record.settled.map(|(_, at)| (at, *s)))
                    .filter(|(_, s)| *s != space)
                    .min()
                    .map(|(_, s)| s)
            })
            .flatten();
        // The notice the person's other devices take, written once the
        // decline is committed (admission.md, 3.10 Welcomes, "The person's
        // other devices").
        let notice = self.notice_for(&state, &space, &grants, first);
        let Sealed {
            ids,
            items,
            deposits,
            ..
        } = self.sign_and_seal(&space, grants, &sealing)?;
        let mut requests: Vec<DeclinedRequest> = ids
            .iter()
            .zip(items)
            .map(|((request, member), items)| DeclinedRequest {
                request: *request,
                member: crate::leave_done::member_of_record(member),
                items,
            })
            .collect();
        requests.sort_by_key(|r| r.request);
        let record = DeclinedRecord {
            requests,
            grants: named.into_iter().collect(),
            devices: sealing
                .iter()
                .filter_map(|(device, keys)| listed(device, keys))
                .collect(),
            since: first.timeline,
            settled: None,
            peers: peers.to_vec(),
        };
        let kept = self.deposits_at(peers, &deposits, first)?;
        let at_rest = state.vault.has_log(&space.0) && !state.vault.is_memory_only(&space.0);
        // The earlier decline of the space is replaced: the deposits of its
        // items go, at rest and in memory.
        let earlier = state.declines.by_space.get(&space);
        let mut dropped = match earlier {
            Some(earlier) => deposits_of(&state.vault, &earlier.items()).await?,
            None => Vec::new(),
        };
        let earlier_unkept: Vec<[u8; 16]> = earlier
            .map(|e| e.unkept.iter().map(|(id, _)| *id).collect())
            .unwrap_or_default();
        let earlier_at_rest = earlier.is_some_and(|e| e.at_rest);
        let entry = self.by_choice_entry(&mut state, &space);
        let mut batch = Batch::default();
        for id in &dropped {
            state.vault.delete_device(&mut batch, Table::Deposit, id);
        }
        if let Some(gone) = evicted
            && state
                .declines
                .by_space
                .get(&gone)
                .is_some_and(|d| d.at_rest)
        {
            state
                .vault
                .delete_device(&mut batch, Table::Declined, &gone.0);
        }
        if at_rest {
            state.vault.put_device(
                &mut batch,
                Table::Declined,
                &space.0,
                &TableValue::Declined(record.clone()),
            )?;
            for (id, deposit) in &kept {
                state.vault.put_device(
                    &mut batch,
                    Table::Deposit,
                    id,
                    &TableValue::Deposit(deposit.clone()),
                )?;
            }
        } else if earlier_at_rest {
            state
                .vault
                .delete_device(&mut batch, Table::Declined, &space.0);
        }
        let out = match &entry {
            Some(entry) => crate::forgotten::stage_entry(&state, &mut batch, space, entry)?,
            None => Vec::new(),
        };
        state.vault.commit(batch).await?;
        if let Some(entry) = entry {
            crate::forgotten::apply_entry(&mut state, space, entry, &out);
        }
        if let Some(gone) = evicted
            && let Some(mut gone) = state.declines.by_space.remove(&gone)
        {
            let unkept = gone.take_all_unkept();
            state.declines.ended_unkept.extend(unkept);
        }
        dropped.extend(earlier_unkept);
        state.declines.by_space.insert(
            space,
            Decline {
                record,
                at_rest,
                unkept: if at_rest {
                    Vec::new()
                } else {
                    kept.iter()
                        .map(|(id, deposit)| (*id, deposit.item.clone()))
                        .collect()
                },
            },
        );
        // Then the space goes, as an ignored one does. A space held for the
        // application holds no object of the application's.
        let _ = self.take_held(&mut state, &space);
        let carried = state.holding.carried(&space);
        if self.forget_in(&mut state, &space).await.is_err() {
            // The decline stands. The space is held no more, and what is
            // left of it at rest is forgotten later ([`finish_forgets`]),
            // or as the device next opens, its `declined` record pending
            // and not older than its hold.
            let mut left = Vec::new();
            for log in std::iter::once(space).chain(carried) {
                state.holding.remove(&log);
                state.checking.remove(&log);
                state.replicas.remove(&log);
                state.note_later_version(&log);
                if state.vault.has_log(&log.0) {
                    left.push(log);
                }
            }
            if !left.is_empty() {
                state.declines.unforgotten.insert(space, left);
            }
        }
        drop(state);
        // The decline stands whether the notice is written or not; one not
        // written is not written later.
        if let Some(notice) = notice {
            let _ = self.send_notice(&notice).await;
        }
        Ok(KeptDeposits {
            kept,
            at_rest,
            dropped,
        })
    }

    /// Loads the `declined` records as the device opens (at-rest.md,
    /// "Tables", `declined`). Nothing settles here: the device's upkeep
    /// settles, once the application can hear it.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn load_declines(&self) -> Result<()> {
        let mut state = self.lock().await;
        for (item, value) in state.vault.scan_device(Table::Declined).await? {
            let (TableValue::Declined(record), Ok(space)) =
                (value, <[u8; 32]>::try_from(&item[..]))
            else {
                continue;
            };
            state.declines.by_space.insert(
                EventId(space),
                Decline {
                    record,
                    at_rest: true,
                    unkept: Vec::new(),
                },
            );
        }
        Ok(())
    }

    /// Whether a held space is the hold a decline was made from, which the
    /// device has yet to forget, as a restart between the decline's commit
    /// and the forget leaves: its `declined` record is pending, the space
    /// was held no later than it declined, and every grant in force of the
    /// members by which its roster reaches the device, found as the
    /// decline found them, is one the record names (at-rest.md, "Tables",
    /// `declined`). A space held after a decline stays held: one held
    /// while a decline of it is pending is held later than the decline
    /// ([`Self::hold_in`]), and one held once it settled, as once the
    /// application took the space off the forgotten list, meets a decline
    /// no longer pending.
    pub(crate) fn declined_already(&self, state: &State, space: &EventId) -> bool {
        let Some(decline) = state.declines.by_space.get(space) else {
            return false;
        };
        let Some(hold) = state.holding.space(space) else {
            return false;
        };
        if !decline.pending() || hold.since > decline.record.since {
            return false;
        }
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        let members = own_members(replica, &self.device_id(), state.person);
        let grants: Vec<EventId> = named_grants(replica, members)
            .into_iter()
            .flat_map(|(_, grants)| grants)
            .collect();
        !grants.is_empty()
            && grants
                .iter()
                .all(|grant| decline.record.grants.contains(&grant.0))
    }

    /// The declines this device keeps, the one declined longest ago first.
    /// A settled decline kept 30 days since it settled is left out.
    pub(crate) async fn declines(&self) -> Vec<DeclineFacts> {
        let mut state = self.lock().await;
        let now = self.timeline_now(&mut state);
        let mut out: Vec<DeclineFacts> = state
            .declines
            .by_space
            .iter()
            .filter(|(_, d)| {
                d.record
                    .settled
                    .is_none_or(|(_, at)| now.saturating_sub(at) < KEEP_SETTLED)
            })
            .map(|(space, d)| DeclineFacts {
                space: *space,
                members: d
                    .record
                    .requests
                    .iter()
                    .map(|r| crate::leave_done::record_member_of(r.member))
                    .collect(),
                state: match d.record.settled {
                    None => DeclineState::Pending,
                    Some((DeclineOutcome::Confirmed, _)) => DeclineState::Confirmed,
                    Some((DeclineOutcome::Unconfirmed, _)) => DeclineState::Unconfirmed,
                },
                declined_for: now.saturating_sub(d.record.since),
                settled_for: d.record.settled.map(|(_, at)| now.saturating_sub(at)),
            })
            .collect();
        out.sort_by_key(|f| (u64::MAX - f.declined_for, f.space));
        out
    }

    /// The deposits kept in memory whose decline ended or settled, taken
    /// out, for the client to drop.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn take_ended_unkept(&self) -> Vec<[u8; 16]> {
        std::mem::take(&mut self.lock().await.declines.ended_unkept)
    }

    /// Whether a decline of `space`, pending or settled, names a request
    /// `request`: an acknowledgement of it is then the decline's to take,
    /// or to refuse as `UnknownRequest`.
    pub(crate) fn declines_request(state: &State, space: &EventId, request: &[u8; 16]) -> bool {
        state
            .declines
            .by_space
            .get(space)
            .is_some_and(|d| d.record.requests.iter().any(|r| r.request == *request))
    }

    /// Takes an acknowledgement of one of a decline's requests
    /// (admission.md, 3.17 Leave requests, "At a decliner"): steps 1 to 5,
    /// the `declined` record of `space` standing for the `leave` records and
    /// the roster. One that passes ends its request's items, with their
    /// deposits, in one commit; once each request had one, the decline is
    /// confirmed in that commit. Returns whether it was.
    ///
    /// # Errors
    ///
    /// `Malformed`, `UnsupportedVersion`, `UnknownRequest`, `NoHybridKey`,
    /// `BadSignature`; the store's. A refusal changes nothing.
    pub(crate) async fn take_decline_done(
        &self,
        state: &mut State,
        space: &EventId,
        signed: &[u8],
    ) -> Result<bool> {
        if !state.declines.by_space.contains_key(space) {
            return Err(Error::Class("UnknownRequest"));
        }
        // A decline settles only once what it forgets is forgotten.
        finish_forgets(state).await?;
        let Some(decline) = state.declines.by_space.get(space) else {
            return Err(Error::Class("UnknownRequest"));
        };
        let record = &decline.record;
        let pending = decline.pending();
        let done = LeaveDone::verify(
            signed,
            |named, request, device| {
                *named == space.0
                    && pending
                    && record
                        .requests
                        .iter()
                        .any(|r| r.request == *request && !r.items.is_empty())
                    && record.devices.iter().any(|d| d.device == device.0)
            },
            &(Listed::of(record), state.keys()),
            // Step 5 holds of each device the record lists: it stands for
            // the roster the device held when it declined.
            |_| true,
        )
        .map_err(Error::class)?;
        let mut record = record.clone();
        let at_rest = decline.at_rest;
        let mut ended = BTreeSet::new();
        for r in &mut record.requests {
            if r.request == done.request {
                ended.extend(r.items.drain(..).map(|(_, item)| item));
            }
        }
        let confirmed = record.requests.iter().all(|r| r.items.is_empty());
        if confirmed {
            let now = self.timeline_now(state);
            record.settled = Some((DeclineOutcome::Confirmed, now));
            record.devices.clear();
            record.peers.clear();
        }
        let items: BTreeSet<&[u8]> = ended.iter().map(Vec::as_slice).collect();
        let mut batch = Batch::default();
        for id in deposits_of(&state.vault, &items).await? {
            state.vault.delete_device(&mut batch, Table::Deposit, &id);
        }
        if at_rest {
            state.vault.put_device(
                &mut batch,
                Table::Declined,
                &space.0,
                &TableValue::Declined(record.clone()),
            )?;
        }
        state.vault.commit(batch).await?;
        if let Some(decline) = state.declines.by_space.get_mut(space) {
            decline.record = record;
            // The deposits kept in memory of the request acknowledged go
            // now, those of the others when theirs are.
            let unkept = decline.take_unkept(&ended);
            state.declines.ended_unkept.extend(unkept);
        }
        Ok(confirmed)
    }

    /// Settles the declines whose time is up, under the lock: one pending
    /// 30 days since it declined is unconfirmed, its items, keys and
    /// deposits gone in the commit that keeps the outcome; one settled 30
    /// days ago goes. Returns those that settled now.
    ///
    /// # Errors
    ///
    /// The store's: then nothing settles.
    pub(crate) async fn settle_declines_in(&self, state: &mut State) -> Result<Vec<Settled>> {
        // What a decline left to forget is forgotten first.
        finish_forgets(state).await?;
        let now = self.timeline_now(state);
        let unconfirmed: Vec<EventId> = state
            .declines
            .by_space
            .iter()
            .filter(|(_, d)| d.pending() && now.saturating_sub(d.record.since) >= KEEP_ITEMS)
            .map(|(space, _)| *space)
            .collect();
        let gone: Vec<EventId> = state
            .declines
            .by_space
            .iter()
            .filter(|(_, d)| {
                d.record
                    .settled
                    .is_some_and(|(_, at)| now.saturating_sub(at) >= KEEP_SETTLED)
            })
            .map(|(space, _)| *space)
            .collect();
        if unconfirmed.is_empty() && gone.is_empty() {
            return Ok(Vec::new());
        }
        let mut batch = Batch::default();
        let mut settled = Vec::new();
        let mut items: BTreeSet<Vec<u8>> = BTreeSet::new();
        for space in &unconfirmed {
            let decline = &state.declines.by_space[space];
            items.extend(decline.items().into_iter().map(<[u8]>::to_vec));
            let mut record = decline.record.clone();
            for r in &mut record.requests {
                r.items.clear();
            }
            record.devices.clear();
            record.peers.clear();
            record.settled = Some((DeclineOutcome::Unconfirmed, now));
            if decline.at_rest {
                state.vault.put_device(
                    &mut batch,
                    Table::Declined,
                    &space.0,
                    &TableValue::Declined(record.clone()),
                )?;
            }
            settled.push((*space, record));
        }
        let ending: BTreeSet<&[u8]> = items.iter().map(Vec::as_slice).collect();
        for id in deposits_of(&state.vault, &ending).await? {
            state.vault.delete_device(&mut batch, Table::Deposit, &id);
        }
        for space in &gone {
            if state.declines.by_space[space].at_rest {
                state
                    .vault
                    .delete_device(&mut batch, Table::Declined, &space.0);
            }
        }
        state.vault.commit(batch).await?;
        let mut news = Vec::new();
        for (space, record) in settled {
            if let Some(decline) = state.declines.by_space.get_mut(&space) {
                decline.record = record;
                let unkept = decline.take_all_unkept();
                state.declines.ended_unkept.extend(unkept);
            }
            news.push(Settled::Unconfirmed(space));
        }
        for space in gone {
            state.declines.by_space.remove(&space);
        }
        Ok(news)
    }

    /// [`Self::settle_declines_in`], then tells the application of each
    /// decline that settled: what the device's upkeep runs.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn settle_declines(&self) -> Result<()> {
        let news = {
            let mut state = self.lock().await;
            self.settle_declines_in(&mut state).await?
        };
        for settled in news {
            self.tell_settled(settled);
        }
        Ok(())
    }

    /// Tells the application that a decline settled, once.
    pub(crate) fn tell_settled(&self, settled: Settled) {
        self.welcome_news(match settled {
            Settled::Confirmed(space) => crate::device::WelcomeNews::DeclineConfirmed(space),
            Settled::Unconfirmed(space) => crate::device::WelcomeNews::DeclineUnconfirmed(space),
        });
    }

    /// The peers the pending declines name, each once, in the order the
    /// declines were made: where the device collects its device mailbox
    /// for their acknowledgements, whether or not it is connected there
    /// (admission.md, 3.10 Welcomes, "A declined welcome"). A decline 30
    /// days old is left out: it settles at the next upkeep.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn decline_peers(&self) -> Vec<String> {
        let mut state = self.lock().await;
        let now = self.timeline_now(&mut state);
        let mut pending: Vec<&Decline> = state
            .declines
            .by_space
            .values()
            .filter(|d| d.pending() && now.saturating_sub(d.record.since) < KEEP_ITEMS)
            .collect();
        pending.sort_by_key(|d| d.record.since);
        let mut out: Vec<String> = Vec::new();
        for peer in pending.iter().flat_map(|d| &d.record.peers) {
            if !out
                .iter()
                .any(|kept| crate::links::origin(kept) == crate::links::origin(peer))
            {
                out.push(peer.clone());
            }
        }
        out
    }

    /// The items of the pending declines sealed to `remote`, each with its
    /// space and request, but those 30 days old: what a member connection
    /// with `remote` hands over (admission.md, 3.10 Welcomes, "A declined
    /// welcome").
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) fn decline_items_for(
        state: &State,
        remote: &DeviceId,
        now: u64,
    ) -> Vec<crate::leave_done::Handing> {
        let mut out = Vec::new();
        for (space, decline) in &state.declines.by_space {
            if !decline.pending() || now.saturating_sub(decline.record.since) >= KEEP_ITEMS {
                continue;
            }
            for request in &decline.record.requests {
                if let Some((_, item)) = request.items.iter().find(|(d, _)| *d == remote.0) {
                    out.push(crate::leave_done::Handing {
                        space: *space,
                        request: request.request,
                        item: item.clone(),
                    });
                }
            }
        }
        out
    }
}
