//! Leave requests at a device (admission.md, 3.17 Leave requests).
//!
//! - **Leaving** ([`Engine::leave`]): a member that does not administer
//!   signs a leave request for its own device member, seals it to each
//!   administering device's device mailbox, sends it to them as an
//!   ephemeral message where the ephemeral channel is built in, and from
//!   then on seals nothing in the space (`Left`). The grants it named are
//!   kept as `state` key 4 first, so that `Left` outlasts a restart.
//! - **Acting on one** ([`Engine::take_leave_request`],
//!   [`Engine::take_mailbox_item`]): an administering device checks a
//!   request, steps 1 to 8, and once its rank delay has passed from its
//!   first sight of the request, removes the member in one roster event
//!   ([`Engine::act_on_leave_requests`], which the device's upkeep runs).
//!   The requests waiting for their delay
//!   ([`Engine::leave_requests_waiting`]) are kept in memory: after a
//!   restart, a request comes back when the device collects its device
//!   mailbox from the start again, as a fresh connection to a peer does,
//!   and its delay runs from that sight.

use crate::device::{Engine, State};
use crate::error::{Error, Result};
use crate::replica::Replica;
use frasil_admission::leave::{LeaveRequest, leave_trigger};
use frasil_base::errors::Class;
use frasil_base::time::Reading;
use frasil_crypto::device::{DeviceId, KeySource};
use frasil_events::EventId;
use frasil_space::leave::{LeaveClass, rank_delay};
use frasil_space::{Change, Level, MemberRef, MemberType};
use frasil_store::tables::{LogState, Table, TableValue};
use frasil_transport::mailbox;
use std::collections::{BTreeMap, BTreeSet};

/// A leave request an administering device has checked, waiting for its
/// rank delay.
#[derive(Debug, Clone)]
pub(crate) struct PendingLeave {
    /// The leaving member.
    pub member: MemberRef,
    /// Its delay, in seconds.
    pub delay: u64,
    /// This device's first sight of the request.
    pub first: Reading,
}

/// What a device keeps of leave requests besides its replicas.
#[derive(Debug, Default)]
pub(crate) struct LeaveState {
    /// The grants each leave request this device sent named, by space
    /// (`Left`, `state` key 4).
    pub left: BTreeMap<EventId, BTreeSet<EventId>>,
    /// Leave requests waiting for this device's rank delay, by space.
    pub waiting: BTreeMap<EventId, Vec<PendingLeave>>,
    /// Leave requests whose signer's keys this device did not hold yet
    /// (`NoHybridKey`, pending), by space: taken again at the next upkeep,
    /// once the keys may have arrived. At most [`PENDING_REQUESTS`].
    pub unverified: Vec<(EventId, Vec<u8>)>,
}

/// The most leave requests a device keeps while it waits for their
/// signers' keys.
const PENDING_REQUESTS: usize = 64;

/// What [`Engine::leave`] signed and sealed.
#[derive(Debug, Clone)]
pub struct Leaving {
    /// The signed leave request.
    pub signed: Vec<u8>,
    /// One item for each administering device: its device mailbox's
    /// address and the request sealed to it.
    pub deposits: Vec<([u8; 32], Vec<u8>)>,
    /// Whether the request went out on the ephemeral channel, on the
    /// member connections to administering devices open then
    /// (ext-ephemeral.md): sent, not known to have arrived.
    pub sent: bool,
}

/// The space a signed leave request names, if its request reads.
fn leave_space(signed: &[u8]) -> Option<EventId> {
    let value = frasil_base::cbor::decode(signed).ok()?;
    let record = value.as_map().ok()?.get(&1)?.as_bytes().ok()?;
    LeaveRequest::read(record).ok().map(|r| EventId(*r.space()))
}

/// The administering devices of a replica's view.
pub(crate) fn administering(replica: &Replica) -> Vec<DeviceId> {
    replica
        .devices()
        .into_iter()
        .filter(|(_, level)| *level == Level::Administer)
        .map(|(device, _)| device)
        .collect()
}

/// The administering devices' IDs as bytes, for the rank order.
pub(crate) fn ranked(administering: &[DeviceId]) -> Vec<[u8; 32]> {
    administering.iter().map(|device| device.0).collect()
}

/// A member's grants in force in a replica's merged roster.
fn grants_in_force(replica: &Replica, member: &MemberRef) -> Option<BTreeSet<EventId>> {
    replica
        .roster()
        .state(member)
        .map(|state| state.grants.clone())
}

impl Engine {
    /// Whether this device has left a space by request (admission.md, 3.17
    /// Leave requests, `Left`): a grant of it in force is among the grants
    /// a leave request it sent named.
    pub(crate) fn has_left(state: &State, space: &EventId, me: &DeviceId) -> bool {
        let Some(named) = state.leaves.left.get(space) else {
            return false;
        };
        state
            .replicas
            .get(space)
            .and_then(|replica| grants_in_force(replica, &MemberRef::device(*me)))
            .is_some_and(|in_force| in_force.iter().any(|g| named.contains(g)))
    }

    /// Before this device seals anything in a space: `Left` once it has
    /// sent a leave request for its membership (admission.md, 3.17 Leave
    /// requests), and with ext-guests.md the rest of the writer's decision.
    ///
    /// # Errors
    ///
    /// `Left`, and with ext-guests.md `SessionEnded`, `WindowElapsed` or
    /// `NotOnline`, as [`Error::Class`].
    pub(crate) async fn seal_check(&self, state: &mut State, space: &EventId) -> Result<()> {
        #[cfg(feature = "ext-guests")]
        return self.writer_check(state, space).await;
        #[cfg(not(feature = "ext-guests"))]
        {
            if Self::has_left(state, space, &self.device_id()) {
                return Err(Error::class(LeaveClass::Left));
            }
            Ok(())
        }
    }

    /// Leaves a space this device does not administer (admission.md, 3.17
    /// Leave requests): signs a leave request for its own device member,
    /// seals it to each administering device's device mailbox
    /// (transport.md, "Mailboxes") and sends it to them where the ephemeral
    /// channel is built in, and from then on seals nothing there (`Left`).
    /// With ext-guests.md, a space kept in memory only is forgotten at once.
    /// Returns the signed request and the mailbox items, which the caller
    /// deposits at the space's peers.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] for an administering device, which leaves by
    /// lowering itself, and for a device that is no device member of the
    /// space: a leave request names this device's own device member, so a
    /// device in the space only through its person sends none, and asks an
    /// administrator to remove it or forgets the space instead; `Left` and
    /// the writer's decision's classes; the store's.
    pub async fn leave(&self, space: EventId) -> Result<Leaving> {
        let me = self.device_id();
        let (signed, admins, deposits, forget) = {
            let mut state = self.lock().await;
            self.seal_check(&mut state, &space).await?;
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            let member = MemberRef::device(me);
            let level = replica
                .roster()
                .state(&member)
                .map(|s| s.level)
                .ok_or(Error::NotAllowed(
                    "this device is no device member of the space and sends no leave request: ask an administrator to remove it or its person, or forget the space",
                ))?;
            if level == Level::Administer {
                return Err(Error::NotAllowed(
                    "an administering device leaves by lowering itself",
                ));
            }
            let grants: Vec<EventId> = grants_in_force(replica, &member)
                .map(|g| g.into_iter().collect())
                .unwrap_or_default();
            let request = LeaveRequest {
                space: space.0,
                member,
                grants,
                request: self.platform().nonce::<16>()?,
                device: me,
            };
            let signed = request.sign(self.signer());
            let admins = administering(replica);
            let named = request.grants.clone();
            // One item for each administering device, sealed to the X-Wing
            // key its device ID commits to, from its grant or any source.
            let mut deposits = Vec::new();
            for admin in &admins {
                let Some(keys) = replica
                    .roster()
                    .state(&MemberRef::device(*admin))
                    .and_then(|s| s.keys.as_deref().cloned())
                    .or_else(|| state.keys().device_keys(admin))
                    .filter(|keys| keys.device_id() == *admin)
                else {
                    continue;
                };
                let randomness = self
                    .platform()
                    .draw::<{ frasil_crypto::wrap::ENCAPSULATION_RANDOMNESS }>()?;
                let item = mailbox::seal_leave_item_with(&signed, &keys, &randomness)
                    .map_err(Error::class)?;
                deposits.push((mailbox::address(mailbox::Kind::Device, &admin.0), item));
            }
            // ext-guests.md, "Nothing at rest": a space kept in memory only
            // goes when its leave request does.
            #[cfg(feature = "ext-guests")]
            let forget =
                replica.guest_facts().nothing_at_rest || state.vault.is_memory_only(&space.0);
            #[cfg(not(feature = "ext-guests"))]
            let forget = false;
            // Kept before the request leaves (`state` key 4), so that
            // `Left` outlasts a restart.
            self.keep_left(&mut state, space, named).await?;
            (signed, admins, deposits, forget)
        };
        #[cfg(feature = "ephemeral")]
        let sent = self
            .send_targeted(
                space,
                frasil_ephemeral::names::LEAVE_REQUEST,
                &admins,
                &signed,
            )
            .await
            .is_ok();
        #[cfg(not(feature = "ephemeral"))]
        let sent = {
            let _ = admins;
            false
        };
        #[cfg(feature = "ext-guests")]
        if forget {
            self.forget_with_grant_path(&space).await?;
        }
        #[cfg(not(feature = "ext-guests"))]
        let _ = forget;
        Ok(Leaving {
            signed,
            deposits,
            sent,
        })
    }

    /// Takes an item collected from this device's own device mailbox
    /// (transport.md, "Mailboxes", "Opening an item"): a leave request is
    /// checked as [`take_leave_request`](Engine::take_leave_request) does,
    /// for the space it names.
    ///
    /// # Errors
    ///
    /// The item's class (`UnknownContent` for any other content name); the
    /// leave request's.
    pub async fn take_mailbox_item(&self, item: &[u8]) -> Result<()> {
        let opened = mailbox::open_item(
            item,
            &self.device_id(),
            self.xwing_seed(),
            mailbox::content::implemented,
        )
        .map_err(Error::class)?;
        if opened.content != mailbox::content::LEAVE_REQUEST {
            return Err(Error::Class("UnknownContent"));
        }
        let space = leave_space(&opened.body).ok_or(Error::Class("Malformed"))?;
        self.take_leave_request(space, &opened.body).await
    }

    /// Takes a signed leave request at an administering device
    /// (admission.md, 3.17 Leave requests, steps 1 to 9, over the merged
    /// roster this device holds): one that passes waits for this device's
    /// rank delay from now, then
    /// [`act_on_leave_requests`](Engine::act_on_leave_requests) removes its
    /// member. A request taken again while it waits keeps its first sight.
    ///
    /// # Errors
    ///
    /// The class of the first step that fails; [`Error::UnknownSpace`].
    pub async fn take_leave_request(&self, space: EventId, signed: &[u8]) -> Result<()> {
        let me = self.device_id();
        let mut state = self.lock().await;
        let now = self.read_timeline(&mut state).await?;
        // 1 to 3: the maps, the signing device's keys, from any source and
        // checked by their hash, then the signature. Without the keys the
        // request is pending, and taken again at the next upkeep.
        if !state.replicas.contains_key(&space) {
            return Err(Error::UnknownSpace);
        }
        let verified = LeaveRequest::verify(signed, &state.keys());
        if let Err(class) = &verified
            && class.name() == "NoHybridKey"
        {
            let unverified = &mut state.leaves.unverified;
            if unverified.len() < PENDING_REQUESTS
                && !unverified.iter().any(|(s, r)| *s == space && r == signed)
            {
                unverified.push((space, signed.to_vec()));
            }
        }
        let request = verified.map_err(Error::class)?;
        let decision = {
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            let roster = replica.roster();
            // 4. The space.
            if request.space != space.0 {
                return Err(Error::class(LeaveClass::WrongSpace));
            }
            // 5. The member is in the merged roster.
            let member_state = roster
                .state(&request.member)
                .ok_or(Error::class(LeaveClass::NoSuchMember))?;
            // 6. The signing device is the member, or one its list vouches
            // for.
            let theirs = match request.member.kind {
                MemberType::Device => request.member.id == request.device.0,
                MemberType::Person => state
                    .lists
                    .get(&request.member.id)
                    .is_some_and(|list| list.merge().active(&request.device).is_some()),
                _ => false,
            };
            if !theirs {
                return Err(Error::class(LeaveClass::NotTheMember));
            }
            // 7. The grants in force.
            let named: BTreeSet<EventId> = request.grants.iter().copied().collect();
            if named != member_state.grants {
                return Err(Error::class(LeaveClass::Stale));
            }
            // 8. Not a device member at administer.
            if request.member.kind == MemberType::Device && member_state.level == Level::Administer
            {
                return Err(Error::class(LeaveClass::MemberAdministers));
            }
            // 9. The rank delay, with SHA-256 of the signed request.
            rank_delay(
                &space,
                &leave_trigger(signed),
                &ranked(&administering(replica)),
                &me.0,
                crate::maintenance::rotation_step(),
            )
            .map(|(_, delay)| (request.member, delay))
        };
        if let Some((member, delay)) = decision {
            let waiting = state.leaves.waiting.entry(space).or_default();
            if !waiting.iter().any(|l| l.member == member) {
                waiting.push(PendingLeave {
                    member,
                    delay,
                    first: now,
                });
            }
        }
        Ok(())
    }

    /// How many leave requests this device has checked in a space and
    /// holds, waiting for its rank delay (admission.md, 3.17 Leave
    /// requests, step 9), whose member is still in the merged roster it
    /// holds. They are held in memory only: a device opened again holds
    /// none until it takes them again, from its device mailbox or the
    /// ephemeral channel. A request still waiting for its signer's keys
    /// does not count.
    pub async fn leave_requests_waiting(&self, space: EventId) -> usize {
        let state = self.lock().await;
        let (Some(replica), Some(waiting)) =
            (state.replicas.get(&space), state.leaves.waiting.get(&space))
        else {
            return 0;
        };
        let roster = replica.roster();
        waiting
            .iter()
            .filter(|leave| roster.is_in(&leave.member))
            .count()
    }

    /// The leave requests due at this device in a space it administers
    /// (admission.md, 3.17 Leave requests, step 9), and with ext-guests.md
    /// the guests due by their session's expiry: once its rank delay has
    /// passed, every member due that is still in is removed in one roster
    /// event, which rotates. Returns that event.
    ///
    /// # Errors
    ///
    /// As [`Engine::sign_roster`].
    pub async fn act_on_leave_requests(&self, space: EventId) -> Result<Option<EventId>> {
        // Leave requests that waited for their signers' keys, taken again.
        let unverified: Vec<Vec<u8>> = {
            let mut state = self.lock().await;
            let (here, rest) = std::mem::take(&mut state.leaves.unverified)
                .into_iter()
                .partition(|(s, _)| *s == space);
            state.leaves.unverified = rest;
            here.into_iter().map(|(_, signed)| signed).collect()
        };
        for signed in unverified {
            let _ = self.take_leave_request(space, &signed).await;
        }
        let me = self.device_id();
        let due: Vec<MemberRef> = {
            let mut state = self.lock().await;
            let now = self.read_timeline(&mut state).await?;
            let Some(replica) = state.replicas.get(&space) else {
                return Ok(None);
            };
            if replica.level_of(&me) != Some(Level::Administer) {
                return Ok(None);
            }
            #[cfg(feature = "ext-guests")]
            let mut due = crate::guests::guests_due(replica, &space, &me, &now);
            #[cfg(not(feature = "ext-guests"))]
            let mut due: Vec<MemberRef> = Vec::new();
            let in_roster: BTreeSet<MemberRef> =
                replica.roster().members_in().map(|(m, _)| *m).collect();
            let waiting = state.leaves.waiting.entry(space).or_default();
            waiting.retain(|leave| in_roster.contains(&leave.member));
            for leave in waiting.iter() {
                if frasil_base::time::lower(&leave.first, &now) >= leave.delay
                    && !due.contains(&leave.member)
                {
                    due.push(leave.member);
                }
            }
            due
        };
        if due.is_empty() {
            return Ok(None);
        }
        let changes: Vec<Change> = due.into_iter().map(Change::remove).collect();
        self.sign_roster(space, changes).await.map(Some)
    }

    /// Keeps the grants a leave request names (admission.md, 3.17 Leave
    /// requests): in memory, and as `state` key 4 unless the space is kept
    /// in memory only.
    ///
    /// # Errors
    ///
    /// The store's.
    async fn keep_left(
        &self,
        state: &mut State,
        space: EventId,
        grants: Vec<EventId>,
    ) -> Result<()> {
        state
            .leaves
            .left
            .entry(space)
            .or_default()
            .extend(grants.iter().copied());
        if !state.vault.has_log(&space.0) || state.vault.is_memory_only(&space.0) {
            return Ok(());
        }
        let held = Self::held_log_state(&state.vault, &space).await?;
        let mut named: Vec<[u8; 32]> = state.leaves.left[&space].iter().map(|g| g.0).collect();
        named.sort_unstable();
        named.truncate(frasil_store::tables::MAX_LEFT_GRANTS);
        let value = frasil_store::leave::with_left(held.as_ref(), named);
        let mut batch = crate::at_rest::Batch::default();
        state
            .vault
            .put(&mut batch, &space.0, Table::State, &[], &value)?;
        state.vault.commit(batch).await
    }

    /// The log's `state` record, as held.
    pub(crate) async fn held_log_state(
        vault: &crate::at_rest::Vault,
        space: &EventId,
    ) -> Result<Option<LogState>> {
        Ok(vault
            .scan(&space.0, Table::State)
            .await?
            .into_iter()
            .find_map(|(_, value)| match value {
                TableValue::State(held) => Some(held),
                _ => None,
            }))
    }
}
