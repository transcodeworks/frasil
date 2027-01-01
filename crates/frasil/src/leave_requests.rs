//! Leave requests at a device (admission.md, 3.17 Leave requests).
//!
//! - **Leaving** ([`Engine::leave`]): a device that does not administer
//!   signs a leave request for its own device member and one for its
//!   person, each that the roster holds, seals them to each administering
//!   device's device mailbox, sends them to them as ephemeral messages
//!   where the ephemeral channel is built in, and from then on, while it
//!   is below `administer`, seals nothing in the space (`Left`). The
//!   grants they named, at most 64, are kept as `state` key 4 first, so
//!   that `Left` outlasts a restart.
//! - **Acting on one** ([`Engine::take_leave_request`],
//!   [`Engine::take_mailbox_item`]): an administering device checks a
//!   request, steps 1 to 8; one that roster.md lets remove the member is a
//!   candidate, and keeps one waiting request for each member. Once its
//!   rank delay over the request's candidates has passed from its first
//!   sight of the request, it checks steps 5 to 8 again and removes the
//!   member, both under the lock it signs under
//!   ([`Engine::act_on_leave_requests`], which the device's upkeep runs).
//!   A device that does not administer keeps nothing. The requests
//!   waiting for their delay ([`Engine::leave_requests_waiting`]) are kept
//!   in memory: after a restart, a request comes back when the device
//!   collects its device mailbox from the start again, as a fresh
//!   connection to a peer does, and its delay runs from that sight.
//! - **A request it cannot verify yet**: an administering device that does
//!   not hold the signing device's keys (step 2, `NoHybridKey`) keeps the
//!   request in memory and takes it again at each upkeep, at most 64 of
//!   them, at most 16 for one space, each for at most 10 minutes from its
//!   first sight; past a bound the oldest goes. One dropped comes back only
//!   from its device mailbox item, as after a restart.

use crate::device::{Engine, State};
use crate::error::{Error, Result};
use crate::replica::Replica;
use frasil_admission::leave::{LeaveRequest, UnverifiedLeaveRequest, leave_trigger};
use frasil_base::errors::Class;
use frasil_base::time::Reading;
use frasil_crypto::device::{DeviceId, KeySource};
use frasil_events::EventId;
use frasil_space::leave::{LeaveClaim, check_claim, leave_candidates};
use frasil_space::leave::{LeaveClass, rank_delay};
use frasil_space::{Change, Level, MemberRef};
use frasil_store::DepositRecord;
use frasil_store::tables::{LogState, Table, TableValue};
use frasil_transport::mailbox;
use std::collections::{BTreeMap, BTreeSet};

/// A leave request an administering device has checked, waiting for its
/// rank delay: what steps 5 to 8 read, so that they run again when it
/// comes due (admission.md, 3.17 Leave requests, "When it signs").
#[derive(Debug, Clone)]
pub(crate) struct PendingLeave {
    /// The request: its member, the grants it names and its signing device.
    pub request: LeaveRequest,
    /// Its trigger, SHA-256 of the signed request.
    pub trigger: [u8; 32],
    /// This device's first sight of the request.
    pub first: Reading,
}

/// What a device keeps of leave requests besides its replicas.
#[derive(Debug, Default)]
pub(crate) struct LeaveState {
    /// The grants each leave request this device sent named, by space
    /// (`Left`, `state` key 4).
    pub left: BTreeMap<EventId, BTreeSet<EventId>>,
    /// The IDs of the deposits of the last leave requests this device made
    /// in each space since it opened, so that asking again drops those
    /// still kept, at rest or in memory. Those kept at rest before a
    /// restart are found by their items, which the `leave` records keep.
    pub kept: BTreeMap<EventId, Vec<[u8; 16]>>,
    /// Leave requests waiting for this device's rank delay, by space: at
    /// most one for each member.
    pub waiting: BTreeMap<EventId, Vec<PendingLeave>>,
    /// Leave requests whose signer's keys this device did not hold yet
    /// (step 2, `NoHybridKey`), oldest first: taken again at each upkeep,
    /// once the keys may have arrived. At most [`PENDING_REQUESTS`], at
    /// most [`PENDING_PER_SPACE`] for one space, each for at most
    /// [`PENDING_LIFETIME`].
    pub unverified: Vec<Unverified>,
    /// The leave requests this device sent in each space since it last
    /// asked there, with their `leave` records: the items it hands over
    /// member connections, or that each was acted on
    /// ([`crate::leave_done`]).
    pub sent: BTreeMap<EventId, Vec<crate::leave_done::Sent>>,
    /// The answers this device keeps to send, as an administering device
    /// ([`crate::leave_done`]).
    pub answers: crate::leave_done::Answers,
}

/// A leave request whose signing device's keys this device did not hold
/// when it took it (admission.md, 3.17 Leave requests, step 2).
#[derive(Debug, Clone)]
pub(crate) struct Unverified {
    /// The space it was taken for.
    pub space: EventId,
    /// The signed request.
    pub signed: Vec<u8>,
    /// This device's first sight of it.
    pub first: Reading,
}

/// The most leave requests a device keeps while it waits for their
/// signers' keys (admission.md, 3.17 Leave requests, step 2).
const PENDING_REQUESTS: usize = 64;

/// The most of them for one space, so that the requests of one space do
/// not push out another's.
const PENDING_PER_SPACE: usize = 16;

/// How long, on its timeline from its first sight, a device keeps a leave
/// request waiting for its signer's keys: `welcome_check_limit`
/// (overview.md, "Every timer").
const PENDING_LIFETIME: u64 = crate::received::WELCOME_CHECK_LIMIT.as_secs();

/// Drops the leave requests waiting for their signers' keys whose space
/// this device no longer holds, or that it has kept for
/// [`PENDING_LIFETIME`].
fn drop_stale_unverified(state: &mut State, now: &Reading) {
    let replicas = &state.replicas;
    state.leaves.unverified.retain(|kept| {
        replicas.contains_key(&kept.space)
            && frasil_base::time::lower(&kept.first, now) < PENDING_LIFETIME
    });
}

/// Keeps a leave request that waits for its signer's keys, from its first
/// sight `now`, unless it is kept already: past [`PENDING_PER_SPACE`] the
/// space's oldest goes, and past [`PENDING_REQUESTS`] the oldest of all.
fn keep_unverified(state: &mut State, space: EventId, signed: &[u8], now: Reading) {
    drop_stale_unverified(state, &now);
    let unverified = &mut state.leaves.unverified;
    if unverified
        .iter()
        .any(|kept| kept.space == space && kept.signed == signed)
    {
        return;
    }
    if unverified.iter().filter(|kept| kept.space == space).count() >= PENDING_PER_SPACE {
        if let Some(oldest) = unverified.iter().position(|kept| kept.space == space) {
            unverified.remove(oldest);
        }
    } else if unverified.len() >= PENDING_REQUESTS {
        unverified.remove(0);
    }
    unverified.push(Unverified {
        space,
        signed: signed.to_vec(),
        first: now,
    });
}

/// What [`Engine::leave`] signed and sealed.
#[derive(Debug, Clone)]
pub struct Leaving {
    /// The signed leave requests: one for this device's own device member
    /// and one for its person, each that the roster holds, in that order.
    pub signed: Vec<Vec<u8>>,
    /// One item for each request and administering device: its device
    /// mailbox's address and the request sealed to it.
    pub deposits: Vec<([u8; 32], Vec<u8>)>,
    /// Whether every request went out on the ephemeral channel, on the
    /// member connections to administering devices open then
    /// (ext-ephemeral.md): sent, not known to have arrived.
    pub sent: bool,
}

/// The deposits [`Engine::leave_via`] kept to go with a leave request.
#[derive(Debug, Default)]
#[cfg_attr(
    not(any(feature = "server", feature = "iroh", feature = "server-socket")),
    allow(dead_code)
)]
pub(crate) struct KeptDeposits {
    /// One for each item and peer the caller named, under its ID: at rest
    /// in the commit that keeps `Left`, or for the caller to keep in
    /// memory when `at_rest` is false.
    pub kept: Vec<([u8; 16], DepositRecord)>,
    /// Whether `kept` is at rest: only when `Left` is, as `state` key 4.
    pub at_rest: bool,
    /// The IDs of the deposits of this device's earlier request in the
    /// space, dropped at rest in the same commit: the caller drops those
    /// it keeps in memory.
    pub dropped: Vec<[u8; 16]>,
}

/// The space a signed leave request names, if its request reads.
fn leave_space(signed: &[u8]) -> Option<EventId> {
    read_leave(signed).map(|r| EventId(*r.space()))
}

/// A signed leave request's request, read without its signature, to
/// route it: its space and its signing device.
pub(crate) fn read_leave(signed: &[u8]) -> Option<UnverifiedLeaveRequest> {
    let value = frasil_base::cbor::decode(signed).ok()?;
    let record = value.as_map().ok()?.get(&1)?.as_bytes().ok()?;
    LeaveRequest::read(record).ok()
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

/// The administering devices' IDs as bytes, for the rank order of a due
/// guest (ext-guests.md).
#[cfg(feature = "ext-guests")]
pub(crate) fn ranked(administering: &[DeviceId]) -> Vec<[u8; 32]> {
    administering.iter().map(|device| device.0).collect()
}

/// "Leave requests", steps 4 to 8, at the administering device `me`,
/// against the merged roster and the persons' lists it holds now.
fn check_request(
    state: &State,
    space: &EventId,
    replica: &Replica,
    request: &LeaveRequest,
    me: &DeviceId,
) -> std::result::Result<(), LeaveClass> {
    let claim = LeaveClaim {
        space: &request.space,
        member: &request.member,
        grants: &request.grants,
        device: &request.device.0,
    };
    // 6: an active device or passkey member of the person's merged list,
    // not forked and not waiting.
    let signs_for = |person: &[u8; 32], device: &[u8; 32]| {
        state
            .lists
            .get(person)
            .is_some_and(|list| list.merge().signs_for_person(&DeviceId(*device)))
    };
    check_claim(space, replica.roster(), &claim, &me.0, signs_for)
}

/// Whether this device's leave of `space` forgets the space at once
/// (ext-guests.md, "Nothing at rest"): its grant carries
/// `frasil.nothing-at-rest`, or it keeps the space in memory only.
fn forgets_on_leave(state: &State, space: &EventId) -> bool {
    #[cfg(feature = "ext-guests")]
    {
        state
            .replicas
            .get(space)
            .is_some_and(|replica| replica.guest_facts().nothing_at_rest)
            || state.vault.is_memory_only(&space.0)
    }
    #[cfg(not(feature = "ext-guests"))]
    {
        let _ = (state, space);
        false
    }
}

impl Engine {
    /// Whether this device's leave of `space` forgets the space at once,
    /// keeping nothing of its requests to hand over later (ext-guests.md,
    /// "Nothing at rest"), as [`Engine::leave`] decides it.
    pub(crate) async fn forgets_on_leave(&self, space: &EventId) -> bool {
        forgets_on_leave(&*self.lock().await, space)
    }
}

/// Steps 5, 7 and 8 again, and the side of the partition, against the
/// replica a removal is signed over: what [`Engine::act_on_leave_requests`]
/// checks under the lock it signs under. Step 6 was checked when the
/// removal was planned, under the lock before. A guest due by its
/// session's expiry carries no request.
fn still_due(
    space: &EventId,
    replica: &Replica,
    due: &Due,
    me: &DeviceId,
    administrator: bool,
) -> bool {
    let roster = replica.roster();
    let Some(state) = roster.state(&due.member) else {
        return false;
    };
    if (state.level == Level::Administer) != administrator {
        return false;
    }
    match &due.request {
        Some(request) => {
            let claim = LeaveClaim {
                space: &request.space,
                member: &request.member,
                grants: &request.grants,
                device: &request.device.0,
            };
            check_claim(space, roster, &claim, &me.0, |_, _| true).is_ok()
        }
        None => frasil_space::leave::may_remove(roster, &me.0, &due.member),
    }
}

/// A member due for removal, with the request that made it due, if any.
#[derive(Debug, Clone)]
struct Due {
    member: MemberRef,
    request: Option<LeaveRequest>,
}

/// This device's position and delay among a request's candidates (step
/// 9), `None` when it is no candidate.
fn candidate_delay(
    space: &EventId,
    replica: &Replica,
    pending: &PendingLeave,
    me: &DeviceId,
) -> Option<u64> {
    rank_delay(
        space,
        &pending.trigger,
        &leave_candidates(replica.roster(), &pending.request.member),
        &me.0,
        crate::maintenance::rotation_step(),
    )
    .map(|(_, delay)| delay)
}

/// The members this device leaves as in a replica's merged roster: its own
/// device member, then its person, each that the roster holds.
pub(crate) fn own_members(
    replica: &Replica,
    me: &DeviceId,
    person: Option<[u8; 32]>,
) -> Vec<MemberRef> {
    let roster = replica.roster();
    [Some(MemberRef::device(*me)), person.map(MemberRef::person)]
        .into_iter()
        .flatten()
        .filter(|member| roster.is_in(member))
        .collect()
}

/// A member's grants in force in a replica's merged roster.
pub(crate) fn grants_in_force(replica: &Replica, member: &MemberRef) -> Option<BTreeSet<EventId>> {
    replica
        .roster()
        .state(member)
        .map(|state| state.grants.clone())
}

/// The keys of each of `admins` a leave request is sealed to, by device ID,
/// ascending: from its grant in the replica's roster, or any source
/// (crypto.md, "Which key"); a device whose keys are held nowhere, or do
/// not hash to its ID, is left out.
pub(crate) fn sealing_keys(
    state: &State,
    replica: &Replica,
    admins: &[DeviceId],
) -> Vec<(DeviceId, frasil_crypto::device::DeviceKeys)> {
    let mut sealing: Vec<(DeviceId, frasil_crypto::device::DeviceKeys)> = admins
        .iter()
        .filter_map(|admin| {
            replica
                .roster()
                .state(&MemberRef::device(*admin))
                .and_then(|s| s.keys.as_deref().cloned())
                .or_else(|| state.keys().device_keys(admin))
                .filter(|keys| keys.device_id() == *admin)
                .map(|keys| (*admin, keys))
        })
        .collect();
    sealing.sort_by_key(|(admin, _)| admin.0);
    sealing
}

/// Each member's grants in force in a replica's merged roster, ascending,
/// with the member: what its leave request names.
pub(crate) fn named_grants(
    replica: &Replica,
    members: Vec<MemberRef>,
) -> Vec<(MemberRef, Vec<EventId>)> {
    members
        .into_iter()
        .map(|member| {
            let grants = grants_in_force(replica, &member)
                .map(|g| g.into_iter().collect())
                .unwrap_or_default();
            (member, grants)
        })
        .collect()
}

/// Leave requests a device signed and sealed: each request with its ID and
/// member, the items of each kept to hand over, and every item with the
/// mailbox address it is deposited at.
pub(crate) struct Sealed {
    /// The signed requests, in the order of their members.
    pub signed: Vec<Vec<u8>>,
    /// Each request's ID and member, in the same order.
    pub ids: Vec<([u8; 16], MemberRef)>,
    /// Each request's items for the first 64 devices by device ID, in the
    /// same order.
    pub items: Vec<Vec<([u8; 32], Vec<u8>)>>,
    /// One item for each request and device, with its device mailbox's
    /// address.
    pub deposits: Vec<([u8; 32], Vec<u8>)>,
}

impl Engine {
    /// Signs a leave request for each of `grants`' members in `space`,
    /// naming its grants, and seals each to each of `sealing` (admission.md,
    /// 3.17 Leave requests, "How the leaver sends").
    ///
    /// # Errors
    ///
    /// [`Error::NoRandomness`]; a sealing class.
    pub(crate) fn sign_and_seal(
        &self,
        space: &EventId,
        grants: Vec<(MemberRef, Vec<EventId>)>,
        sealing: &[(DeviceId, frasil_crypto::device::DeviceKeys)],
    ) -> Result<Sealed> {
        let me = self.device_id();
        let mut signed = Vec::new();
        let mut ids = Vec::new();
        for (member, grants) in grants {
            let request = LeaveRequest {
                space: space.0,
                member,
                grants,
                request: self.platform().nonce::<16>()?,
                device: me,
            };
            ids.push((request.request, member));
            signed.push(request.sign(self.signer()));
        }
        // One item for each request and administering device, sealed to
        // the X-Wing key its device ID commits to; each request's items
        // for the first 64 by device ID are kept to hand over member
        // connections (at-rest.md, "Tables", `leave`).
        let mut items = Vec::new();
        let mut deposits = Vec::new();
        for request in &signed {
            let mut kept = Vec::new();
            for (admin, keys) in sealing {
                let randomness = self
                    .platform()
                    .draw::<{ frasil_crypto::wrap::ENCAPSULATION_RANDOMNESS }>()?;
                let item = mailbox::seal_leave_item_with(request, keys, &randomness)
                    .map_err(Error::class)?;
                if kept.len() < frasil_store::tables::MAX_LEAVE_ITEMS
                    && item.len() <= frasil_store::tables::MAX_LEAVE_ITEM
                {
                    kept.push((admin.0, item.clone()));
                }
                deposits.push((mailbox::address(mailbox::Kind::Device, &admin.0), item));
            }
            items.push(kept);
        }
        Ok(Sealed {
            signed,
            ids,
            items,
            deposits,
        })
    }

    /// A deposit of each of `deposits` at each peer of `peers`, by origin,
    /// kept from before its first attempt at `first` (transport.md, "A
    /// sender keeps what was refused"), each under a new ID.
    ///
    /// # Errors
    ///
    /// [`Error::NoRandomness`].
    pub(crate) fn deposits_at(
        &self,
        peers: &[String],
        deposits: &[([u8; 32], Vec<u8>)],
        first: Reading,
    ) -> Result<Vec<([u8; 16], DepositRecord)>> {
        let mut kept = Vec::new();
        for peer in peers {
            for (address, item) in deposits {
                kept.push((
                    self.platform().nonce::<16>()?,
                    DepositRecord {
                        peer: crate::links::origin(peer).to_owned(),
                        address: *address,
                        item: item.clone(),
                        first,
                        attempts: 0,
                        next: first.timeline,
                        token: None,
                    },
                ));
            }
        }
        Ok(kept)
    }
}

/// The IDs of the `deposit` records at rest whose item is one of `items`.
///
/// # Errors
///
/// The store's.
pub(crate) async fn deposits_of(
    vault: &crate::at_rest::Vault,
    items: &BTreeSet<&[u8]>,
) -> Result<Vec<[u8; 16]>> {
    let mut out = Vec::new();
    if items.is_empty() {
        return Ok(out);
    }
    for (id, value) in vault.scan_device(Table::Deposit).await? {
        if let (TableValue::Deposit(deposit), Ok(id)) = (value, <[u8; 16]>::try_from(&id[..]))
            && items.contains(deposit.item.as_slice())
        {
            out.push(id);
        }
    }
    Ok(out)
}

impl Engine {
    /// Whether this device has left a space by request (admission.md, 3.17
    /// Leave requests, `Left`): its own device member is below
    /// `administer`, and a grant in force of its device member or of its
    /// person is among the grants a leave request it sent named. A device
    /// raised to `administer` while its request waits is not `Left`: it
    /// leaves as an administrator does.
    pub(crate) fn has_left(state: &State, space: &EventId, me: &DeviceId) -> bool {
        let Some(named) = state.leaves.left.get(space) else {
            return false;
        };
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        if replica.roster().level(&MemberRef::device(*me)) == Some(Level::Administer) {
            return false;
        }
        [
            Some(MemberRef::device(*me)),
            state.person.map(MemberRef::person),
        ]
        .into_iter()
        .flatten()
        .filter_map(|member| grants_in_force(replica, &member))
        .any(|in_force| in_force.iter().any(|g| named.contains(g)))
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

    /// [`seal_check`](Self::seal_check) for a read: the same decision, at
    /// a reading of the timeline that it does not keep at rest, so that
    /// asking whether an edit would go through writes nothing.
    ///
    /// # Errors
    ///
    /// As [`Engine::seal_check`].
    pub(crate) fn seal_check_unkept(&self, state: &mut State, space: &EventId) -> Result<()> {
        let left = Self::has_left(state, space, &self.device_id());
        #[cfg(feature = "ext-guests")]
        {
            let now = self.reading_now(state);
            Self::writer_decides(state, space, left, &now)
        }
        #[cfg(not(feature = "ext-guests"))]
        {
            if left {
                return Err(Error::class(LeaveClass::Left));
            }
            Ok(())
        }
    }

    /// Before this device signs a leave request in a space: the check
    /// [`Engine::seal_check`] makes, with `Left` ignored, so that a device
    /// that left may ask again and one the rest of the writer's decision
    /// refuses is refused as at its first request (admission.md, 3.17
    /// Leave requests, "How the leaver sends").
    ///
    /// # Errors
    ///
    /// With ext-guests.md `SessionEnded`, `WindowElapsed` or `NotOnline`,
    /// as [`Error::Class`].
    async fn ask_check(&self, state: &mut State, space: &EventId) -> Result<()> {
        #[cfg(feature = "ext-guests")]
        return self.writer_decision(state, space, false).await;
        #[cfg(not(feature = "ext-guests"))]
        {
            let _ = (state, space);
            Ok(())
        }
    }

    /// Leaves a space this device does not administer (admission.md, 3.17
    /// Leave requests): signs a leave request for its own device member and
    /// one for its person, each that the roster holds, since leaving
    /// through one alone would leave it in the space through the other;
    /// seals each to each administering device's device mailbox
    /// (transport.md, "Mailboxes") and sends it to them where the ephemeral
    /// channel is built in, and from then on seals nothing there (`Left`),
    /// while its own device member is below `administer`. A request for
    /// its person ends every device's path through the person; a device
    /// of the person's that is also a device member, or is in through
    /// another path, stays in. With ext-guests.md, a space kept in memory
    /// only is forgotten at once. Returns the signed requests and the
    /// mailbox items, which the caller deposits at the space's peers.
    ///
    /// A device that is `Left` already asks again: it signs new requests
    /// for the grants in force, the one thing it still seals there, and
    /// keeps the grants they name with those named before.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] for an administering device, which leaves by
    /// lowering itself; for a device that the roster holds neither as a
    /// device member nor through its person, such as one in the space only
    /// through a granted space; and for one whose requests would name, with
    /// those it named before in the space, more than the 64 grants `state`
    /// key 4 holds (at-rest.md), which signs nothing. The writer's
    /// decision's classes but `Left`; the store's.
    pub async fn leave(&self, space: EventId) -> Result<Leaving> {
        Ok(self.leave_via(space, &[]).await?.0)
    }

    /// [`Engine::leave`], keeping a deposit of each item at each peer of
    /// `peers`, by origin, in the commit that keeps `Left` (transport.md,
    /// "A sender keeps what was refused"; at-rest.md, the `deposit`
    /// table), so that no restart leaves this device `Left` with its
    /// requests kept nowhere. Where `Left` is not kept at rest (a space
    /// kept in memory only, or one the device keeps no log of), nothing
    /// is committed, and the deposits are the caller's to keep in memory.
    /// The deposits of this device's earlier requests in the space are
    /// dropped in the same commit: those whose item one of their `leave`
    /// records keeps, kept before or after a restart, and, when it keeps
    /// any, those it made since it opened. None is attempted here:
    /// the caller attempts them, and the device's upkeep attempts again
    /// what is due.
    ///
    /// # Errors
    ///
    /// As [`Engine::leave`].
    pub(crate) async fn leave_via(
        &self,
        space: EventId,
        peers: &[String],
    ) -> Result<(Leaving, KeptDeposits)> {
        let me = self.device_id();
        let (signed, admins, deposits, forget, kept) = {
            let mut state = self.lock().await;
            // A device that has left asks again: its request is the one
            // thing it seals in the space, as on the ephemeral channel,
            // and the rest of the check is the first request's.
            self.ask_check(&mut state, &space).await?;
            let first = self.read_timeline(&mut state).await?;
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            if replica
                .roster()
                .state(&MemberRef::device(me))
                .map(|s| s.level)
                == Some(Level::Administer)
            {
                return Err(Error::NotAllowed(
                    "an administering device leaves by lowering itself",
                ));
            }
            let members = own_members(replica, &me, state.person);
            if members.is_empty() {
                return Err(Error::NotAllowed(
                    "the roster holds neither this device nor its person and it sends no leave request: ask an administrator to remove what grants it, or forget the space",
                ));
            }
            let admins = administering(replica);
            let sealing = sealing_keys(&state, replica, &admins);
            // ext-guests.md, "Nothing at rest": a space kept in memory only
            // goes when its leave request does.
            let forget = forgets_on_leave(&state, &space);
            // A leaver that can seal its requests to no administering device
            // has nothing to keep, and signs nothing ("How the leaver
            // sends"); a guest with nothing at rest keeps nothing in any case.
            if sealing.is_empty() && !forget {
                return Err(Error::NotAllowed(
                    "this device holds no administering device's keys to seal a leave request to: it signs none, and stays in the space until it holds them",
                ));
            }
            let grants = named_grants(replica, members);
            // `state` key 4 holds at most 64 grants: a device that would
            // name more signs nothing (admission.md, 3.17 Leave requests).
            let mut kept: BTreeSet<EventId> =
                state.leaves.left.get(&space).cloned().unwrap_or_default();
            kept.extend(grants.iter().flat_map(|(_, g)| g.iter().copied()));
            if kept.len() > frasil_store::tables::MAX_LEFT_GRANTS {
                return Err(Error::NotAllowed(
                    "these leave requests would name more grants than the 64 a device keeps for a space: ask an administrator to remove this device",
                ));
            }
            let named: Vec<EventId> = grants.iter().flat_map(|(_, g)| g.iter().copied()).collect();
            let Sealed {
                signed,
                ids,
                items,
                deposits,
            } = self.sign_and_seal(&space, grants, &sealing)?;
            let mut sent = Vec::new();
            for ((id, member), items) in ids.iter().zip(items) {
                if !items.is_empty() && !forget {
                    sent.push(crate::leave_done::Sent {
                        request: *id,
                        record: frasil_store::LeaveRecord {
                            items,
                            since: first.timeline,
                            member: crate::leave_done::member_of_record(member),
                        },
                    });
                }
            }
            // A deposit of each item at each peer, kept from before its
            // first attempt (transport.md, "A sender keeps what was
            // refused").
            let kept = self.deposits_at(peers, &deposits, first)?;
            // Kept before the requests leave (`state` key 4), with the
            // items and the deposits in the same commit, so that `Left`
            // outlasts a restart and never stands without them.
            let kept = self.keep_left(&mut state, space, named, sent, kept).await?;
            (signed, admins, deposits, forget, kept)
        };
        #[cfg(feature = "ephemeral")]
        let sent = {
            let mut sent = true;
            for request in &signed {
                sent &= self
                    .send_targeted(
                        space,
                        frasil_ephemeral::names::LEAVE_REQUEST,
                        None,
                        &admins,
                        request,
                    )
                    .await
                    .is_ok();
            }
            sent
        };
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
        // `Left` places no event: what observes the space reads it again,
        // and hears that the device writes nothing more there.
        let _ = self.notices().send(crate::device::Notice {
            space,
            placed: Vec::new(),
            withdrawn: Vec::new(),
            wanted: Vec::new(),
        });
        Ok((
            Leaving {
                signed,
                deposits,
                sent,
            },
            kept,
        ))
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
    /// (admission.md, 3.17 Leave requests, steps 1 to 8, over the merged
    /// roster this device holds): one that passes, at a device that is one
    /// of its candidates, waits for this device's rank delay from now, and
    /// then [`act_on_leave_requests`](Engine::act_on_leave_requests) checks
    /// steps 5 to 8 again and removes its member. The device keeps one
    /// waiting request for a member: the one it holds, with its first
    /// sight, while that one still passes steps 5 to 8, and otherwise this
    /// one, from now. A request taken again keeps its first sight. One whose
    /// signing device's keys this device does not hold yet (step 2) it keeps,
    /// within the bounds the module describes, and takes again at each
    /// upkeep. A device that does not administer checks the request's
    /// signature and keeps nothing, and so does one that is no candidate
    /// (the member itself).
    ///
    /// # Errors
    ///
    /// At an administering device, the class of the first step that fails;
    /// at any device, the class of steps 1 to 3; [`Error::UnknownSpace`].
    pub async fn take_leave_request(&self, space: EventId, signed: &[u8]) -> Result<()> {
        self.take_request(space, signed, false).await
    }

    /// [`take_leave_request`](Engine::take_leave_request), for a request
    /// that arrives, or `again` for one this device kept while it waited
    /// for its signer's keys: taken again, one still without them stays
    /// kept if it is kept still, and is not kept anew, so that it does not
    /// outlast its bound or come back once a later request pushed it out.
    pub(crate) async fn take_request(
        &self,
        space: EventId,
        signed: &[u8],
        again: bool,
    ) -> Result<()> {
        let (taken, answer) = self.take_request_over(space, signed, again, false).await;
        debug_assert!(answer.is_none());
        taken
    }

    /// [`take_request`](Engine::take_request), with the answer to a request
    /// whose member is out already (admission.md, 3.17 Leave requests,
    /// "The answer"): for a request that came `over` a member connection,
    /// returned, for the caller to send back on it; otherwise kept, to be
    /// handed over a member connection with the request's signing device.
    /// One newly signed is also deposited at the space's peers, in a space
    /// shown to them.
    pub(crate) async fn take_request_over(
        &self,
        space: EventId,
        signed: &[u8],
        again: bool,
        over: bool,
    ) -> (Result<()>, Option<Vec<u8>>) {
        let mut answer = None;
        let taken = self.check_and_wait(space, signed, again, &mut answer).await;
        let Some((answer, new)) = answer else {
            return (taken, None);
        };
        let mut state = self.lock().await;
        let item = answer.item.clone();
        self.queue_answer(&mut state, answer, new, !over);
        (taken, over.then_some(item))
    }

    /// The checks of [`take_request`](Engine::take_request), with the
    /// answer to a request whose member is out already in `answer`, and
    /// whether it is newly signed.
    async fn check_and_wait(
        &self,
        space: EventId,
        signed: &[u8],
        again: bool,
        answer: &mut Option<(crate::leave_done::Answer, bool)>,
    ) -> Result<()> {
        let me = self.device_id();
        let mut state = self.lock().await;
        let now = self.read_timeline(&mut state).await?;
        // 1 to 3: the maps, the signing device's keys, from any source and
        // checked by their hash, then the signature. Without the keys an
        // administering device keeps the request, with its first sight, and
        // takes it again at each upkeep; otherwise it keeps it no longer.
        let administers = state
            .replicas
            .get(&space)
            .ok_or(Error::UnknownSpace)?
            .level_of(&me)
            == Some(Level::Administer);
        let verified = LeaveRequest::verify(signed, &state.keys());
        if let Err(class) = &verified
            && class.name() == "NoHybridKey"
            && administers
        {
            if again {
                drop_stale_unverified(&mut state, &now);
            } else {
                keep_unverified(&mut state, space, signed, now);
            }
        } else {
            state
                .leaves
                .unverified
                .retain(|kept| kept.space != space || kept.signed != signed);
        }
        let request = verified.map_err(Error::class)?;
        // A device that does not administer keeps nothing, as
        // `frasil_admission::leave::on_leave` decides for it.
        if !administers {
            return Ok(());
        }
        let pending = {
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            // 4 to 8. A request whose member the roster holds out by a
            // removal, under grants that are roster events that granted
            // it, from a device that could have asked for it (step 6), is
            // answered, within the bound for one member ("The answer").
            let checked = check_request(&state, &space, replica, &request, &me);
            let answers = matches!(checked, Err(LeaveClass::NoSuchMember))
                && frasil_admission::leave::answers_removed(
                    &request,
                    replica.roster(),
                    |grant, member| replica.granted(grant, member),
                    |person, device| {
                        state
                            .lists
                            .get(person)
                            .is_some_and(|list| list.merge().signs_for_person(&DeviceId(*device)))
                    },
                );
            if answers {
                *answer = self.answer_once(&mut state, &space, &request, false);
            }
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            checked.map_err(Error::class)?;
            // 9: only a candidate waits.
            let pending = PendingLeave {
                request,
                trigger: leave_trigger(signed),
                first: now,
            };
            candidate_delay(&space, replica, &pending, &me).map(|_| pending)
        };
        let Some(pending) = pending else {
            return Ok(());
        };
        // One waiting request for a member: every valid request for it
        // names the same grants (step 7), so the one held stays while it
        // still passes steps 5 to 8, with its first sight.
        let held = state.leaves.waiting.get(&space).and_then(|waiting| {
            waiting
                .iter()
                .position(|l| l.request.member == pending.request.member)
        });
        let keeps_held = held.is_some_and(|at| {
            let replica = &state.replicas[&space];
            let held = &state.leaves.waiting[&space][at];
            check_request(&state, &space, replica, &held.request, &me).is_ok()
        });
        let waiting = state.leaves.waiting.entry(space).or_default();
        match held {
            Some(_) if keeps_held => {}
            Some(at) => waiting[at] = pending,
            None => waiting.push(pending),
        }
        Ok(())
    }

    /// How many leave requests this device has checked in a space and
    /// holds, waiting for its rank delay (admission.md, 3.17 Leave
    /// requests, step 9), that still pass steps 5 to 8 against the merged
    /// roster it holds and of which it is still a candidate. They are held
    /// in memory only: a device opened again holds none until it takes them
    /// again, from its device mailbox or the ephemeral channel. A request
    /// still waiting for its signer's keys does not count.
    pub async fn leave_requests_waiting(&self, space: EventId) -> usize {
        let me = self.device_id();
        let state = self.lock().await;
        let (Some(replica), Some(waiting)) =
            (state.replicas.get(&space), state.leaves.waiting.get(&space))
        else {
            return 0;
        };
        waiting
            .iter()
            .filter(|leave| {
                check_request(&state, &space, replica, &leave.request, &me).is_ok()
                    && candidate_delay(&space, replica, leave, &me).is_some()
            })
            .count()
    }

    /// The leave requests due at this device in a space it administers
    /// (admission.md, 3.17 Leave requests, step 9), and with ext-guests.md
    /// the guests due by their session's expiry. A waiting request is
    /// checked again first, steps 5 to 8, and dropped if it fails one or
    /// this device is no longer among its candidates ("When it signs"); its
    /// delay is this device's position among the candidates now, counted
    /// from its first sight. Every member due is removed, with a rotation:
    /// the members below `administer` in one roster event, and each
    /// administrator in an event of its own (roster.md, 3.6 Authority at
    /// the place, step 3), which names its twin. Each event is signed only
    /// once steps 5, 7 and 8 and the member's side of that split hold under
    /// the lock it is signed under, so that no merge comes between the
    /// check and the signature; when one no longer holds, nothing more is
    /// signed until the next call. Returns the last event signed.
    ///
    /// # Errors
    ///
    /// As [`Engine::sign_roster`].
    pub async fn act_on_leave_requests(&self, space: EventId) -> Result<Option<EventId>> {
        // Leave requests that waited for their signers' keys, taken again:
        // each stays kept, with its first sight, while the keys are still
        // missing.
        let unverified: Vec<Vec<u8>> = {
            let mut state = self.lock().await;
            let now = self.read_timeline(&mut state).await?;
            drop_stale_unverified(&mut state, &now);
            state
                .leaves
                .unverified
                .iter()
                .filter(|kept| kept.space == space)
                .map(|kept| kept.signed.clone())
                .collect()
        };
        for signed in unverified {
            let _ = self.take_request(space, &signed, true).await;
        }
        let me = self.device_id();
        let (members, administrators) = {
            let mut state = self.lock().await;
            let now = self.read_timeline(&mut state).await?;
            let mut waiting = state.leaves.waiting.remove(&space).unwrap_or_default();
            let Some(replica) = state.replicas.get(&space) else {
                return Ok(None);
            };
            if replica.level_of(&me) != Some(Level::Administer) {
                state.leaves.waiting.insert(space, waiting);
                return Ok(None);
            }
            #[cfg(feature = "ext-guests")]
            let mut due: Vec<Due> = crate::guests::guests_due(replica, &space, &me, &now)
                .into_iter()
                .map(|member| Due {
                    member,
                    request: None,
                })
                .collect();
            #[cfg(not(feature = "ext-guests"))]
            let mut due: Vec<Due> = Vec::new();
            // "When it signs": steps 5 to 8 again, and the candidates now.
            waiting.retain(|leave| {
                check_request(&state, &space, replica, &leave.request, &me).is_ok()
                    && candidate_delay(&space, replica, leave, &me).is_some()
            });
            for leave in &waiting {
                let delay = candidate_delay(&space, replica, leave, &me).unwrap_or(u64::MAX);
                if frasil_base::time::lower(&leave.first, &now) >= delay
                    && !due.iter().any(|d| d.member == leave.request.member)
                {
                    due.push(Due {
                        member: leave.request.member,
                        request: Some(leave.request.clone()),
                    });
                }
            }
            let roster = replica.roster();
            let (administrators, members): (Vec<Due>, Vec<Due>) = due
                .into_iter()
                .partition(|due| roster.level(&due.member) == Some(Level::Administer));
            state.leaves.waiting.insert(space, waiting);
            (members, administrators)
        };
        let mut last = None;
        let mut batches: Vec<(Vec<Due>, bool)> = Vec::new();
        if !members.is_empty() {
            batches.push((members, false));
        }
        batches.extend(administrators.into_iter().map(|due| (vec![due], true)));
        for (batch, administrator) in batches {
            let changes: Vec<Change> = batch.iter().map(|d| Change::remove(d.member)).collect();
            let refused = std::sync::atomic::AtomicBool::new(false);
            let signed = self
                .sign_roster_guarded(space, changes, |replica| {
                    if batch
                        .iter()
                        .all(|due| still_due(&space, replica, due, &me, administrator))
                    {
                        Ok(())
                    } else {
                        refused.store(true, std::sync::atomic::Ordering::Relaxed);
                        Err(Error::NotAllowed(
                            "a leave request due no longer passes its checks",
                        ))
                    }
                })
                .await;
            match signed {
                Ok((event, _)) => {
                    last = Some(event);
                    // Each request this removal acts on is answered ("The
                    // answer").
                    let mut state = self.lock().await;
                    for request in batch.iter().filter_map(|due| due.request.as_ref()) {
                        if let Some((answer, new)) =
                            self.answer_once(&mut state, &space, request, true)
                        {
                            self.queue_answer(&mut state, answer, new, true);
                        }
                    }
                }
                // What a merge changed is read again at the next call.
                Err(_) if refused.load(std::sync::atomic::Ordering::Relaxed) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(last)
    }

    /// Keeps the grants a leave request names (admission.md, 3.17 Leave
    /// requests): in memory, and as `state` key 4 when the device keeps
    /// the space's log at rest, in one commit with the requests' `leave`
    /// records `sent`, the `deposit` records `deposits`, and the removal of
    /// the `leave` records of the device's earlier requests in the space
    /// and of the deposits whose item is one of theirs (at-rest.md,
    /// "Committing"); when there are deposits, also of those of the
    /// device's earlier request since it opened. The records are at rest
    /// exactly when key 4 is: otherwise the deposits are the caller's to
    /// keep in memory, and the items are kept in memory. In memory only
    /// once the commit is made.
    ///
    /// # Errors
    ///
    /// The store's: then nothing is kept, and nothing dropped.
    async fn keep_left(
        &self,
        state: &mut State,
        space: EventId,
        grants: Vec<EventId>,
        sent: Vec<crate::leave_done::Sent>,
        deposits: Vec<([u8; 16], DepositRecord)>,
    ) -> Result<KeptDeposits> {
        let at_rest = state.vault.has_log(&space.0) && !state.vault.is_memory_only(&space.0);
        // A request kept for no peer, which the caller sends itself,
        // replaces no deposit kept in memory.
        let mut dropped = if deposits.is_empty() {
            Vec::new()
        } else {
            state.leaves.kept.get(&space).cloned().unwrap_or_default()
        };
        // The earlier requests' items end with their records, and so do
        // the deposits that carry them ("When the items end").
        let earlier: Vec<crate::leave_done::Sent> =
            state.leaves.sent.get(&space).cloned().unwrap_or_default();
        let items: BTreeSet<&[u8]> = earlier
            .iter()
            .flat_map(|s| s.record.items.iter().map(|(_, item)| item.as_slice()))
            .collect();
        for id in deposits_of(&state.vault, &items).await? {
            if !dropped.contains(&id) {
                dropped.push(id);
            }
        }
        let mut batch = crate::at_rest::Batch::default();
        for id in &dropped {
            state.vault.delete_device(&mut batch, Table::Deposit, id);
        }
        if at_rest {
            for s in &earlier {
                state
                    .vault
                    .delete(&mut batch, &space.0, Table::Leave, &s.request);
            }
            for s in &sent {
                state.vault.put(
                    &mut batch,
                    &space.0,
                    Table::Leave,
                    &s.request,
                    &TableValue::Leave(s.record.clone()),
                )?;
            }
            for (id, record) in &deposits {
                state.vault.put_device(
                    &mut batch,
                    Table::Deposit,
                    id,
                    &TableValue::Deposit(record.clone()),
                )?;
            }
            let held = Self::held_log_state(&state.vault, &space).await?;
            let mut named: BTreeSet<[u8; 32]> = state
                .leaves
                .left
                .get(&space)
                .into_iter()
                .flatten()
                .map(|g| g.0)
                .collect();
            named.extend(grants.iter().map(|g| g.0));
            // Never more than key 4 holds: `leave` names no more.
            let named: Vec<[u8; 32]> = named
                .into_iter()
                .take(frasil_store::tables::MAX_LEFT_GRANTS)
                .collect();
            let value = frasil_store::leave::with_left(held.as_ref(), named);
            state
                .vault
                .put(&mut batch, &space.0, Table::State, &[], &value)?;
        }
        state.vault.commit(batch).await?;
        state
            .leaves
            .left
            .entry(space)
            .or_default()
            .extend(grants.iter().copied());
        if !deposits.is_empty() {
            state
                .leaves
                .kept
                .insert(space, deposits.iter().map(|(id, _)| *id).collect());
        }
        if sent.is_empty() {
            state.leaves.sent.remove(&space);
        } else {
            state.leaves.sent.insert(space, sent);
        }
        Ok(KeptDeposits {
            kept: deposits,
            at_rest,
            dropped,
        })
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
