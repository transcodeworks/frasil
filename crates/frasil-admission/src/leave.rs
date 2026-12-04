//! The leave request (admission.md, 2.13 The leave request, 3.17 Leave
//! requests): its format, signing and verification, and an administering
//! device's decision on it.
//!
//! ```text
//! request = CBOR {1: 1, 2: space ID (32), 3: member [type 0 or 1, ID],
//!                 4: the member's grants in force (1 to 64 event IDs, strictly ascending),
//!                 5: request ID (16 random bytes), 6: the signing device's device ID (32)}
//! signed  = CBOR {1: request (bytes),
//!                 2: the device's scheme-2 signature over
//!                    "frasil/leave-request/v1" || field(request) (3,373)}
//! ```
//!
//! An administering device checks a leave request, in order ("Leave
//! requests"):
//!
//! ```text
//! 1. Both maps read, with the types, lengths and order of
//!    section 2.13; key 1 is 1.                                   else Malformed / UnsupportedVersion
//! 2. It holds the signing device's keys, which hash to its
//!    device ID: from its device grant, the person's list, or
//!    any other source (crypto.md, "A device's keys").            else NoHybridKey
//! 3. The signature verifies.                                     else BadSignature
//! 4. The space ID is this space's.                               else WrongSpace
//! 5. The member is in the merged roster.                         else NoSuchMember
//! 6. The signing device is the member, or for a person an
//!    active list member of the person's merged list that is
//!    a device or a passkey member, has not forked, and is
//!    not waiting (identity.md, 3.5 What a list vouches for).     else NotTheMember
//! 7. The named grants are exactly the member's grants in force.  else Stale
//! 8. The member is below administer, or this device's rank is
//!    at least the member's (roster.md, 3.6 Authority at the
//!    place, step 2).                                             else HigherRank
//! 9. After its rank delay over the request's candidates
//!    (keys.md), with SHA-256 of the signed request as the
//!    trigger, unless a removal of the member has arrived:
//!    steps 5 to 8 again, then remove the member in a roster
//!    event that rotates.
//! ```
//!
//! The candidates are the administering devices, other than the member,
//! that step 8 lets remove it ("Who acts"). An administering device
//! answers a request it acts on, or one whose member is out already, with
//! a signed [`LeaveDone`] ("The answer"); any other outcome sends
//! nothing:
//!
//! ```text
//! done   = CBOR {1: 1, 2: space ID (32), 3: request ID (16),
//!                4: the signing device's device ID (32)}
//! signed = CBOR {1: done (bytes),
//!                2: the device's scheme-2 signature over
//!                   "frasil/leave-done/v1" || field(done) (3,373)}
//! ```
//! Steps 4 to 8, the candidates and the rank delay are
//! `frasil_space::leave`'s; the mailbox item is `frasil_transport`'s
//! (`mailbox::content::LEAVE_REQUEST`).

use crate::lookup::{read_signed, record_verifies, sign_record};
use crate::params::REQUEST_BYTES;
use crate::{AdmissionClass, array_at, malformed, read_map};
use frasil_base::ErrorClass;
use frasil_base::cbor::{Map, Value};
use frasil_base::errors::Class;
use frasil_crypto::device::{DeviceId, KeySource};
use frasil_crypto::labels::{LEAVE_DONE, LEAVE_REQUEST};
use frasil_crypto::primitives::sha256;
use frasil_crypto::schemes::Signer;
use frasil_events::EventId;
use frasil_space::leave::{LeaveClaim, LeaveClass, check_leave, leave_candidates, rank_delay};
use frasil_space::{MemberRef, MemberType, Roster, Space, Standing};

/// The leave request's format version, key 1.
pub const LEAVE_VERSION: u64 = 1;

/// The most grants a leave request names.
pub const MAX_GRANTS: usize = 64;

/// A leave request read without its signature ([`LeaveRequest::read`]).
/// It gives only what a caller uses before it verifies the request: the
/// space, to route it to the roster whose records hold the signer's keys,
/// and the signing device. The request itself comes from
/// [`LeaveRequest::verify`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UnverifiedLeaveRequest(LeaveRequest);

impl UnverifiedLeaveRequest {
    /// Key 2: the space it names.
    pub fn space(&self) -> &[u8; 32] {
        &self.0.space
    }

    /// Key 6: the signing device's device ID, whose keys verify it.
    pub fn device(&self) -> &DeviceId {
        &self.0.device
    }

    /// The map's bytes again: the one encoding of what was read.
    pub fn encode(&self) -> Vec<u8> {
        self.0.encode()
    }
}

/// A leave request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LeaveRequest {
    /// Key 2: the space.
    pub space: [u8; 32],
    /// Key 3: the leaver's own device member, or for a person that leaves,
    /// the person.
    pub member: MemberRef,
    /// Key 4: the member's grants in force, 1 to 64, strictly ascending.
    pub grants: Vec<EventId>,
    /// Key 5: the request ID.
    pub request: [u8; REQUEST_BYTES],
    /// Key 6: the signing device's device ID.
    pub device: DeviceId,
}

impl LeaveRequest {
    /// The request's bytes. The grants are written ascending, each once.
    pub fn encode(&self) -> Vec<u8> {
        let mut grants = self.grants.clone();
        grants.sort();
        grants.dedup();
        let mut map = Map::new();
        map.insert(1, Value::Unsigned(LEAVE_VERSION));
        map.insert(2, Value::from(self.space));
        map.insert(3, self.member.to_value());
        map.insert(
            4,
            Value::Array(grants.iter().map(|g| Value::from(g.0)).collect()),
        );
        map.insert(5, Value::from(self.request));
        map.insert(6, Value::from(self.device.0));
        Value::Map(map).encode()
    }

    /// The signed request, by the signing device.
    pub fn sign(&self, signer: &Signer) -> Vec<u8> {
        sign_record(LEAVE_REQUEST, &self.encode(), signer)
    }

    /// Reads a request's map, step 1 for the request, without its
    /// signature: what it gives is only what a caller may use before it
    /// verifies the request, to route it and find the signer's keys.
    ///
    /// # Errors
    ///
    /// `Malformed`, then `UnsupportedVersion`, then `Malformed`.
    pub fn read(data: &[u8]) -> Result<UnverifiedLeaveRequest, AdmissionClass> {
        Self::decode(data).map(UnverifiedLeaveRequest)
    }

    /// Step 1 for the request's map.
    fn decode(data: &[u8]) -> Result<Self, AdmissionClass> {
        let map = read_map(data, &[1, 2, 3, 4, 5, 6], &[1, 2, 3, 4, 5, 6])?;
        if map[&1] != Value::Unsigned(LEAVE_VERSION) {
            return Err(ErrorClass::UnsupportedVersion.into());
        }
        let space = array_at(&map, 2)?;
        let member = MemberRef::read(&map[&3]).map_err(|_| malformed())?;
        if !matches!(member.kind, MemberType::Device | MemberType::Person) {
            return Err(malformed());
        }
        let items = map[&4].as_array()?;
        if items.is_empty() || items.len() > MAX_GRANTS {
            return Err(malformed());
        }
        let mut grants: Vec<EventId> = Vec::with_capacity(items.len());
        for item in items {
            let id = EventId(item.as_byte_array::<32>()?);
            if grants.last().is_some_and(|last| *last >= id) {
                return Err(malformed());
            }
            grants.push(id);
        }
        Ok(Self {
            space,
            member,
            grants,
            request: array_at(&map, 5)?,
            device: DeviceId(array_at(&map, 6)?),
        })
    }

    /// Steps 1 to 3 of a signed request. `keys` gives the signing device's
    /// keys by its device ID, from its device grant, the person's list or
    /// any other source; only keys that hash to the device ID are used
    /// (crypto.md, "Keys by their hash").
    ///
    /// # Errors
    ///
    /// `Malformed`, `UnsupportedVersion`, `NoHybridKey`, `BadSignature`.
    /// `NoHybridKey` waits for keys from any source.
    pub fn verify(signed: &[u8], keys: &impl KeySource) -> Result<Self, AdmissionClass> {
        let (record, signature) = read_signed(signed)?;
        let request = Self::decode(&record)?;
        let held = keys
            .device_keys(&request.device)
            .filter(|held| held.check(&request.device).is_ok())
            .ok_or(ErrorClass::NoHybridKey)?;
        if !record_verifies(LEAVE_REQUEST, &record, &signature, &held.ed, &held.keys) {
            return Err(ErrorClass::BadSignature.into());
        }
        Ok(request)
    }

    /// Steps 4 to 8, against the merged roster, at the administering
    /// device `me`. `signs_for(person, device)` says whether the device
    /// signs for the person (step 6): an active list member of the
    /// person's merged list that is a device or a passkey member, has not
    /// forked, and is not waiting
    /// (`frasil_identity::MergedList::signs_for_person`).
    ///
    /// # Errors
    ///
    /// `WrongSpace`, `NoSuchMember`, `NotTheMember`, `Stale`,
    /// `HigherRank`.
    pub fn check(
        &self,
        space: &Space<'_>,
        me: &DeviceId,
        signs_for: impl Fn(&[u8; 32], &[u8; 32]) -> bool,
    ) -> Result<(), LeaveClass> {
        let claim = LeaveClaim {
            space: &self.space,
            member: &self.member,
            grants: &self.grants,
            device: &self.device.0,
        };
        check_leave(space, &claim, &me.0, signs_for)
    }
}

/// A leave acknowledgement (admission.md, 2.13 The leave request): an
/// administering device's answer to a leave request it acted on, or whose
/// member was out already (3.17, "The answer").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LeaveDone {
    /// Key 2: the space.
    pub space: [u8; 32],
    /// Key 3: the request ID of the request it answers.
    pub request: [u8; REQUEST_BYTES],
    /// Key 4: the signing device's device ID, the administering device
    /// that answers.
    pub device: DeviceId,
}

impl LeaveDone {
    /// The acknowledgement's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut map = Map::new();
        map.insert(1, Value::Unsigned(LEAVE_VERSION));
        map.insert(2, Value::from(self.space));
        map.insert(3, Value::from(self.request));
        map.insert(4, Value::from(self.device.0));
        Value::Map(map).encode()
    }

    /// The signed acknowledgement, by the answering device.
    pub fn sign(&self, signer: &Signer) -> Vec<u8> {
        sign_record(LEAVE_DONE, &self.encode(), signer)
    }

    /// Step 1 of "An acknowledgement at the leaver", without the
    /// signature: what a leaver reads to find the request it names and
    /// the device whose keys verify it, before [`LeaveDone::verify`].
    ///
    /// # Errors
    ///
    /// `Malformed`, then `UnsupportedVersion`, then `Malformed`.
    pub fn read(signed: &[u8]) -> Result<Self, AdmissionClass> {
        let (record, _) = read_signed(signed)?;
        Self::decode(&record)
    }

    fn decode(data: &[u8]) -> Result<Self, AdmissionClass> {
        let map = read_map(data, &[1, 2, 3, 4], &[1, 2, 3, 4])?;
        if map[&1] != Value::Unsigned(LEAVE_VERSION) {
            return Err(ErrorClass::UnsupportedVersion.into());
        }
        Ok(Self {
            space: array_at(&map, 2)?,
            request: array_at(&map, 3)?,
            device: DeviceId(array_at(&map, 4)?),
        })
    }

    /// "An acknowledgement at the leaver", steps 1 to 5. `kept(space,
    /// request, device)` says whether the leaver keeps a `leave` record of
    /// the request in the space that is not acted on and whose items name
    /// the signing device (step 2); `keys` gives that device's keys from
    /// any source, used only when they hash to its device ID; `entitled`
    /// says whether the leaver's merged roster of the space holds the
    /// signing device at `administer`, or holds the request's member out by
    /// a removal that device signed (step 5).
    ///
    /// # Errors
    ///
    /// `Malformed`, `UnsupportedVersion`, `UnknownRequest`, `NoHybridKey`,
    /// `BadSignature`, `NotAnAdministrator`.
    pub fn verify(
        signed: &[u8],
        kept: impl FnOnce(&[u8; 32], &[u8; REQUEST_BYTES], &DeviceId) -> bool,
        keys: &impl KeySource,
        entitled: impl FnOnce(&Self) -> bool,
    ) -> Result<Self, AdmissionClass> {
        let (record, signature) = read_signed(signed)?;
        let done = Self::decode(&record)?;
        if !kept(&done.space, &done.request, &done.device) {
            return Err(AdmissionClass::UnknownRequest);
        }
        let held = keys
            .device_keys(&done.device)
            .filter(|held| held.check(&done.device).is_ok())
            .ok_or(ErrorClass::NoHybridKey)?;
        if !record_verifies(LEAVE_DONE, &record, &signature, &held.ed, &held.keys) {
            return Err(ErrorClass::BadSignature.into());
        }
        if !entitled(&done) {
            return Err(AdmissionClass::NotAnAdministrator);
        }
        Ok(done)
    }
}

/// "Leave requests", "The answer", the second case: whether an
/// administering device answers a request whose steps 1 to 4 passed and
/// whose step 5 refused it (`NoSuchMember`): when `roster`, its merged
/// roster, holds the request's member out by a removal; each grant the
/// request names is a valid roster event of that roster that granted the
/// member (`granted(grant, member)`: its changes grant it, or it is the
/// successor that admits it as its claimant, or the root of a checkpoint's
/// world whose record holds it), so that the member was in the roster
/// under them and is out of it now; and step 6 would pass for the member,
/// the signing device being that device member, or for a person one that
/// signs for it (`signs_for(person, device)`, as [`LeaveRequest::check`]
/// takes it). How many such answers it makes for one member is bounded
/// apart ("The answer").
pub fn answers_removed(
    request: &LeaveRequest,
    roster: &Roster,
    granted: impl Fn(&EventId, &MemberRef) -> bool,
    signs_for: impl Fn(&[u8; 32], &[u8; 32]) -> bool,
) -> bool {
    if !matches!(roster.standing(&request.member), Some(Standing::Out { .. })) {
        return false;
    }
    if !request
        .grants
        .iter()
        .all(|grant| granted(grant, &request.member))
    {
        return false;
    }
    match request.member.kind {
        MemberType::Device => request.member.id == request.device.0,
        MemberType::Person => signs_for(&request.member.id, &request.device.0),
        _ => false,
    }
}

/// The trigger of a leave request's rank delay: SHA-256 of the signed
/// request.
pub fn leave_trigger(signed: &[u8]) -> [u8; 32] {
    sha256(&[signed])
}

/// What an administering device does with a leave request that passed
/// steps 1 to 8: after `delay` seconds, its rank's, it runs steps 5 to 8
/// again and removes the member in a roster event that rotates, unless a
/// removal has arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeaveDecision {
    /// Its rank over the request's candidates, 0 first.
    pub rank: u64,
    /// Its delay, in seconds.
    pub delay: u64,
}

/// "Leave requests", steps 1 to 9, at the administering device `me`.
/// `keys` and `signs_for` are as [`LeaveRequest::verify`] and
/// [`LeaveRequest::check`] take them. The rank is over the request's
/// candidates in the merged roster ("Who acts").
///
/// Returns `None` when `me` is no candidate: it does not administer, or it
/// is the member.
///
/// # Errors
///
/// The first step that fails, by its class.
pub fn on_leave(
    signed: &[u8],
    space: &Space<'_>,
    me: &DeviceId,
    keys: &impl KeySource,
    signs_for: impl Fn(&[u8; 32], &[u8; 32]) -> bool,
    rotation_step: u64,
) -> Result<Option<LeaveDecision>, LeaveClass> {
    let request = LeaveRequest::verify(signed, keys).map_err(|class| {
        LeaveClass::from_name(class.name()).unwrap_or(ErrorClass::Malformed.into())
    })?;
    if space
        .roster()
        .state(&MemberRef::device(*me))
        .map(|s| s.level)
        != Some(frasil_space::Level::Administer)
    {
        return Ok(None);
    }
    request.check(space, me, signs_for)?;
    let trigger = leave_trigger(signed);
    Ok(rank_delay(
        &space.log().id(),
        &trigger,
        &leave_candidates(space.roster(), &request.member),
        &me.0,
        rotation_step,
    )
    .map(|(rank, delay)| LeaveDecision { rank, delay }))
}
