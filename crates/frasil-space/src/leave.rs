//! A leave request at an administering device, against the merged roster
//! (admission.md, 3.17 Leave requests).
//!
//! A member that does not administer leaves by a signed request; an
//! administering device checks it and, after its rank delay, removes the
//! member. This module holds steps 4 to 8 of those checks ([`check_leave`])
//! and the rank delay of step 9 ([`rank_delay`]); the request's format and
//! steps 1 to 3 are `frasil-admission`'s, and the mailbox item
//! `frasil-transport`'s.

use crate::keygraph::rank::{delay, rank_order};
use crate::{DeviceKeys, Level, MemberRef, MemberType, Space};
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use std::collections::BTreeSet;

frasil_base::error_classes! {
    /// The classes of a leave request (admission.md, 2.14 Error classes),
    /// with every shared class.
    pub enum LeaveClass {
        /// A leave request for another space.
        WrongSpace = "wrong_space", Decision;
        /// A leave request for a member not in the merged roster: roster.md's
        /// class, here an administering device's decision on the request.
        NoSuchMember = "no_such_member", Decision;
        /// A leave request signed by a device that is not the member's.
        NotTheMember = "not_the_member", Decision;
        /// A leave request whose grants are not the member's grants in
        /// force.
        Stale = "stale", Decision;
        /// A leave request for a device member at `administer`.
        MemberAdministers = "member_administers", Decision;
        /// This device has sent a leave request for its membership, and
        /// seals nothing more in the space.
        Left = "left", Report;
    }
}

/// The rank and delay, in seconds, before `device` acts on a leave request,
/// or with ext-guests.md on a due guest: its rank delay (keys.md) over the
/// space's administering devices, with `trigger` (SHA-256 of the signed
/// request, or the grant's event ID). `None` for a device that does not
/// administer.
pub fn rank_delay(
    space: &EventId,
    trigger: &[u8],
    administering: &[[u8; 32]],
    device: &[u8; 32],
    rotation_step: u64,
) -> Option<(u64, u64)> {
    let order = rank_order(space.as_bytes(), trigger, administering);
    let position = order.iter().position(|d| d == device)? as u64;
    Some((position, delay(position, rotation_step)))
}

/// What a leave request names, once its signature has verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaveClaim<'r> {
    /// Key 2: the space.
    pub space: &'r [u8; 32],
    /// Key 3: the leaving member, a device or a person.
    pub member: &'r MemberRef,
    /// Key 4: the member's grants in force, as the leaver held them.
    pub grants: &'r [EventId],
    /// Key 6: the signing device.
    pub device: &'r [u8; 32],
}

/// "Leave requests", steps 4 to 8, against the merged roster.
/// `vouches(person, device)` says whether the person's list vouches for the
/// device.
///
/// # Errors
///
/// In order: `WrongSpace`, `NoSuchMember`, `NotTheMember`, `Stale`,
/// `MemberAdministers`.
pub fn check_leave(
    space: &Space<'_>,
    claim: &LeaveClaim<'_>,
    vouches: impl Fn(&[u8; 32], &[u8; 32]) -> bool,
) -> Result<(), LeaveClass> {
    // 4.
    if claim.space != space.log().id().as_bytes() {
        return Err(LeaveClass::WrongSpace);
    }
    // 5.
    let state = space
        .roster()
        .state(claim.member)
        .ok_or(LeaveClass::NoSuchMember)?;
    // 6.
    let theirs = match claim.member.kind {
        MemberType::Device => claim.member.id == *claim.device,
        MemberType::Person => vouches(&claim.member.id, claim.device),
        _ => false,
    };
    if !theirs {
        return Err(LeaveClass::NotTheMember);
    }
    // 7.
    let named: BTreeSet<EventId> = claim.grants.iter().copied().collect();
    if named != state.grants {
        return Err(LeaveClass::Stale);
    }
    // 8.
    if claim.member.kind == MemberType::Device && state.level == Level::Administer {
        return Err(LeaveClass::MemberAdministers);
    }
    Ok(())
}

/// A device's keys as far as the roster goes: those its grant carries, if
/// it is a device member in. A person's device's keys are in that person's
/// list, which the caller holds; any source serves, by hash.
pub fn roster_keys(space: &Space<'_>, device: &DeviceId) -> Option<DeviceKeys> {
    let state = space.roster().state(&MemberRef::device(*device))?;
    Some(DeviceKeys::clone(state.keys.as_ref()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use frasil_base::errors::{Class, Sort, snake_case};

    #[test]
    fn the_classes_are_admission_md_s() {
        assert_eq!(LeaveClass::Left.sort(), Sort::Report);
        assert_eq!(LeaveClass::Stale.sort(), Sort::Decision);
        for &class in LeaveClass::OWN {
            assert_eq!(class.wire_name(), snake_case(class.name()));
        }
    }
}
