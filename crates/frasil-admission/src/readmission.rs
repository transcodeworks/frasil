//! A device joiner the roster grants already (admission.md, 3.2 The
//! approver, "A device in the roster already"), steps 1 to 4: what the
//! approver signs for a device joiner the code authenticated, from the
//! joiner's state in the roster at the approver's view and the grant of
//! step 15. Step 5, whether the approver's log shows that the device took
//! nothing of its grant, reads the approver's replica, and is the
//! client's.

use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::{Change, HistoryMode, Level, MemberState, Via};
use std::collections::BTreeSet;

/// The verdict of steps 1 to 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readmission {
    /// Step 1: the joiner is the approver itself (`SelfGrant`).
    SelfGrant,
    /// Step 2: the roster does not grant the device directly; the approver
    /// signs the grant alone.
    Grant,
    /// Step 3 or 4 refuses (`AlreadyMember`).
    AlreadyMember,
    /// Steps 3 and 4 pass: step 5 decides, about this grant, the one the
    /// device's state comes from.
    Evidence(EventId),
}

/// Steps 1 to 4 for `joiner`, a device the code authenticated, at an
/// approver whose device ID is `approver`: `state` is the joiner's state in
/// the roster at the approver's view (roster.md, 3.2 The roster at a
/// place), `None` when the roster does not grant it directly, and `grant`
/// the grant of step 15 that the offer gives.
pub fn readmission(
    approver: &DeviceId,
    joiner: &DeviceId,
    state: Option<&MemberState>,
    grant: &Change,
) -> Readmission {
    if joiner == approver {
        return Readmission::SelfGrant;
    }
    let Some(state) = state else {
        return Readmission::Grant;
    };
    match granted_alike(state, grant) {
        Some(earlier) => Readmission::Evidence(earlier),
        None => Readmission::AlreadyMember,
    }
}

/// Steps 3 and 4: the device's one grant in force, when its state is the
/// one that grant's own event gives (no later change of it, and no
/// checkpoint record standing for it), it came from a code exchange, it is
/// below `administer`, and it gives what `grant` gives: the same level,
/// history, capabilities, label and kind. A guest's session, and the
/// `expires_at` that comes with it, may differ.
fn granted_alike(state: &MemberState, grant: &Change) -> Option<EventId> {
    let mut grants = state.grants.iter().copied();
    let (Some(earlier), None) = (grants.next(), grants.next()) else {
        return None;
    };
    // A state a checkpoint record gives names the checkpoint as its event
    // and keeps the seniority of the grant the record stands for (roster.md,
    // 3.15.5 The world after a checkpoint): its seniority's grant is not
    // the grant in force.
    let own = state.source.1 == earlier && state.seniority.grant == earlier;
    let capabilities: BTreeSet<_> = grant.capabilities.iter().flatten().cloned().collect();
    let alike = own
        && state.via == Via::Code
        && state.level < Level::Administer
        && grant.level == Some(state.level)
        && grant.history.unwrap_or(HistoryMode::FromNowOn) == state.history
        && capabilities == state.capabilities
        && grant.label == state.label
        && grant.replaces == state.replaces
        && match (state.session, grant.session) {
            (None, None) => grant.expires_at == state.expires_at,
            (Some(_), Some(_)) => true,
            _ => false,
        };
    alike.then_some(earlier)
}
