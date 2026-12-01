//! A device joiner that the space's roster grants already (admission.md,
//! 3.2 The approver, "A device in the roster already"): the grant an
//! approver signs once the code matched, for a newcomer that may hold a
//! grant from an earlier exchange whose welcome it never took.
//!
//! The roster refuses a second grant of a member (`AlreadyMember`,
//! roster.md, 3.6 Authority at the place), and the earlier grant cannot be
//! the Result: the joiner requires every head of the Response in the
//! admitting event's past ("Accepting a grant", step 3), and the Response's
//! heads hold that grant or what follows it. So the approver removes the
//! device and grants it once more, unless the device has acted in the space
//! since a grant of it in force, which shows that it holds the space.

use crate::device::Engine;
use crate::error::{Error, Result};
use crate::replica::Replica;
use crate::writer::WrapOf;
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::{Change, MemberRef};
use std::collections::BTreeMap;

/// How far back an approver walks the device's chain by `prev`, from its
/// latest event, to the newest one accepted in full.
const CHAIN_STEPS: usize = 64;

/// What the approver signs for a device joiner the code authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Readmission {
    /// The roster does not grant the device directly: the grant alone.
    Grant,
    /// The device holds a grant it shows no sign of having taken, or is a
    /// guest of another session: its removal, then the grant.
    Again,
    /// The device holds the space: nothing.
    Holds,
}

/// The decision of admission.md, 3.2 The approver, "A device in the roster
/// already", at the approver's current view.
fn readmission(replica: &Replica, device: &DeviceId, grant: &Change) -> Readmission {
    let Some(state) = replica.roster().state(&MemberRef::device(*device)) else {
        return Readmission::Grant;
    };
    if !acted_since(replica, device, state.grants.iter().copied()) {
        return Readmission::Again;
    }
    if state.session.is_some() && state.session != grant.session {
        return Readmission::Again;
    }
    Readmission::Holds
}

/// Whether the device has acted in the space since one of `grants`: the
/// newest event of its chain accepted in full (events.md, "Accepted in
/// full, and what is cited"), which `prev` reaches from its latest event
/// within [`CHAIN_STEPS`], has one of them in its past. Each event of a
/// chain names the one before it as `prev` (events.md, "Chains and
/// evidence of a fork"), so that event answers for the chain below it.
fn acted_since(
    replica: &Replica,
    device: &DeviceId,
    grants: impl IntoIterator<Item = EventId>,
) -> bool {
    let Some(log) = replica.log() else {
        return false;
    };
    let Some(mut judged) = log.latest(device) else {
        return false;
    };
    let mut steps = 0;
    while !replica.accepted(&judged) {
        steps += 1;
        let Some(prev) = log
            .event(judged)
            .filter(|_| steps <= CHAIN_STEPS)
            .and_then(frasil_events::Event::prev)
        else {
            return false;
        };
        judged = prev;
    }
    grants.into_iter().any(|grant| log.precedes(grant, judged))
}

impl Engine {
    /// Signs `grant`, the grant of a joiner the code authenticated, as
    /// step 15 of admission.md, 3.2 The approver says, with "A device in
    /// the roster already": for a device the roster grants directly that
    /// shows no sign of holding the space, or a guest of another session,
    /// a removal of the device in one roster event, then the grant in
    /// another that follows it. Returns the event that grants the joiner,
    /// and each recipient's wrap in it.
    ///
    /// # Errors
    ///
    /// `AlreadyMember` for a device that has acted in the space since a
    /// grant of it in force, and is no guest of another session: nothing
    /// is signed. Otherwise as [`Engine::sign_roster`].
    pub(crate) async fn sign_code_grant(
        &self,
        space: EventId,
        grant: Change,
    ) -> Result<(EventId, BTreeMap<DeviceId, WrapOf>)> {
        let Some(device) = grant.member.and_then(|member| member.device_id()) else {
            return self.sign_roster_with(space, vec![grant]).await;
        };
        let decision = self
            .read(&space, |replica| readmission(replica, &device, &grant))
            .await?;
        match decision {
            Readmission::Grant => {}
            Readmission::Holds => return Err(Error::Class("AlreadyMember")),
            Readmission::Again => {
                self.sign_roster(space, vec![Change::remove(MemberRef::device(device))])
                    .await?;
            }
        }
        self.sign_roster_with(space, vec![grant]).await
    }
}
