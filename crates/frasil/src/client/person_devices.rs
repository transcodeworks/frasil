//! The devices of this device's person, and what can bring the person back
//! when every device is lost, as the person's signed device list says
//! (identity.md, "Kinds of list member", "The state of a list at a place").

use super::{Device, MemberId};
use frasil_identity::Kind;

/// A device of this device's person, as the person's device list says.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PersonDevice {
    /// The device's ID, by which spaces name it as a member.
    pub id: MemberId,
    /// This device itself.
    pub this_device: bool,
    /// On the list and not revoked. A revoked device reaches none of the
    /// person's spaces any more, and stays on the list as revoked. A
    /// device that a recovery agent's route added is active while it still
    /// waits, and reaches none of the person's spaces until its wait ends
    /// or a `confirm` clears it (ext-recovery-agent.md).
    pub active: bool,
    /// The list member that added it: a device of the person, or the
    /// recovery key or passkey member the person came back with, which
    /// [`Device::devices`] does not list. `None` for the person's first
    /// device, and for a device added before a list checkpoint after
    /// which this device no longer holds that `add` (identity.md, "List
    /// checkpoints").
    pub added_by: Option<MemberId>,
}

/// What can bring this device's person back when every device of it is
/// lost: the recovery keys, passkey members and recovery agents on its
/// device list that are not revoked (identity.md, "Kinds of list member").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Recovery {
    /// Recovery sheets made and not revoked, each a recovery key on the
    /// list ([`Device::create_recovery_sheet`]).
    pub sheets: usize,
    /// Passkeys added and not revoked, each a passkey member on the list
    /// ([`Device::add_passkey`]).
    pub passkeys: usize,
    /// Recovery agents named and not revoked (ext-recovery-agent.md).
    pub agents: usize,
}

impl Recovery {
    /// Whether anything can bring the person back: a sheet, a passkey or
    /// an agent.
    pub fn exists(&self) -> bool {
        self.sheets + self.passkeys + self.agents > 0
    }
}

impl Device {
    /// The devices of this device's person, as this device's copy of the
    /// person's signed device list says now, revoked ones included, in the
    /// order the list added them. Empty for a device of no person. A
    /// recovery key, a passkey or an agent is no device: [`Device::recovery`]
    /// counts those.
    ///
    /// Every device of the person holds and checks the same list, so each
    /// gives the same devices once it holds the same events: another
    /// device's change shows here once its list event arrives, and
    /// [`Event::DevicesChanged`](super::Event::DevicesChanged) tells when.
    /// The list holds keys, not names: a device's name is the
    /// application's to keep. This reads this device's own person only,
    /// and tells the application nothing this device does not already
    /// hold.
    pub async fn devices(&self) -> Vec<PersonDevice> {
        let me = self.engine().device_id();
        self.engine()
            .own_list_members()
            .await
            .into_iter()
            .filter(|member| member.kind == Kind::Device)
            .map(|member| PersonDevice {
                id: MemberId::device(member.device),
                this_device: member.device == me,
                active: member.active,
                added_by: member.added_by.map(MemberId::device),
            })
            .collect()
    }

    /// What can bring this device's person back when every device of it is
    /// lost, as this device's copy of the person's device list says now:
    /// each recovery sheet and passkey is an entry signed on that list, so
    /// every device of the person gives the same answer once it holds the
    /// same events ([`Event::DevicesChanged`](super::Event::DevicesChanged)
    /// tells when it changes). Nothing for a device of no person.
    ///
    /// A sheet counts from the moment it is made: the list cannot tell
    /// whether the person still has the paper. An application that asks
    /// whether it was stored keeps that answer itself.
    pub async fn recovery(&self) -> Recovery {
        let mut recovery = Recovery::default();
        for member in self.engine().own_list_members().await {
            if !member.active {
                continue;
            }
            match member.kind {
                Kind::RecoveryKey => recovery.sheets += 1,
                Kind::PasskeyMember => recovery.passkeys += 1,
                Kind::RecoveryAgent => recovery.agents += 1,
                Kind::Device => {}
            }
        }
        recovery
    }
}
