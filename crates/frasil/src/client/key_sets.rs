//! The key-set conflicts a device keeps (crypto.md, 3.12 Key-set pins).

use super::{Device, MemberId, SpaceId};
use crate::error::Result;
use frasil_crypto::device::DeviceId;

/// A valid key-set statement of a member device that contradicted the one
/// this device pinned for it (`KeySetConflict`, crypto.md, 3.12 Key-set
/// pins): that device signed two key sets, or both its Ed25519 and
/// ML-DSA-65 keys are in other hands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeySetConflict {
    /// The space whose unit carried the statement.
    pub space: SpaceId,
    /// The statement's `seq`.
    pub seq: u64,
}

impl Device {
    /// The key-set statements of `member`'s device that contradicted this
    /// device's pin of it, in the order found: the first
    /// [`MAX_KEY_SET_CONFLICTS`](crate::MAX_KEY_SET_CONFLICTS) at most,
    /// each also reported once as
    /// [`Event::KeySetConflict`](super::Event::KeySetConflict). Those found
    /// in spaces kept at rest are kept at rest with the pin, so they are
    /// given here after a restart, and after a report the application
    /// missed; those found in a space kept in memory only are given while
    /// the device is open. Empty for a device this device holds no pin of.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn key_set_conflicts(&self, member: MemberId) -> Result<Vec<KeySetConflict>> {
        let device = DeviceId(*member.as_bytes());
        Ok(self
            .engine()
            .key_set_conflicts(&device)
            .await?
            .into_iter()
            .map(|conflict| KeySetConflict {
                space: SpaceId::of(conflict.space),
                seq: conflict.seq,
            })
            .collect())
    }
}
