//! Decisions a replica takes from what it holds: settling a snapshot
//! (units.md, section 3.6), confirming a stub (section 3.9), whom a missing
//! head is reported against (section 3.13), whether heads another side sent
//! are acknowledged (section 3.14), and a partial replica's verdict
//! on a unit (section 3.15).

use crate::body::Stub;
use frasil_base::time::{Reading, lower};
use std::collections::BTreeSet;

/// Section 3.6, "Settling", at a replica, in order:
///
/// ```text
/// settled(s):
///   1. s is stable (roster.md).                                         Settled
///   2. lower(first sight of s, now) >= gap_key_timeout.                 Settled
///   3. Otherwise.                                                       Unsettled
/// ```
///
/// Step 2 bounds a space that never reaches stability, such as one whose
/// recovery member never signs. Returns whether `s` is settled.
pub fn settled(stable: bool, first_sight: &Reading, now: &Reading, gap_key_timeout: u64) -> bool {
    stable || lower(first_sight, now) >= gap_key_timeout
}

/// Whether a stub that a space event rests on counts (section 3.9,
/// "Confirming heights").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StubDecision {
    /// The parent is held in full.
    HeldInFull,
    /// Two different signers sign the same stub.
    TwoSignersAgree,
    /// Only one signer signs it, perhaps more than once: the space event
    /// stays pending.
    OneSigner,
    /// Two stubs disagree for one ID: every event that has it as a parent
    /// stays pending until the replica holds the event itself.
    StubsDisagree,
}

impl StubDecision {
    /// Whether the space event that rests on the stub is placed.
    pub fn placed(self) -> bool {
        matches!(self, Self::HeldInFull | Self::TwoSignersAgree)
    }
}

/// Section 3.9, "Confirming heights": for every parent of a space event
/// that a replica places against a stub, it either fetches the parent in
/// full, or holds the same stub from two signed sources by two different
/// signers. `sources` are the signed sources that gave the stub: each
/// signer, and the stub it gave.
pub fn confirm_stub<S: Ord>(held_in_full: bool, sources: &[(S, Stub)]) -> StubDecision {
    if held_in_full {
        return StubDecision::HeldInFull;
    }
    let stubs: BTreeSet<&Stub> = sources.iter().map(|(_, stub)| stub).collect();
    if stubs.len() > 1 {
        return StubDecision::StubsDisagree;
    }
    let signers: BTreeSet<&S> = sources.iter().map(|(signer, _)| signer).collect();
    if signers.len() >= 2 {
        StubDecision::TwoSignersAgree
    } else {
        StubDecision::OneSigner
    }
}

/// Whom a head statement's missing head is reported against (section
/// 3.13, "Head statements").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatementOutcome {
    /// The peer served the statement's heads and their past.
    Consistent,
    /// The peer served less, the statement's author supplied them, and the
    /// peer had acknowledged them or still lacked them after
    /// `withholding_grace`: the peer was withholding (`Withheld`).
    WithheldByPeer,
    /// The author supplied them, but the peer may simply not have received
    /// them yet: nothing is reported.
    NotReported,
    /// The author answered `Missing` for them: the statement is junk
    /// (`BadStatement`), reported against its author.
    BadStatement,
}

/// A receiver that cannot obtain a statement's heads, or their past, asks
/// the statement's author first. If the author does not supply them, the
/// statement is junk. If it does, a peer that served less was withholding
/// when it had acknowledged them, or when its `Missing` answers for them
/// span at least `withholding_grace`: `missing_for` is the time from its
/// first `Missing` to its latest, on the receiver's monotonic clock.
pub fn statement_outcome(
    peer_serves: bool,
    author_supplies: bool,
    peer_acknowledged: bool,
    missing_for: u64,
    withholding_grace: u64,
) -> StatementOutcome {
    if peer_serves {
        StatementOutcome::Consistent
    } else if !author_supplies {
        StatementOutcome::BadStatement
    } else if peer_acknowledged || missing_for >= withholding_grace {
        StatementOutcome::WithheldByPeer
    } else {
        StatementOutcome::NotReported
    }
}

/// How a replica holds a head that the other side sent in `Heads` (section
/// 3.14, step 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeldAs {
    /// Placed (events.md, "Placement and order"), and so stored as the
    /// device stores the log.
    Placed,
    /// Pending on a parent.
    Pending,
    /// Waiting for the genesis.
    AwaitingGenesis,
    /// At a partial replica, waiting for the system stream.
    AwaitingSystemStream,
    /// Witnessed, not placed (section 3.15).
    Witnessed,
    /// A stub of the base the replica started from.
    BaseStub,
    /// Not held at all.
    Absent,
}

/// Whether a replica started from a space snapshot, and whether its base
/// is in use (section 3.13, "An acknowledgement from a base").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BaseUse {
    /// The replica holds no base.
    None,
    /// Its base is in use: the snapshot is no longer provisional and its
    /// sender reaches the space.
    InUse,
    /// Its base is not yet in use.
    NotInUse,
}

/// Section 3.14, step 5: whether a device sends `Ack` of heads the other
/// side last sent, though nothing arrives for it to store. Only toward a
/// member (`toward_member`), once both sides have sent `Admit` for the
/// attach (`admitted_each_other`), not while the device follows the space
/// only to check a welcome (`under_check`), and not while its base is not
/// in use (`base`); only when there are heads and each is placed, or is a
/// stub of a base in use, none placed against a stub of a unit not yet
/// judged (`on_unjudged_stub`); and only once on a connection: not when
/// each head was acknowledged there before, or lies in the past of heads
/// that were (`acknowledged_on_connection`).
pub fn acknowledges_held(
    toward_member: bool,
    admitted_each_other: bool,
    under_check: bool,
    base: BaseUse,
    heads: &[HeldAs],
    on_unjudged_stub: bool,
    acknowledged_on_connection: bool,
) -> bool {
    toward_member
        && admitted_each_other
        && !under_check
        && base != BaseUse::NotInUse
        && !heads.is_empty()
        && heads.iter().all(|held| {
            *held == HeldAs::Placed || (*held == HeldAs::BaseStub && base == BaseUse::InUse)
        })
        && !on_unjudged_stub
        && !acknowledged_on_connection
}

/// A partial replica's verdict on a unit `u` whose writer's removal `r` it
/// holds (section 3.15, "Proven order").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PartialVerdict {
    /// `r` is proven in the past of `u`: `NotAWriter`.
    NotAWriter,
    /// `u` is proven before `r`, by a `Path` from `r` down to `u`: valid.
    Valid,
    /// Its order against `r` is not proven: pending, never applied.
    Pending,
}

/// Section 3.15: a partial replica counts a space event `r` as in the past
/// of `u` only when it is among `u`'s parents, or in the past of such a
/// space event through space events, or a `Path` from `u` down to `r`
/// checks (`r_in_past_proven`); and counts `u` as before `r` only when a
/// `Path` from `r` down to `u` checks (`u_before_r_proven`). A unit whose
/// verdict depends on an order it has not proven is pending: a unit
/// concurrent with its writer's removal can never be proven before it, so
/// it is never applied.
pub fn partial_verdict(r_in_past_proven: bool, u_before_r_proven: bool) -> PartialVerdict {
    if r_in_past_proven {
        PartialVerdict::NotAWriter
    } else if u_before_r_proven {
        PartialVerdict::Valid
    } else {
        PartialVerdict::Pending
    }
}
