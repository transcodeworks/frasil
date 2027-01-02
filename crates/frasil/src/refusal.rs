//! The codes a peer refuses with, as the wire writes them: what
//! [`Error::peer_code`](crate::Error::peer_code),
//! [`PeerStatus::closed_code`](crate::PeerStatus::closed_code) and
//! [`PeerStatus::refused`](crate::PeerStatus::refused) hold. Compare with
//! these rather than with a string of your own, so that a misspelt name
//! does not compile.
//!
//! A code that names a class of the specification, such as
//! `quota_exceeded` for a library with no room, reaches an application as
//! that class ([`Error::Class`](crate::Error::Class)), not as a code.

/// The peer's rate limit: try again after a wait (transport.md, "Reason
/// codes").
pub const RATE_LIMITED: &str = "rate_limited";
/// The peer's budget is spent for now: try again after a wait.
pub const BUSY: &str = "busy";
/// The request named no credential the peer takes (transport.md, "Reason
/// codes"): the application signs in again.
pub const UNAUTHENTICATED: &str = "unauthenticated";
/// A credential refused, or a message sent with no right to it.
pub const CREDENTIAL_REFUSED: &str = "credential_refused";
/// The peer does not authorise this request (peers.md, "Refusal codes").
pub const NOT_AUTHORIZED: &str = "not_authorized";
/// Nothing is held at the address asked for.
pub const NOT_FOUND: &str = "not_found";
/// The peer handed the space over to another peer (peers.md, "Hosting a
/// space").
pub const MOVED: &str = "moved";
/// The peer executed an erasure of the space and keeps nothing of it
/// (peers.md, "Erasure").
pub const ERASED: &str = "erased";
/// The stream is released (peers.md, "Release and restore").
pub const RELEASED: &str = "released";
/// What was put conflicts with what the peer holds.
pub const CONFLICT: &str = "conflict";
/// Over a size or count limit of the peer's.
pub const TOO_LARGE: &str = "too_large";
/// The space's library is closed (ext-libraries.md).
pub const LIBRARY_CLOSED: &str = "library_closed";
/// The space names no library the peer keeps (ext-libraries.md).
pub const NO_LIBRARY: &str = "no_library";
/// The peer keeps as many streams of the space as it allows.
pub const STREAM_LIMIT: &str = "stream_limit";
/// The space uses an extension the peer does not run.
pub const EXTENSION_REQUIRED: &str = "extension_required";
/// The peer holds as many recovery entries as it allows.
pub const RECOVERY_ENTRIES_FULL: &str = "recovery_entries_full";
/// The message breaks a rule of the connection's purpose (transport.md,
/// section 3.10).
pub const PURPOSE_VIOLATION: &str = "purpose_violation";
/// A frame or message that does not read.
pub const MALFORMED: &str = "malformed";
/// An exchange mailbox that a Cancel marked (admission.md, 3.6 Exchange
/// mailboxes).
pub const CANCELLED: &str = "cancelled";
/// The other end runs another protocol revision; a connection that ends
/// with it is [`Error::OtherRevision`](crate::Error::OtherRevision).
pub const REVISION_MISMATCH: &str = "revision_mismatch";

#[cfg(test)]
mod tests {
    use super::*;
    use frasil_admission::AdmissionClass;

    /// Every constant is a code one of the wire's lists names.
    #[test]
    fn every_code_is_the_wires() {
        let peers = |name| frasil_peers::Code::from_name(name).is_some();
        let closes = |name| frasil_transport::Code::from_name(name).is_some();
        let reasons = |name| frasil_transport::codes::reason_status(name).is_some();
        for code in [
            RATE_LIMITED,
            BUSY,
            UNAUTHENTICATED,
            CREDENTIAL_REFUSED,
            NOT_AUTHORIZED,
            NOT_FOUND,
            MOVED,
            ERASED,
            RELEASED,
            CONFLICT,
            TOO_LARGE,
            LIBRARY_CLOSED,
            NO_LIBRARY,
            STREAM_LIMIT,
            EXTENSION_REQUIRED,
            RECOVERY_ENTRIES_FULL,
            PURPOSE_VIOLATION,
            MALFORMED,
            REVISION_MISMATCH,
        ] {
            assert!(peers(code) || closes(code) || reasons(code), "{code}");
        }
        assert_eq!(
            AdmissionClass::Cancelled.reason().map(|(name, _)| name),
            Some(CANCELLED)
        );
    }
}
