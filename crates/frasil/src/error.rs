//! The client's errors.
//!
//! A client's interface may merge error classes (overview.md, "Error
//! classes"); this one keeps the class a check named wherever one did, so
//! an application can tell `Malformed` from `BadSignature`, and adds the
//! failures that are the client's own: its store, its randomness, and the
//! acts it refuses to sign. Each error's message says what happened and
//! what to do about it.
//!
//! A program branches on the variant, or on [`Error::code`], and never on
//! the message: the message is for people, and its words may change from
//! one release to the next. Codes, variants and their fields do not.
//! `docs/errors.md` lists every code, what it means and what to do.

use frasil_base::errors::Class;
use frasil_store::StoreError;

/// A failure of the client.
///
/// Match on the variant, or compare [`Error::code`]; do not search the
/// message, which is for people and may change.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A check of the specification failed with this class, named in
    /// UpperCamelCase as the specification writes it: what another party
    /// sent, or the store held, was refused.
    Class(&'static str),
    /// The store or the device-bound slot failed: its medium did, not a
    /// record (at-rest.md, "What the application provides").
    Store(String),
    /// The store, or a file the device writes, had no room for a write:
    /// the disk is full, the user's disk quota ran out, or a browser
    /// refused a write past the origin's quota. The write that met it
    /// changed nothing, and the store works as before; a call that writes
    /// in steps, as a long `set_text` does, keeps the steps before it. The
    /// same call can succeed once there is room. The text is the medium's.
    ///
    /// Raised where the medium says so: SQLite's `SQLITE_FULL`, the
    /// operating system's "no space" and "quota exceeded" errors, a
    /// `QuotaExceededError` of IndexedDB or of a store the application
    /// supplies, and a store with no room for an object's parts after the
    /// device dropped what it caches. A medium that fails another way when
    /// it is full, as SQLite does when a disk quota runs out under it (an
    /// I/O error), fails with [`Store`](Self::Store).
    StoreFull(String),
    /// The unlock key given to a device that is open is not the key its
    /// keys are sealed under, so keys sealed again under it would not open
    /// at the next start: nothing was changed. Raised where the device can
    /// tell: by the calls that seal its keys again (`make_person`,
    /// `join_person`, `join_person_via_peer`, `recover_from_sheet`,
    /// `recover_from_passkey`), which check the key against the sealed keys
    /// the device opened with, held in memory.
    ///
    /// Opening a device with a wrong key is not this error: the cipher
    /// that seals the keys tells a wrong key from damaged bytes no more
    /// than it opens either, and [`Device::open`](crate::Device::open)
    /// fails with the class `Decrypt` for both.
    WrongUnlockKey,
    /// The store's head moved under this device: another process of the
    /// same device committed first (at-rest.md, "Committing").
    Conflict,
    /// The platform has no working source of randomness, so the client
    /// signs, seals and wraps nothing (crypto.md, "Primitives").
    NoRandomness,
    /// The device does not hold this space.
    UnknownSpace,
    /// The device does not hold this stream, or no adapter reads it.
    UnknownStream,
    /// The device may not act as asked in the space at its current view:
    /// it is not a member, or its level does not allow it. Nothing was
    /// signed.
    NotAllowed(&'static str),
    /// The device must sync before it signs this. Either it was restored,
    /// and has not synced this log since, and writes nothing there until
    /// it has (at-rest.md, "After a restore"; events.md, "Restored devices
    /// sync before writing"). Or it holds a change of members that it
    /// cannot judge yet, and it changes no members or keys until it can: no
    /// admission, grant, invite link, rotation, checkpoint, key delivery,
    /// top-up of body keys or removal of another member. That change may be
    /// one it may have seen placed before a restart and cannot place yet
    /// (units.md, 3.15 Partial replicas, "Keeping what it placed"); or one
    /// by an administrator that arrived before what it rests on, such as
    /// the record object of a checkpoint before it, which holds the device
    /// back for a bounded time: 60 seconds at most per administrator, and
    /// per space 180 for those that administer and 60 for those that no
    /// longer do, coming back a second for every ten that pass (roster.md, 3.18 Handing out keys while an event waits). It may be
    /// in this space, or in another space whose members this space's keys
    /// reach: the parent of a restricted space, the space a carve-out was
    /// made from, or a space granted to one of these, in turn. It reads and
    /// edits meanwhile, and
    /// [`Space::is_write_ready`](crate::Space::is_write_ready) stays
    /// `true`, except in a space that owes a rotation for a member it lost:
    /// an edit there waits for that rotation, and fails with this error
    /// too, while [`Space::is_write_ready`](crate::Space::is_write_ready)
    /// is `false` and [`Space::write_state`](crate::Space::write_state) is
    /// [`WriteWait::RotationDue`](crate::WriteWait::RotationDue). The
    /// device fetches what that change rests on by itself, from a
    /// peer or a member that holds it, and the call goes through once it
    /// has; a change of members asked through [`Space`](crate::Space) waits
    /// a few seconds for that before it fails.
    ///
    /// And any write in a space where the device lacks events it signed
    /// itself, and would not keep the next: its last one, which nobody
    /// acknowledged, or one before with nearly as many of its events, or
    /// bytes, waiting after it as it keeps. It writes there again only once
    /// a peer or a member handed over what it lacks. Where none holds that,
    /// it never does, and takes part again as a new device.
    /// [`Space::is_write_ready`](crate::Space::is_write_ready) is `false`
    /// meanwhile. Nothing was signed.
    SyncBeforeWriting,
    /// The device knows of a change that cost the space a device, or of a
    /// checkpoint in effect of a space it grants, and the space has not
    /// rotated since: it writes nothing there until it has. So too while a
    /// space it grants has yet to answer such a change and this device
    /// could make that answer (keys.md, "Cascades", "Before the cascade").
    /// [`Space::is_write_ready`](crate::Space::is_write_ready) is `false`
    /// meanwhile, and [`Space::write_state`](crate::Space::write_state) is
    /// [`WriteWait::RotationDue`](crate::WriteWait::RotationDue).
    RotationDue,
    /// An adapter refused the change before it was written.
    Adapter(String),
    /// An edit holds an operation that no unit can carry, and nothing of
    /// the edit was written. An edit of any size is written in as many
    /// units as it needs, each ending where one of Loro's changes ends
    /// (adapter-loro.md, 3.1 Writing); this is one change that alone is
    /// more bytes than a signed unit carries (units.md, "Limits") or breaks
    /// a limit of adapter-loro.md's step 4, such as a long string inserted
    /// into a text or set as a map's value in one operation, or a large
    /// binary value. The message names its counters. A long text belongs in
    /// a text container, written with `Document::set_text`, which divides
    /// it; large opaque data belongs in an object, put with `Blobs::put`,
    /// whose ID the document then holds.
    OperationTooLarge(String),
    /// A connection failed with no refusal: the address did not resolve,
    /// nothing answered, the transport broke or stalled, or the peer
    /// answered an HTTP status of 500 or more, which is a failure of its
    /// own. Trying again later may succeed. A peer that answered and
    /// refused is [`PeerRefused`](Self::PeerRefused).
    Connection(String),
    /// A peer, or a server in front of it, answered and refused: a
    /// WebSocket handshake answered with an HTTP status of 400 to 499, a
    /// close of the peer's with a code other than `done` and `reconnect`
    /// (transport.md, "Close codes"), or a request the peer refused with a
    /// reason code (transport.md, "Reason codes"; peers.md, "Refusal
    /// codes"). Unlike [`Connection`](Self::Connection), somebody answered:
    /// the same call at once meets the same answer. A code that names a
    /// class of the specification is that [`Class`](Self::Class) instead,
    /// such as `QuotaExceeded` for a library that is full.
    ///
    /// In a browser a WebSocket that fails to open shows no HTTP status,
    /// so a refused handshake there is a [`Connection`](Self::Connection).
    ///
    /// The refusal is behind a pointer so that this variant does not make
    /// every error, and every result that may hold one, larger.
    PeerRefused(Box<PeerRefusal>),
    /// A deadline passed.
    Timeout,
    /// A deposit in a device mailbox, such as a welcome, was not accepted
    /// yet: the peer answered `busy` or `rate_limited`, or was not reached
    /// (the message says which). The device keeps the item at rest and
    /// deposits it again by itself, with a growing wait, for up to 30 days
    /// (transport.md, "A sender keeps what was refused");
    /// [`Event::Delivered`](crate::Event::Delivered) tells when a peer took
    /// it.
    Delayed(String),
    /// A comparison's time limit passed, and the caller asked to stop
    /// there rather than replace the text: nothing was written.
    LimitPassed,
    /// An argument does not read: the message says which.
    Invalid(&'static str),
    /// This build of the client does not do what was asked: the message
    /// names the feature that does.
    Unsupported(&'static str),
    /// The stream is released (peers.md, "Release and restore"): peers
    /// answer `released` (410) for it and refuse its new units, so the
    /// device writes none until a writer restores it.
    Released,
    /// The device's store, or a space file, was written under another
    /// protocol revision, so what it holds may not open under this one
    /// (overview.md, "Version policy"; at-rest.md, "Continuity"). Nothing
    /// of it was read or changed. Such a store is not usable by this
    /// revision: a new device, on an empty store, gets what peers and
    /// members of this revision hold by sync.
    IncompatibleData,
    /// The peer or member at the other end runs another protocol
    /// revision (`RevisionMismatch`, overview.md, "Version policy"): the
    /// connection ended, and connecting again meets the same refusal.
    OtherRevision,
    /// The space uses a hook a later document of protocol 1 defines, which
    /// this build does not implement (roster.md, "The space descriptor",
    /// 2.8 The checkpoint record and 3.16): this device holds what uses it,
    /// and signs nothing more in the space. Nothing was signed;
    /// [`Event::NeedsLaterVersion`](crate::Event::NeedsLaterVersion) told
    /// the application.
    NeedsLaterVersion,
    /// The space is unhosted (ext-unhosted-spaces.md): no always-on peer
    /// ever holds it, and this asks for one, or for a member connection
    /// that is not there (the message says which). Nothing was signed,
    /// sent or kept, and nothing waited on a peer.
    Unhosted(&'static str),
}

/// How a peer refused: what [`Error::PeerRefused`] carries.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerRefusal {
    /// The HTTP status, 400 to 499, when the refusal was an HTTP answer;
    /// [`Error::peer_status`] reads it.
    pub status: Option<u16>,
    /// The peer's code as the wire writes it, such as `rate_limited`,
    /// `busy` or `not_found`; [`Error::peer_code`] reads it, and
    /// [`refusal`](crate::refusal) names the codes. Lower-case letters,
    /// digits and `_`, 64 at most: what a peer sends in another form is
    /// not passed on.
    pub code: Option<String>,
    /// The transport's words, or the code again, for a log.
    pub detail: String,
}

impl Error {
    /// The failure of a check of the specification.
    pub fn class(class: impl Class) -> Self {
        Self::Class(class.name())
    }

    /// The joiner's Cancel, read by the approver once the code is shown,
    /// as the approver reports it: `Mismatch`, since a joiner cancels
    /// there only when its person says the codes differ (admission.md,
    /// 3.1 The joiner, step 7; 3.2 The approver, "While the person
    /// compares"). Any other failure is its own.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) fn for_approver(self) -> Self {
        match self {
            Self::Class("Cancelled") => Self::Class("Mismatch"),
            error => error,
        }
    }

    /// A stable name for this failure, for programs, logs, metrics and
    /// bindings. For a failed check of the specification it is the class in
    /// snake case, as the wire writes it (`missing`, `quota_exceeded`;
    /// overview.md, "Error classes"), and [`class_name`](Self::class_name)
    /// gives the class itself. For the client's own failures it is the
    /// variant's name in snake case (`store`, `connection`), and
    /// `invalid_input` for [`Invalid`](Self::Invalid). A failure keeps its
    /// code from one release to the next; its message may change.
    ///
    /// A class and a variant may share a code: the class `Timeout` of an
    /// admission and [`Timeout`](Self::Timeout) are both `timeout`, and
    /// only the first has a class name.
    pub fn code(&self) -> std::borrow::Cow<'static, str> {
        use std::borrow::Cow::Borrowed;
        match self {
            Self::Class(name) => frasil_base::errors::snake_case(name).into(),
            Self::Store(_) => Borrowed("store"),
            Self::StoreFull(_) => Borrowed("store_full"),
            Self::WrongUnlockKey => Borrowed("wrong_unlock_key"),
            Self::Conflict => Borrowed("conflict"),
            Self::NoRandomness => Borrowed("no_randomness"),
            Self::UnknownSpace => Borrowed("unknown_space"),
            Self::UnknownStream => Borrowed("unknown_stream"),
            Self::NotAllowed(_) => Borrowed("not_allowed"),
            Self::SyncBeforeWriting => Borrowed("sync_before_writing"),
            Self::RotationDue => Borrowed("rotation_due"),
            Self::Adapter(_) => Borrowed("adapter"),
            Self::OperationTooLarge(_) => Borrowed("operation_too_large"),
            Self::Connection(_) => Borrowed("connection"),
            Self::PeerRefused(_) => Borrowed("peer_refused"),
            Self::Timeout => Borrowed("timeout"),
            Self::Delayed(_) => Borrowed("delayed"),
            Self::LimitPassed => Borrowed("limit_passed"),
            Self::Invalid(_) => Borrowed("invalid_input"),
            Self::Unsupported(_) => Borrowed("unsupported"),
            Self::Released => Borrowed("released"),
            Self::IncompatibleData => Borrowed("incompatible_data"),
            Self::OtherRevision => Borrowed("other_revision"),
            Self::NeedsLaterVersion => Borrowed("needs_later_version"),
            Self::Unhosted(_) => Borrowed("unhosted"),
        }
    }

    /// The class's name, for a failure of a check of the specification.
    pub fn class_name(&self) -> Option<&'static str> {
        match self {
            Self::Class(name) => Some(name),
            _ => None,
        }
    }

    /// What to do about it, in a sentence an application can show or log.
    /// For a class, the sentence is the class's where admission names one
    /// that a person acts on (admission.md, 2.14 Error classes; roster.md,
    /// 3.6 Authority at the place; identity.md, 2.11 Error classes).
    pub fn what_to_do(&self) -> &'static str {
        match self {
            Self::Class("AlreadyMember") => {
                "check whether the device holds the space already; if it does not, an administrator removes the device from the space and invites it again"
            }
            Self::Class("AlreadyListed") => {
                "the device's keys are on the person's list, though its person may not have confirmed the admission: if the device does not hold the person, revoke it from the list; it is added again only with new device keys"
            }
            Self::Class("Timeout") => {
                "the pairing took longer than its deadline allows: start a new one, and answer the code within it"
            }
            Self::Class("SelfGrant") => {
                "the joining device showed this device's own keys, and a device cannot admit itself: run the exchange on the device that is to join, and do not admit a device that shows these keys"
            }
            Self::Class("Mismatch" | "CommitmentMismatch") => {
                "a person did not confirm the codes as the same, on this device or the other, and the exchange may have been tampered with: do not retry it; check that both screens belong to the devices meant to take part before starting a new one"
            }
            Self::Class("Cancelled") => {
                "the other side, or this application, ended the exchange before the device was admitted: start a new one; if it keeps failing, an administrator removes the device and invites it again"
            }
            Self::Class("GrantCycle") => {
                "the grant would make the spaces grant one another in a circle, where one grant delivers nothing: grant the other way round only, or remove the grant that closes the circle first"
            }
            Self::Class("GrantTooDeep") => {
                "the grant would make a chain of spaces granted to one another longer than eight: grant a space nearer the top of the chain, or grant its members directly"
            }
            Self::Class("Missing") => {
                "what this needs has not reached this device whole: let it sync with a peer or a member that holds it, then try again; for a blob's bytes, ask Blobs::availability why; a document whose earlier state came in a space snapshot this device no longer finds stays unread here, and the members that hold it read it whole"
            }
            Self::Class(_) => {
                "nothing was taken; check that both sides run the same protocol, and report it if it persists"
            }
            Self::Store(_) => {
                "check that the store's location is writable and has space, then open the device again"
            }
            Self::StoreFull(_) => {
                "make room on the device, or in a browser ask for persistent storage (navigator.storage.persist()), then call again"
            }
            Self::WrongUnlockKey => {
                "pass the unlock key the device was opened with; nothing was changed"
            }
            Self::Conflict => {
                "another process opened this device's store; open each device in one process only"
            }
            Self::NoRandomness => "run on a platform with a working source of randomness",
            Self::UnknownSpace => {
                "create the space, join it, or open one that Device::spaces lists"
            }
            Self::UnknownStream => {
                "open a stream that Space::streams lists, or wait until its first change arrives"
            }
            Self::NotAllowed(_) => {
                "ask a member who administers the space for the level this needs"
            }
            Self::SyncBeforeWriting => {
                "connect to a peer or another member and let the device sync, then try again"
            }
            Self::RotationDue => {
                "stay connected: the space rotates its keys by itself, then writes go through"
            }
            Self::Adapter(_) => "change the edit so that it makes a valid change, then write again",
            Self::OperationTooLarge(_) => {
                "write a long text with Document::set_text, which divides it, and put large opaque data in an object with Blobs::put, keeping its ID in the document; or make the operation smaller"
            }
            Self::Connection(_) => "check the address and the network, then connect again",
            Self::PeerRefused(_) => {
                "the peer answered and refused: for 401 or 403, or credential_refused, sign in again or check the credentials the application gives; for 429, rate_limited or busy, wait and try again; the device presents its spaces again by itself"
            }
            Self::Timeout => "try again, or check the connection",
            Self::Delayed(_) => {
                "nothing to do: the device delivers it by itself once the peer takes it"
            }
            Self::LimitPassed => {
                "give the comparison a longer limit, or let it replace the changed part past the limit"
            }
            Self::Invalid(_) => "pass a value of the form the message names",
            Self::Unsupported(_) => "build the client with the feature the message names",
            Self::Released => "restore the stream first, or write in another one",
            Self::IncompatibleData => {
                "open a new device on an empty store; this revision does not read the old one"
            }
            Self::OtherRevision => "update this app or the peer, so that both run the same release",
            Self::NeedsLaterVersion => {
                "update this app: the space needs a version of Frasil that this build is not"
            }
            Self::Unhosted(_) => {
                "the space is unhosted and never reaches a peer, as the message says: do what needs a peer, and make restricted spaces, carve-outs and references, in a space that peers host; put without waiting for a peer to hold the bytes; admit members nearby, or with Space::admit_member in a build with member connections; to leave, connect another member's device first, an administering one for a leave request"
            }
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Class(name) => write!(f, "refused: {name}"),
            Self::Store(message) => write!(f, "the store failed: {message}"),
            Self::StoreFull(message) => write!(f, "the store is full: {message}"),
            Self::WrongUnlockKey => {
                f.write_str("the unlock key is not the one this device's keys are sealed under")
            }
            Self::Conflict => f.write_str("another process of this device committed first"),
            Self::NoRandomness => f.write_str("the platform has no working source of randomness"),
            Self::UnknownSpace => f.write_str("this device does not hold the space"),
            Self::UnknownStream => f.write_str("this device does not hold the stream"),
            Self::NotAllowed(why) => write!(f, "not allowed: {why}"),
            Self::SyncBeforeWriting => f.write_str(
                "this device must sync before it changes members or keys in this space, \
                     or, after a restore, before it writes there",
            ),
            Self::RotationDue => f.write_str("the space must rotate before this device writes"),
            Self::Adapter(message) => write!(f, "the adapter refused the change: {message}"),
            Self::OperationTooLarge(message) => {
                write!(f, "an operation is too large for any unit: {message}")
            }
            Self::Connection(message) => write!(f, "the connection failed: {message}"),
            Self::PeerRefused(refusal) => write!(f, "the peer refused: {}", refusal.detail),
            Self::Timeout => f.write_str("a deadline passed"),
            Self::Delayed(why) => write!(f, "delivery delayed: {why}"),
            Self::LimitPassed => {
                f.write_str("the comparison's time limit passed, and nothing was written")
            }
            Self::Invalid(why) => write!(f, "invalid: {why}"),
            Self::Unsupported(why) => write!(f, "not in this build: {why}"),
            Self::Released => f.write_str("the stream is released"),
            Self::IncompatibleData => {
                f.write_str("the data was written under another protocol revision")
            }
            Self::OtherRevision => f.write_str("the other end runs another protocol revision"),
            Self::NeedsLaterVersion => {
                f.write_str("the space needs a later version of Frasil than this build")
            }
            Self::Unhosted(why) => write!(f, "the space is unhosted: {why}"),
        }?;
        if f.alternate() {
            write!(f, "; {}", self.what_to_do())?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        if error.is_full() {
            Self::StoreFull(error.message().to_owned())
        } else {
            Self::Store(error.message().to_owned())
        }
    }
}

impl From<frasil_crypto::NoRandomness> for Error {
    fn from(_: frasil_crypto::NoRandomness) -> Self {
        Self::NoRandomness
    }
}

impl From<frasil_base::ErrorClass> for Error {
    fn from(class: frasil_base::ErrorClass) -> Self {
        Self::class(class)
    }
}

impl Error {
    /// A file at `path` failed with `error`: [`StoreFull`](Self::StoreFull)
    /// when the disk had no room (`ENOSPC`) or the user's disk quota ran
    /// out (`EDQUOT`), [`Store`](Self::Store) otherwise.
    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        not(any(feature = "sqlite", feature = "space-files")),
        allow(dead_code)
    )]
    pub(crate) fn of_file(path: &std::path::Path, error: &std::io::Error) -> Self {
        let message = format!("{}: {error}", path.display());
        match error.kind() {
            std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded => {
                Self::StoreFull(message)
            }
            _ => Self::Store(message),
        }
    }

    /// A refusal a peer answered: [`PeerRefused`](Self::PeerRefused), for
    /// an application that builds one, as in a test of its own handling.
    pub fn peer_refused(status: Option<u16>, code: Option<String>, detail: String) -> Self {
        Self::PeerRefused(Box::new(PeerRefusal {
            status,
            code,
            detail,
        }))
    }

    /// A refusal of the peer's with this reason code, the code as its
    /// words. The code is the peer's text: one that is not written as the
    /// wire writes a code, in at most 64 lower-case letters, digits and
    /// `_`, is not passed on, so that what an application logs or shows of
    /// a refusal is never text of a peer's choosing.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn refused_with(code: impl Into<String>) -> Self {
        let code = code.into();
        let written = !code.is_empty()
            && code.len() <= 64
            && code
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
        if written {
            Self::peer_refused(None, Some(code.clone()), code)
        } else {
            Self::peer_refused(None, None, "a reason code that does not read".into())
        }
    }

    /// The HTTP status a peer refused with, for a
    /// [`PeerRefused`](Self::PeerRefused) that was an HTTP answer.
    pub fn peer_status(&self) -> Option<u16> {
        match self {
            Self::PeerRefused(refusal) => refusal.status,
            _ => None,
        }
    }

    /// The code a peer refused with, as the wire writes it, for a
    /// [`PeerRefused`](Self::PeerRefused) that carried one; compare it
    /// with the constants of [`refusal`](crate::refusal).
    pub fn peer_code(&self) -> Option<&str> {
        match self {
            Self::PeerRefused(refusal) => refusal.code.as_deref(),
            _ => None,
        }
    }

    /// Whether data or a party the device met follows another protocol
    /// revision: `IncompatibleData` or `OtherRevision`.
    pub fn is_other_revision(&self) -> bool {
        matches!(self, Self::IncompatibleData | Self::OtherRevision)
    }
}

/// The client's result.
pub type Result<T, E = Error> = core::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::Error;

    /// A store's commit with no room fails as `StoreFull`, and any other
    /// failure of a store as `Store`.
    #[test]
    fn a_store_with_no_room_is_full() {
        let full = Error::from(frasil_store::StoreError::full("no room"));
        assert_eq!(full, Error::StoreFull("no room".into()));
        assert_eq!(full.code(), "store_full");
        assert_eq!(
            Error::from(frasil_store::StoreError::new("failed")),
            Error::Store("failed".into())
        );
    }

    /// A file with no room on its disk, or past the user's disk quota,
    /// fails as `StoreFull`; another failure of a file as `Store`.
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    #[test]
    fn a_file_with_no_room_is_full() {
        const ENOSPC: i32 = 28;
        #[cfg(target_os = "linux")]
        const EDQUOT: i32 = 122;
        #[cfg(not(target_os = "linux"))]
        const EDQUOT: i32 = 69;
        let path = std::path::Path::new("/device/keys");
        for errno in [ENOSPC, EDQUOT] {
            let error = std::io::Error::from_raw_os_error(errno);
            assert!(
                matches!(Error::of_file(path, &error), Error::StoreFull(_)),
                "{error}"
            );
        }
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(matches!(Error::of_file(path, &denied), Error::Store(_)));
    }

    /// One error of every variant. The match has no catch-all, so a new
    /// variant does not compile until it is listed here, and with it in
    /// [`CODES`].
    fn every_variant() -> Vec<Error> {
        let every = vec![
            Error::Class("Malformed"),
            Error::Store(String::new()),
            Error::StoreFull(String::new()),
            Error::WrongUnlockKey,
            Error::Conflict,
            Error::NoRandomness,
            Error::UnknownSpace,
            Error::UnknownStream,
            Error::NotAllowed(""),
            Error::SyncBeforeWriting,
            Error::RotationDue,
            Error::Adapter(String::new()),
            Error::OperationTooLarge(String::new()),
            Error::Connection(String::new()),
            Error::peer_refused(None, None, String::new()),
            Error::Timeout,
            Error::Delayed(String::new()),
            Error::LimitPassed,
            Error::Invalid(""),
            Error::Unsupported(""),
            Error::Released,
            Error::IncompatibleData,
            Error::OtherRevision,
            Error::NeedsLaterVersion,
            Error::Unhosted(""),
        ];
        for error in &every {
            match error {
                Error::Class(_)
                | Error::Store(_)
                | Error::StoreFull(_)
                | Error::WrongUnlockKey
                | Error::Conflict
                | Error::NoRandomness
                | Error::UnknownSpace
                | Error::UnknownStream
                | Error::NotAllowed(_)
                | Error::SyncBeforeWriting
                | Error::RotationDue
                | Error::Adapter(_)
                | Error::OperationTooLarge(_)
                | Error::Connection(_)
                | Error::PeerRefused(_)
                | Error::Timeout
                | Error::Delayed(_)
                | Error::LimitPassed
                | Error::Invalid(_)
                | Error::Unsupported(_)
                | Error::Released
                | Error::IncompatibleData
                | Error::OtherRevision
                | Error::NeedsLaterVersion
                | Error::Unhosted(_) => {}
            }
        }
        every
    }

    /// The code of each of [`every_variant`], in its order. A code never
    /// changes once released: this list only grows.
    const CODES: &[&str] = &[
        "malformed",
        "store",
        "store_full",
        "wrong_unlock_key",
        "conflict",
        "no_randomness",
        "unknown_space",
        "unknown_stream",
        "not_allowed",
        "sync_before_writing",
        "rotation_due",
        "adapter",
        "operation_too_large",
        "connection",
        "peer_refused",
        "timeout",
        "delayed",
        "limit_passed",
        "invalid_input",
        "unsupported",
        "released",
        "incompatible_data",
        "other_revision",
        "needs_later_version",
        "unhosted",
    ];

    #[test]
    fn every_variant_has_its_own_stable_code() {
        let codes: Vec<String> = every_variant()
            .iter()
            .map(|error| error.code().into_owned())
            .collect();
        assert_eq!(codes, CODES);
        // Past the class, no two variants share a code.
        let own = &CODES[1..];
        let unique: std::collections::BTreeSet<_> = own.iter().collect();
        assert_eq!(unique.len(), own.len(), "{own:?}");
        // Every variant's advice is its own sentence, not empty.
        for error in every_variant() {
            assert!(!error.what_to_do().is_empty(), "{error:?}");
        }
    }

    /// A refusal carries the peer's code when it is written as the wire
    /// writes one, and no text of the peer's choosing otherwise.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    #[test]
    fn a_refusal_passes_on_a_code_only() {
        let refused = Error::refused_with("rate_limited");
        assert_eq!(refused.peer_code(), Some("rate_limited"));
        assert_eq!(refused.to_string(), "the peer refused: rate_limited");
        for text in [
            "Rate_Limited".to_owned(),
            "busy\nanother line".to_owned(),
            "busy\u{1b}[2J".to_owned(),
            "a".repeat(65),
        ] {
            let refused = Error::refused_with(text.clone());
            assert_eq!(refused.code(), "peer_refused");
            assert_eq!(refused.peer_code(), None, "{text:?}");
            assert!(!refused.to_string().contains(&text), "{refused}");
        }
        assert_eq!(Error::refused_with("").peer_code(), None);
    }

    /// A class's code is its wire name, for every class several documents
    /// share and for those the client raises by name.
    #[test]
    fn a_class_has_its_wire_name_for_code() {
        use frasil_base::errors::{Class, ErrorClass};
        for class in ErrorClass::ALL {
            let error = Error::class(*class);
            assert_eq!(error.code(), class.wire_name());
            assert_eq!(error.class_name(), Some(class.name()));
        }
        for (name, code) in [
            ("Missing", "missing"),
            ("QuotaExceeded", "quota_exceeded"),
            ("AlreadyMember", "already_member"),
            ("NoHybridKey", "no_hybrid_key"),
            ("Timeout", "timeout"),
        ] {
            assert_eq!(Error::Class(name).code(), code);
        }
        // Only a class has a class name: that tells the class `Timeout`
        // from the variant.
        assert_eq!(Error::Timeout.class_name(), None);
    }

    /// Every code the client's own variants have is one the browser
    /// package names in `KnownErrorCode`, so that a program can branch on
    /// the same code in Rust and in JavaScript. The package is beside the
    /// crates in the repository; a copy of this crate alone, as a registry
    /// keeps it, has none to read.
    #[test]
    fn the_browser_package_knows_every_code() {
        let packages = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packages");
        if !packages.is_dir() {
            return;
        }
        let path = packages.join("frasil/src/errors.ts");
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let (_, union) = source
            .split_once("export type KnownErrorCode =")
            .expect("errors.ts declares KnownErrorCode");
        let (union, _) = union.split_once(';').expect("the union ends");
        let known: std::collections::BTreeSet<&str> = union
            .split('|')
            .map(|member| member.trim().trim_matches('"'))
            .filter(|member| !member.is_empty())
            .collect();
        for code in &CODES[1..] {
            assert!(known.contains(code), "KnownErrorCode lacks {code}");
        }
    }

    /// The classes a person acts on in an admission say what to do, and do
    /// not send the person to check protocol versions.
    #[test]
    fn admission_classes_a_person_acts_on_have_their_own_advice() {
        let generic = Error::Class("Malformed").what_to_do();
        for class in [
            "AlreadyMember",
            "AlreadyListed",
            "Timeout",
            "SelfGrant",
            "Mismatch",
            "CommitmentMismatch",
            "Cancelled",
        ] {
            let advice = Error::Class(class).what_to_do();
            assert_ne!(advice, generic, "{class}");
            assert!(!advice.contains("protocol"), "{class}: {advice}");
            assert!(!advice.contains("nothing was taken"), "{class}: {advice}");
        }
    }
}
