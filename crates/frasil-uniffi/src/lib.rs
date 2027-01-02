//! Frasil's client for Swift and Kotlin, through UniFFI: a device, its
//! spaces and blob streams, the admission of a device into a space over a
//! nearby connection, blob reads and what the device keeps of its blobs,
//! and the feeds an application follows, each delivered to a listener the
//! application implements.
//!
//! IDs cross as lowercase hexadecimal, as `frasil`'s IDs show and parse.
//! A feed runs on the device's runtime until its [`Subscription`] is
//! cancelled or dropped, and calls its listener from there: a listener
//! hands each value to its own thread or actor.
//!
//! The Swift package is `bindings/swift`, the Kotlin library
//! `bindings/kotlin`; `scripts/bindings.sh` generates both from this crate.

uniffi::setup_scaffolding!();

mod admission;
mod cancel;
mod reads;
mod sync;

pub use admission::{AdmissionListener, Invitation};
pub use cancel::Cancellation;
pub use reads::{BlobCacheUsage, BlobLocal, BlobReader, BlobState, ReadOptions, Verified};
pub use sync::{
    SyncListener, SyncReport, SyncReportListener, SyncSource, SyncSourceStatus, SyncState,
    SyncStatus,
};

use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use tokio::runtime::{Handle, Runtime};
use tokio::task::JoinHandle;
use zeroize::{Zeroize, Zeroizing};

/// The runtime every call and feed runs on. Swift and Kotlin poll async
/// calls on threads of their own, with stacks too small for the device's
/// work; each call is spawned here, on threads with full-size stacks, and
/// its caller awaits the result.
fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .thread_name("frasil")
            .thread_stack_size(8 << 20)
            .enable_all()
            .build()
            .expect("the bindings' runtime starts")
    })
}

/// Runs `work` on [`runtime`], and waits for it.
async fn run<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> T {
    match runtime().spawn(work).await {
        Ok(value) => value,
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}

/// A failure, with `frasil`'s description of it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum FrasilError {
    /// The call failed.
    Failed {
        /// What went wrong, and what to do.
        reason: String,
    },
    /// The space is unhosted and the call needs an always-on peer, or a
    /// member connection that is not there: nothing was signed, sent or
    /// kept, and nothing waited on a peer.
    Unhosted {
        /// What was refused, and what to do instead.
        reason: String,
    },
    /// A peer, or a server in front of it, answered and refused: a
    /// handshake answered with an HTTP status of 400 to 499, a close of the
    /// peer's with a code, or a request refused with a reason code. Unlike
    /// a `Failed` connection, somebody answered: the same call at once
    /// meets the same answer.
    Refused {
        /// What was refused, and what to do.
        reason: String,
        /// The HTTP status, when the refusal was an HTTP answer.
        status: Option<u16>,
        /// The peer's code as the wire writes it, such as `rate_limited`.
        code: Option<String>,
    },
    /// The device's store, or a file it writes, had no room for a write:
    /// the disk is full, or the user's disk quota ran out. The write that
    /// met it changed nothing; make room and call again.
    StoreFull {
        /// What had no room, and what to do.
        reason: String,
    },
    /// A call that seals the device's keys again was given another unlock
    /// key than the one the device was opened with: nothing was changed.
    /// Opening a device with a wrong key is `Failed`, with the class
    /// `Decrypt`, as damaged keys are.
    WrongUnlockKey {
        /// What was refused, and what to do.
        reason: String,
    },
}

impl core::fmt::Display for FrasilError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Failed { reason }
            | Self::Unhosted { reason }
            | Self::Refused { reason, .. }
            | Self::StoreFull { reason }
            | Self::WrongUnlockKey { reason } => f.write_str(reason),
        }
    }
}

impl std::error::Error for FrasilError {}

/// What a listener that answers threw, when it was not a `FrasilError`.
impl From<uniffi::UnexpectedUniFFICallbackError> for FrasilError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed {
            reason: error.reason,
        }
    }
}

impl From<frasil::Error> for FrasilError {
    fn from(error: frasil::Error) -> Self {
        let reason = format!("{error:#}");
        match error {
            frasil::Error::Unhosted(_) => Self::Unhosted { reason },
            frasil::Error::StoreFull(_) => Self::StoreFull { reason },
            frasil::Error::WrongUnlockKey => Self::WrongUnlockKey { reason },
            frasil::Error::PeerRefused(refusal) => Self::Refused {
                reason,
                status: refusal.status,
                code: refusal.code,
            },
            _ => Self::Failed { reason },
        }
    }
}

type Result<T> = std::result::Result<T, FrasilError>;

fn parse<T: core::str::FromStr<Err = frasil::Error>>(text: &str) -> Result<T> {
    Ok(text.parse()?)
}

/// The 32-byte unlock key, in a buffer wiped on drop; the bytes that
/// crossed the boundary are wiped at once.
fn unlock(mut key: Vec<u8>) -> Result<Zeroizing<[u8; 32]>> {
    let unlocked = <[u8; 32]>::try_from(key.as_slice())
        .map(Zeroizing::new)
        .map_err(|_| FrasilError::Failed {
            reason: "an unlock key is 32 bytes".into(),
        });
    key.zeroize();
    unlocked
}

/// A feed that runs until it is cancelled or dropped.
#[derive(uniffi::Object)]
pub struct Subscription {
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Subscription {
    fn spawn(runtime: &Handle, feed: impl Future<Output = ()> + Send + 'static) -> Arc<Self> {
        Arc::new(Self {
            task: Mutex::new(Some(runtime.spawn(feed))),
        })
    }
}

#[uniffi::export]
impl Subscription {
    /// Stops the feed: its listener is called no more.
    pub fn cancel(&self) {
        if let Some(task) = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Follows an observed read: each value once it is ready, and each failure.
async fn follow<T: Clone + PartialEq + Send + Sync + 'static>(
    mut observed: frasil::Observed<T>,
    mut ready: impl FnMut(T) + Send,
    mut failed: impl FnMut(String) + Send,
) {
    let mut observation = observed.get();
    loop {
        match observation.status {
            frasil::Status::Ready => {
                if let Some(value) = observation.value.as_deref() {
                    ready(value.clone());
                }
            }
            frasil::Status::Failed => failed(
                observation
                    .error
                    .as_ref()
                    .map_or_else(|| "the read failed".into(), |error| format!("{error:#}")),
            ),
            _ => {}
        }
        match observed.changed().await {
            Some(next) => observation = next,
            None => return,
        }
    }
}

/// Where a blob's bytes stand on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BlobStatus {
    /// The device holds the bytes whole.
    Readable,
    /// A peer or member is sending them.
    Fetching {
        /// The bytes fetched so far, by share of the object.
        done: u64,
        /// The blob's size.
        total: u64,
    },
    /// The device does not hold them, and a peer or a member of the space
    /// is connected: a read fetches them now. The device never fetched
    /// them, or dropped them since.
    Absent,
    /// The device does not hold them, and neither a peer nor a member of
    /// the space is connected, so a read cannot fetch them now.
    Missing,
    /// The key they are sealed under has not reached this device yet.
    KeysPending,
    /// A held file changed or is gone; peers and members still have them.
    Withdrawn,
}

impl From<frasil::BlobStatus> for BlobStatus {
    fn from(status: frasil::BlobStatus) -> Self {
        match status {
            frasil::BlobStatus::Readable => Self::Readable,
            frasil::BlobStatus::Fetching { done, total } => Self::Fetching { done, total },
            frasil::BlobStatus::Absent => Self::Absent,
            frasil::BlobStatus::KeysPending => Self::KeysPending,
            frasil::BlobStatus::Withdrawn => Self::Withdrawn,
            _ => Self::Missing,
        }
    }
}

/// Something a device holds for the first time.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Arrival {
    /// A space: its streams follow.
    Space {
        /// The space's ID.
        space: String,
    },
    /// A stream of a space.
    Stream {
        /// The space's ID.
        space: String,
        /// The stream's ID.
        stream: String,
    },
}

/// Hears whether a space has nothing unsent.
#[uniffi::export(with_foreign)]
pub trait DurableListener: Send + Sync {
    /// `true` once every change this device made in the space is
    /// acknowledged; `false` while any waits.
    fn durable(&self, durable: bool);
    /// The read failed.
    fn failed(&self, message: String);
}

/// Hears whether no edit in a space waits for something that ends by
/// itself.
#[uniffi::export(with_foreign)]
pub trait WriteReadyListener: Send + Sync {
    /// `false` while every edit waits for something that ends by itself,
    /// as after a restore or while the device cannot open the space yet;
    /// `true` otherwise. It can change more than once.
    fn write_ready(&self, ready: bool);
    /// The read failed.
    fn failed(&self, message: String);
}

/// Hears whether an edit in a space goes through now, and if not, why.
#[uniffi::export(with_foreign)]
pub trait WriteStateListener: Send + Sync {
    /// The write state, each time it changes.
    fn write_state(&self, state: WriteState);
    /// The read failed.
    fn failed(&self, message: String);
}

/// Whether an edit in a space goes through now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum WriteState {
    /// An edit goes through.
    Ready,
    /// An edit fails now, and will go through by itself once the device
    /// has synced or the space has moved on.
    Waiting {
        /// What it waits for.
        reason: WriteWait,
    },
    /// An edit fails, and waiting does not change that.
    Refused {
        /// Why.
        reason: WriteRefusal,
    },
}

/// What an edit waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum WriteWait {
    /// The device was opened as restored and has not synced the space
    /// since; edits fail with `SyncBeforeWriting`.
    SyncFirst,
    /// It lacks changes it made there itself, which a peer or a member
    /// hands back; edits fail with `SyncBeforeWriting`.
    OwnChanges,
    /// It cannot open the space yet: it waits for the space's keys or a
    /// member's snapshot.
    Opening,
    /// The space owes a rotation for a member it lost; edits fail with
    /// `RotationDue`.
    RotationDue,
    /// The next edit would build on a checkpoint the device does not accept
    /// yet.
    Checkpoint,
}

/// Why an edit is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum WriteRefusal {
    /// The device's level is below `write`.
    ReadOnly,
    /// It is no member of the space in its own view, as after its removal.
    NotMember,
    /// It sent a leave request for its membership.
    Left,
    /// The space needs a later version of Frasil; edits fail with
    /// `NeedsLaterVersion`.
    UpdateRequired,
}

impl From<frasil::WriteState> for WriteState {
    fn from(state: frasil::WriteState) -> Self {
        match state {
            frasil::WriteState::Waiting(reason) => Self::Waiting {
                reason: reason.into(),
            },
            frasil::WriteState::Refused(reason) => Self::Refused {
                reason: reason.into(),
            },
            _ => Self::Ready,
        }
    }
}

impl From<frasil::WriteWait> for WriteWait {
    fn from(reason: frasil::WriteWait) -> Self {
        match reason {
            frasil::WriteWait::SyncFirst => Self::SyncFirst,
            frasil::WriteWait::OwnChanges => Self::OwnChanges,
            frasil::WriteWait::RotationDue => Self::RotationDue,
            frasil::WriteWait::Checkpoint => Self::Checkpoint,
            _ => Self::Opening,
        }
    }
}

impl From<frasil::WriteRefusal> for WriteRefusal {
    fn from(reason: frasil::WriteRefusal) -> Self {
        match reason {
            frasil::WriteRefusal::ReadOnly => Self::ReadOnly,
            frasil::WriteRefusal::Left => Self::Left,
            frasil::WriteRefusal::UpdateRequired => Self::UpdateRequired,
            _ => Self::NotMember,
        }
    }
}

/// Hears where a blob's bytes stand.
#[uniffi::export(with_foreign)]
pub trait BlobStatusListener: Send + Sync {
    /// The blob's status, each time it changes.
    fn status(&self, status: BlobStatus);
    /// The read failed.
    fn failed(&self, message: String);
}

/// Hears how far a blob's transfer has gone.
#[uniffi::export(with_foreign)]
pub trait BlobProgressListener: Send + Sync {
    /// `bytes` done, of `total` when known. The count never goes back.
    fn progress(&self, bytes: u64, total: Option<u64>);
}

/// Hears what a device holds for the first time.
#[uniffi::export(with_foreign)]
pub trait ArrivalListener: Send + Sync {
    /// A space or a stream arrived.
    fn arrived(&self, arrival: Arrival);
}

/// What a device's deposits in device mailboxes report: welcomes, leave
/// requests and a person's list (transport.md, "A sender keeps what was
/// refused"; ext-deposit-tokens.md).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DepositReport {
    /// The peer answered `busy` or `rate_limited`, or was not reached: the
    /// device keeps the item and sends it again by itself, after a random
    /// wait that grows to an hour, for up to 30 days.
    Delayed {
        /// The peer's origin.
        peer: String,
        /// The peer's reason code, or why it was not reached.
        reason: String,
    },
    /// A delayed deposit was accepted.
    Delivered {
        /// The peer's origin.
        peer: String,
    },
    /// A deposit was given up: `expired` after 30 days, or the peer's
    /// final refusal.
    Undelivered {
        /// The peer's origin.
        peer: String,
        /// `expired`, or the peer's reason code.
        reason: String,
    },
    /// The device stopped drawing and spending deposit tokens at the peer:
    /// `key_inconsistent` until `trust_deposit_keys`, or `bad_proof`, which
    /// drops one batch. Deposits there go on without tokens.
    PeerDistrusted {
        /// The peer's origin.
        peer: String,
        /// `key_inconsistent` or `bad_proof`.
        reason: String,
    },
}

/// How many deposit tokens a device holds for a peer, and whether it
/// draws there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DepositTokens {
    /// The unspent tokens of the peer's live keys.
    pub held: u64,
    /// The peer answered a draw `allowance_exhausted` less than 24 hours
    /// ago: no draw meanwhile.
    pub paused: bool,
    /// The peer's key lists contradicted one another: no draw or spend
    /// until `trust_deposit_keys`.
    pub distrusted: bool,
    /// A grant is held that no draw used yet.
    pub grant: bool,
}

/// Hears what a device's deposits report.
#[uniffi::export(with_foreign)]
pub trait DepositListener: Send + Sync {
    /// A deposit was delayed, delivered or given up, or a peer distrusted.
    fn reported(&self, report: DepositReport);
}

/// What a device detects of the peers and members it syncs with
/// (units.md, 3.13 "Detected loss", "Head statements").
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum LossReport {
    /// A peer served less of a space than this device knows of
    /// (`Withheld`): it left out units a stream's listing should name,
    /// events of a state it served before, or a member's head statement's
    /// heads that the member then supplied, when the peer had acknowledged
    /// them or still lacked them after `withholding_grace`. The device
    /// fetches what it lacks from other replicas.
    Withheld {
        /// The space's ID.
        space: String,
    },
    /// A peer, or in a space with no always-on peer the member `member`,
    /// no longer holds events it acknowledged (`RolledBack`). This
    /// device's own events among them count as not durable again, and are
    /// offered again on every connection.
    RolledBack {
        /// The space's ID.
        space: String,
        /// The member's ID, when a member acknowledged; none for a peer.
        member: Option<String>,
    },
    /// A member's head statement named events that member could not
    /// supply when asked (`BadStatement`): the statement is dropped.
    BadStatement {
        /// The space's ID.
        space: String,
        /// The ID of the member that made it.
        member: String,
    },
}

/// Hears what a device detects of its peers and members.
#[uniffi::export(with_foreign)]
pub trait LossListener: Send + Sync {
    /// A peer withheld or rolled back, or a member's statement was junk.
    fn reported(&self, report: LossReport);
}

/// What changed of a connection `Device::connect` opened: it stopped
/// carrying, carries again, or ended for good. A connection that carries
/// when `connect` returns reports nothing, nor does each attempt to
/// connect again, nor anything once `Device::shutdown` was called. A connection away and back before the
/// device looks may report nothing: `Back` comes only after `Retrying`, and
/// nothing after `Ended`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PeerConnectionReport {
    /// Not carrying anything; dialing again.
    Retrying {
        /// The peer's URL, as given to `connect`.
        peer: String,
        /// Why the transport was lost, or none when the peer asked the
        /// device to connect again (`reconnect`), and for a connection from
        /// `connect_when_reachable` that has not carried yet.
        lost: Option<String>,
    },
    /// Carrying again.
    Back {
        /// The peer's URL, as given to `connect`.
        peer: String,
    },
    /// Ended for good.
    Ended {
        /// The peer's URL, as given to `connect`.
        peer: String,
        /// Why it ended.
        why: String,
    },
}

impl PeerConnectionReport {
    /// The report of a device event, if it is one of a peer connection.
    fn of(event: frasil::Event) -> Option<Self> {
        let frasil::Event::PeerConnection { peer, change } = event else {
            return None;
        };
        Some(match change {
            frasil::PeerChange::Retrying { lost } => Self::Retrying { peer, lost },
            frasil::PeerChange::Back => Self::Back { peer },
            frasil::PeerChange::Ended { why } => Self::Ended { peer, why },
            _ => return None,
        })
    }
}

/// Hears what a device reports of its peer connections.
#[uniffi::export(with_foreign)]
pub trait PeerConnectionListener: Send + Sync {
    /// A peer connection stopped carrying, carries again, or ended.
    fn reported(&self, report: PeerConnectionReport);
}

/// What a device does about checkpoints by itself (roster.md, 3.15.7
/// Clients). Each field left out takes the default's value: proposing, at
/// `frasil::PROPOSE_AT_ROSTER_EVENTS` roster events or
/// `frasil::PROPOSE_AT_FRAME_BYTES` bytes of frame events, and forgetting
/// nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct CheckpointPolicy {
    /// Whether an administrator's device proposes a checkpoint by itself
    /// once the space's history since the last one reaches a threshold, and
    /// whether a device proposes one of its person's device list. With it
    /// off, the application proposes, if ever, by itself.
    #[uniffi(default = true)]
    pub propose: bool,
    /// Whether the device forgets what came before a checkpoint once it is
    /// in effect, in a space and in its person's device list. Off by
    /// default: the device keeps the whole history unless the application
    /// turns forgetting on.
    #[uniffi(default = false)]
    pub forget: bool,
    /// The valid roster events (or device-list events) since the last
    /// checkpoint in effect at which the device proposes the next one. 0
    /// counts as 1.
    #[uniffi(default = 1024)]
    pub roster_events: u64,
    /// The bytes of frame events since the last checkpoint in effect at
    /// which the device proposes the next one: 4 MiB by default. 0 counts
    /// as 1.
    #[uniffi(default = 4194304)]
    pub frame_bytes: u64,
}

impl From<frasil::CheckpointPolicy> for CheckpointPolicy {
    fn from(policy: frasil::CheckpointPolicy) -> Self {
        Self {
            propose: policy.propose,
            forget: policy.forget,
            roster_events: policy.roster_events,
            frame_bytes: policy.frame_bytes,
        }
    }
}

impl From<CheckpointPolicy> for frasil::CheckpointPolicy {
    fn from(policy: CheckpointPolicy) -> Self {
        Self::default()
            .proposing(policy.propose)
            .forgetting(policy.forget)
            .proposing_at(policy.roster_events, policy.frame_bytes)
    }
}

fn ids<T: ToString>(ids: &[T]) -> Vec<String> {
    ids.iter().map(ToString::to_string).collect()
}

/// A valid checkpoint of a space that waits for votes (roster.md, 3.15.4
/// Votes and effect, "Waiting for").
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingCheckpoint {
    /// The checkpoint's ID.
    pub id: String,
    /// Its epoch: 1 for the space's first checkpoint.
    pub epoch: u64,
    /// The ID of the administrator that proposed it.
    pub proposed_by: String,
    /// The administrators it waits for: each must write anything after it.
    /// One that will not return can be removed by another administrator,
    /// which excuses it.
    pub waiting_for: Vec<String>,
    /// The administrators its record gives no slot although the skeleton
    /// holds one for them (roster.md, 3.15.7, "A record that leaves out an
    /// administrator's slot"); empty for any other checkpoint. Once it is in
    /// effect, each of them takes its slot back with the next checkpoint.
    pub slots_left_out: Vec<String>,
    /// The feature numbers its record uses (overview.md, 5.6), ascending;
    /// empty for a record in the first form.
    pub uses: Vec<u16>,
    /// Those of `waiting_for` whose latest feature statement does not state
    /// each feature of `uses`, or that stated none: such an administrator
    /// may need a later version before it can vote. Empty when `uses` is.
    pub not_stated: Vec<String>,
}

/// A checkpoint whose proposer a removal concurrent with it removes
/// (roster.md, section 4, "A backdated checkpoint"): an administrator should
/// check that it is not a removed device's attempt to keep the space.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BackdatedCheckpoint {
    /// The checkpoint's ID.
    pub checkpoint: String,
    /// The ID of the administrator that proposed it.
    pub proposed_by: String,
    /// The ID of the roster event that removes that administrator.
    pub removal: String,
}

/// What a space needs of a later version of Frasil than this build, now or
/// soon (units.md, 3.11 "Feature statements").
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UpdateState {
    /// `none`; `soon`: an administrator announced features this build
    /// lacks, and reading and writing go on; or `now`: each write fails
    /// with `NeedsLaterVersion`.
    pub need: String,
    /// The feature numbers announced that this build lacks, ascending; may
    /// be empty with `now`.
    pub missing: Vec<u16>,
    /// The administrators' devices that asked for a missing feature.
    pub asked_by: Vec<String>,
}

impl From<frasil::UpdateState> for UpdateState {
    fn from(state: frasil::UpdateState) -> Self {
        Self {
            need: state.need.name().to_owned(),
            missing: state.missing,
            asked_by: ids(&state.asked_by),
        }
    }
}

/// The features a device of a space states it implements (units.md, 3.11
/// "Feature statements").
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceFeatures {
    /// The device's member ID.
    pub device: String,
    /// Its level in this device's view of the space: `read`, `write` or
    /// `administer`.
    pub level: String,
    /// The feature numbers (overview.md, 5.6) its latest statement says it
    /// implements, ascending; none when this device holds no statement of
    /// it, or its latest one says nothing of them. A device states nothing
    /// until it writes a unit in the space, and a build that writes no
    /// statements never does: show none as "not confirmed", not as "out of
    /// date".
    pub stated: Option<Vec<u16>>,
    /// The feature numbers the space is going to need, by its
    /// administrators' statements, that `stated` leaves out, ascending; all
    /// of them when `stated` is none. A device with any has not confirmed
    /// it is ready.
    pub missing: Vec<u16>,
}

impl From<frasil::DeviceFeatures> for DeviceFeatures {
    fn from(features: frasil::DeviceFeatures) -> Self {
        Self {
            device: features.device.to_string(),
            level: features.level.name().to_owned(),
            stated: features.stated,
            missing: features.missing,
        }
    }
}

/// A space's checkpoints, as this device holds them (roster.md, 3.15
/// Checkpoints).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CheckpointStatus {
    /// The last checkpoint in effect, if any.
    pub in_effect: Option<String>,
    /// Its epoch; 0 with none.
    pub epoch: u64,
    /// The checkpoints waiting for votes.
    pub pending: Vec<PendingCheckpoint>,
    /// The checkpoint this device follows: the one in effect, or a pending
    /// one.
    pub following: Option<String>,
    /// Checkpoints void as `BadCheckpoint`: they never take effect.
    pub bad: Vec<String>,
    /// Events void as `Late`: made concurrently with the checkpoint in
    /// effect.
    pub late: Vec<String>,
    /// Events void as `MixedCut`.
    pub mixed: Vec<String>,
    /// Valid roster events since the last checkpoint in effect.
    pub roster_events_since: u64,
    /// Bytes of frame events since the last checkpoint in effect.
    pub frame_bytes_since: u64,
    /// Whether this device forgot what came before the checkpoint in
    /// effect.
    pub forgot: bool,
    /// Pending checkpoints whose record differs from the one this device
    /// derives from their past: it never votes for them.
    pub refused: Vec<String>,
    /// Pending checkpoints whose record this device cannot check yet: it
    /// votes once it has checked it.
    pub checking: Vec<String>,
    /// Checkpoints that drop this device as an administrator while its own
    /// view says it still is one: it writes nothing that builds on them.
    /// One that its own events already follow is not among them: it keeps
    /// following that one.
    pub withheld: Vec<String>,
    /// Checkpoints that rival the one this device kept when it forgot:
    /// until it has fetched their past, every change of the space waits.
    pub rivals: Vec<String>,
    /// Checkpoints whose proposer a removal concurrent with them removes.
    pub backdated: Vec<BackdatedCheckpoint>,
}

impl From<frasil::CheckpointStatus> for CheckpointStatus {
    fn from(status: frasil::CheckpointStatus) -> Self {
        Self {
            in_effect: status.in_effect.map(|id| id.to_string()),
            epoch: status.epoch,
            pending: status
                .pending
                .iter()
                .map(|pending| PendingCheckpoint {
                    id: pending.id.to_string(),
                    epoch: pending.epoch,
                    proposed_by: pending.proposed_by.to_string(),
                    waiting_for: ids(&pending.waiting_for),
                    slots_left_out: ids(&pending.slots_left_out),
                    uses: pending.uses.clone(),
                    not_stated: ids(&pending.not_stated),
                })
                .collect(),
            following: status.following.map(|id| id.to_string()),
            bad: ids(&status.bad),
            late: ids(&status.late),
            mixed: ids(&status.mixed),
            roster_events_since: status.roster_events_since,
            frame_bytes_since: status.frame_bytes_since,
            forgot: status.forgot,
            refused: ids(&status.refused),
            checking: ids(&status.checking),
            withheld: ids(&status.withheld),
            rivals: ids(&status.rivals),
            backdated: status
                .backdated
                .iter()
                .map(|backdated| BackdatedCheckpoint {
                    checkpoint: backdated.checkpoint.to_string(),
                    proposed_by: backdated.proposed_by.to_string(),
                    removal: backdated.removal.to_string(),
                })
                .collect(),
        }
    }
}

/// What a late membership change did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LateChangeKind {
    /// It admitted a member.
    Grant,
    /// It changed a member's level or capabilities.
    Change,
    /// It removed a member.
    Remove,
    /// Another change.
    Other,
}

/// A membership change of this device that a checkpoint made late, and that
/// the device does not make again by itself: the administrator decides
/// whether to make it again (roster.md, 3.15.7, "Work concurrent with a
/// checkpoint").
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LateChange {
    /// The late roster event's ID.
    pub event: String,
    /// The ID of the member it named, if any.
    pub member: Option<String>,
    /// What it did.
    pub kind: LateChangeKind,
    /// The level it set, if any: `read`, `write` or `administer`.
    pub level: Option<String>,
}

impl From<&frasil::LateChange> for LateChange {
    fn from(change: &frasil::LateChange) -> Self {
        Self {
            event: change.event.to_string(),
            member: change.member.map(|member| member.to_string()),
            kind: match change.kind {
                frasil::LateChangeKind::Grant => LateChangeKind::Grant,
                frasil::LateChangeKind::Change => LateChangeKind::Change,
                frasil::LateChangeKind::Remove => LateChangeKind::Remove,
                _ => LateChangeKind::Other,
            },
            level: change.level.map(|level| level.name().to_owned()),
        }
    }
}

fn late_changes(changes: &[frasil::LateChange]) -> Vec<LateChange> {
    changes.iter().map(LateChange::from).collect()
}

/// A checkpoint of this device's person's device list that waits for votes
/// (identity.md, 3.16 List checkpoints).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingListCheckpoint {
    /// The list checkpoint's ID.
    pub id: String,
    /// The person's devices it waits for: each must sign a list event after
    /// it. One that will not return can be removed from the list.
    pub waiting_for: Vec<String>,
}

/// The checkpoints of this device's person's device list, as this device
/// holds them (identity.md, 3.16 List checkpoints).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ListCheckpointStatus {
    /// The list checkpoint in effect, if any.
    pub in_effect: Option<String>,
    /// The list checkpoints waiting for votes.
    pub pending: Vec<PendingListCheckpoint>,
    /// Whether this device forgot the list events before the checkpoint in
    /// effect.
    pub forgot: bool,
    /// List checkpoints that rival the one this device kept: until it holds
    /// their past, the list's changes wait.
    pub rivals: Vec<String>,
}

impl From<frasil::ListCheckpointStatus> for ListCheckpointStatus {
    fn from(status: frasil::ListCheckpointStatus) -> Self {
        Self {
            in_effect: status.in_effect.map(|id| id.to_string()),
            pending: status
                .pending
                .iter()
                .map(|pending| PendingListCheckpoint {
                    id: pending.id.to_string(),
                    waiting_for: ids(&pending.waiting_for),
                })
                .collect(),
            forgot: status.forgot,
            rivals: ids(&status.rivals),
        }
    }
}

/// A member of a space, as this device's view has it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Member {
    /// Its ID.
    pub id: String,
    /// What it is: `device`, `person` or `space`.
    pub kind: String,
    /// Its level: `read`, `write` or `administer`.
    pub level: String,
    /// The name it was admitted with, if any: shown, never checked.
    pub name: Option<String>,
    /// Its rank, 0 to 255, while it administers.
    pub rank: Option<u8>,
    /// Whether it administers marked dormant, as a recovery member is.
    pub dormant: bool,
}

/// What a device reports of the checkpoints of its spaces and of its
/// person's device list (roster.md, 3.15 Checkpoints; identity.md, 3.16
/// List checkpoints).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum CheckpointReport {
    /// A valid checkpoint of the space waits for votes: it takes effect once
    /// each administrator in `waiting_for` has written anything after it.
    /// Reported when it appears, and again each time whom it waits for
    /// changes.
    Pending {
        /// The space's ID.
        space: String,
        /// The checkpoint's ID.
        checkpoint: String,
        /// The IDs of the administrators it waits for.
        waiting_for: Vec<String>,
    },
    /// A checkpoint of the space took effect: work concurrent with it is
    /// void, and this device may forget what came before it.
    InEffect {
        /// The space's ID.
        space: String,
        /// The checkpoint's ID.
        checkpoint: String,
    },
    /// A checkpoint of the space is void (`BadCheckpoint`): it never takes
    /// effect.
    Bad {
        /// The space's ID.
        space: String,
        /// The checkpoint's ID.
        checkpoint: String,
    },
    /// Membership changes this device made concurrently with a checkpoint
    /// in effect are void (`Late`), and the device does not make them again
    /// by itself: the administrator decides whether to make each again.
    Late {
        /// The space's ID.
        space: String,
        /// The changes.
        changes: Vec<LateChange>,
    },
    /// An event of the space is void as `MixedCut`: it follows a checkpoint
    /// and cites an event that does not.
    MixedCut {
        /// The space's ID.
        space: String,
        /// The event's ID.
        event: String,
    },
    /// A checkpoint of the space rivals the one this device kept when it
    /// forgot what came before it: until the device has fetched the rival's
    /// past, which it does by itself, every change of the space waits.
    Rival {
        /// The space's ID.
        space: String,
        /// The rival checkpoint's ID.
        checkpoint: String,
    },
    /// A checkpoint of the space is contested for this device: it hears
    /// the device, or the device's view lowers its author or an
    /// administrator it keeps by a concurrent event of a member that
    /// outranks them. The device writes nothing that builds on it, unless
    /// its own events already follow it: then it keeps following it, and
    /// the checkpoint status's `withheld` leaves it out. Show it as a duel.
    Withheld {
        /// The space's ID.
        space: String,
        /// The checkpoint's ID.
        checkpoint: String,
        /// Who proposed it.
        proposed_by: String,
        /// The roster events of its past that lower administrators.
        theirs: Vec<String>,
        /// The roster events of this device's view, concurrent with it,
        /// that lower its author or an administrator it keeps.
        ours: Vec<String>,
    },
    /// A checkpoint of the space was proposed by an administrator that a
    /// removal concurrent with it removes.
    Backdated {
        /// The space's ID.
        space: String,
        /// The checkpoint's ID.
        checkpoint: String,
        /// The removal's ID.
        removal: String,
    },
    /// A roster event of the space is void because its author acted on an
    /// administrator of a higher rank, or granted a rank above its own
    /// (`HigherRank`). Not a duel: list it apart.
    RankAttemptRefused {
        /// The space's ID.
        space: String,
        /// The void roster event's ID.
        event: String,
        /// Its author's ID.
        author: String,
    },
    /// The space needs a later version of this application: a descriptor,
    /// a checkpoint record or a roster event of a later document's type.
    /// The device holds what uses it, and everything after, and signs
    /// nothing more in the space; each write there fails. Ask the person to
    /// update the application. Reported each time the space comes to need
    /// one, as when a checkpoint's record arrives after the checkpoint; a
    /// subscription made while a space needs one already, as after the
    /// device opens, reports it first.
    NeedsLaterVersion {
        /// The space's ID.
        space: String,
    },
    /// What the space needs of a later version changed: `Space.updateState`
    /// gives it. Reported each time it changes, to `soon`, to `now` (after
    /// `NeedsLaterVersion`), back to `none`, or in the features missing or
    /// who asked; a subscription made while a space needs anything reports
    /// it first.
    UpdateStateChanged {
        /// The space's ID.
        space: String,
    },
    /// A request of this device's that a checkpoint made late (an erasure,
    /// or a release or restore of a document) was signed again after the
    /// checkpoint: the late one counts for nothing. Reported once per
    /// request.
    RequestSignedAgain {
        /// The space's ID.
        space: String,
        /// The late request's ID.
        request: String,
    },
    /// A peer erased the space, though this device's view holds the
    /// erasure late under a checkpoint that kept the space. The space is
    /// gone from that peer for good: move it to another peer, or give it
    /// up.
    ErasedWhileLate {
        /// The space's ID.
        space: String,
        /// The device that asked for the erasure, when known.
        by: Option<String>,
    },
    /// This device dropped the space for its own erasure, and past the
    /// bound these peers have not answered `erased`: the space may live on
    /// there. The device keeps asking until each answers, or the
    /// application gives the space up.
    ErasureUnanswered {
        /// The space's ID.
        space: String,
        /// The peers, by address, that have not answered.
        peers: Vec<String>,
    },
    /// A peer served a checkpoint that makes this device's erasure late:
    /// the space lives on there; the device fetches it again.
    ErasureLateAtPeer {
        /// The space's ID.
        space: String,
        /// The peer, by address.
        peer: String,
    },
    /// This peer needs a later version to follow the space checkpoints.
    PeerNeedsVersion {
        /// The space ID.
        space: String,
        /// The peer address.
        peer: String,
    },
    /// A peer contradicted its signed late-erasure evidence.
    PeerError {
        /// The space ID.
        space: String,
        /// The peer's address.
        peer: String,
        /// The encoded untrusted answer.
        answer: Vec<u8>,
    },
    /// Keyless evidence from a peer that still holds the space.
    ErasureCheckpoint {
        /// The space ID.
        space: String,
        /// The peer's address.
        peer: String,
        /// The checkpoint ID.
        checkpoint: String,
        /// The slot standing (0, 1 or 2).
        standing: u8,
    },
    /// The device waits for a member's welcome.
    ErasureAwaitingWelcome {
        /// The space ID.
        space: String,
    },
    /// The peer says the device can no longer erase the space.
    ErasureCannotErase {
        /// The space ID.
        space: String,
        /// The peer's address.
        peer: String,
    },
    /// Another pseudonym holds this device's administrator slot.
    SlotHeld {
        /// The space ID.
        space: String,
        /// The holding root or enrolment.
        holding: String,
        /// The holder description.
        holder: String,
        /// Whether an erasure waits on it.
        erasure_waiting: bool,
        /// The peer supplying keyless evidence, if any.
        peer: Option<String>,
    },
    /// The erasure is void.
    ErasureVoid {
        /// The space's ID.
        space: String,
    },
    /// A checkpoint of this device's person's device list waits for votes:
    /// it takes effect once each device in `waiting_for` has signed a list
    /// event after it.
    ListPending {
        /// The list checkpoint's ID.
        checkpoint: String,
        /// The IDs of the devices it waits for.
        waiting_for: Vec<String>,
    },
    /// A checkpoint of this device's person's device list rivals the one
    /// this device kept when it forgot the list's earlier events: until the
    /// device holds its past, the list's changes wait.
    ListRival {
        /// The rival list checkpoint's ID.
        checkpoint: String,
    },
}

impl CheckpointReport {
    /// The report of a device event, if it is one of checkpoints.
    fn of(event: frasil::Event) -> Option<Self> {
        Some(match event {
            frasil::Event::CheckpointPending {
                space,
                checkpoint,
                waiting_for,
            } => Self::Pending {
                space: space.to_string(),
                checkpoint: checkpoint.to_string(),
                waiting_for: ids(&waiting_for),
            },
            frasil::Event::CheckpointInEffect { space, checkpoint } => Self::InEffect {
                space: space.to_string(),
                checkpoint: checkpoint.to_string(),
            },
            frasil::Event::BadCheckpoint { space, checkpoint } => Self::Bad {
                space: space.to_string(),
                checkpoint: checkpoint.to_string(),
            },
            frasil::Event::Late { space, changes } => Self::Late {
                space: space.to_string(),
                changes: late_changes(&changes),
            },
            frasil::Event::MixedCut { space, event } => Self::MixedCut {
                space: space.to_string(),
                event: event.to_string(),
            },
            frasil::Event::CheckpointRival { space, checkpoint } => Self::Rival {
                space: space.to_string(),
                checkpoint: checkpoint.to_string(),
            },
            frasil::Event::CheckpointWithheld {
                space,
                checkpoint,
                proposed_by,
                theirs,
                ours,
            } => Self::Withheld {
                space: space.to_string(),
                checkpoint: checkpoint.to_string(),
                proposed_by: proposed_by.to_string(),
                theirs: ids(&theirs),
                ours: ids(&ours),
            },
            frasil::Event::BackdatedCheckpoint {
                space,
                checkpoint,
                removal,
            } => Self::Backdated {
                space: space.to_string(),
                checkpoint: checkpoint.to_string(),
                removal: removal.to_string(),
            },
            frasil::Event::ListCheckpointPending {
                checkpoint,
                waiting_for,
            } => Self::ListPending {
                checkpoint: checkpoint.to_string(),
                waiting_for: ids(&waiting_for),
            },
            frasil::Event::ListCheckpointRival { checkpoint } => Self::ListRival {
                checkpoint: checkpoint.to_string(),
            },
            frasil::Event::RankAttemptRefused {
                space,
                event,
                author,
            } => Self::RankAttemptRefused {
                space: space.to_string(),
                event: event.to_string(),
                author: author.to_string(),
            },
            frasil::Event::NeedsLaterVersion { space } => Self::NeedsLaterVersion {
                space: space.to_string(),
            },
            frasil::Event::UpdateStateChanged { space } => Self::UpdateStateChanged {
                space: space.to_string(),
            },
            frasil::Event::RequestSignedAgain { space, request } => Self::RequestSignedAgain {
                space: space.to_string(),
                request: request.to_string(),
            },
            frasil::Event::ErasedWhileLate { space, by } => Self::ErasedWhileLate {
                space: space.to_string(),
                by: by.map(|by| by.to_string()),
            },
            frasil::Event::ErasureUnanswered { space, peers } => Self::ErasureUnanswered {
                space: space.to_string(),
                peers,
            },
            frasil::Event::ErasureLateAtPeer { space, peer } => Self::ErasureLateAtPeer {
                space: space.to_string(),
                peer,
            },
            frasil::Event::PeerNeedsVersion { space, peer } => Self::PeerNeedsVersion {
                space: space.to_string(),
                peer,
            },
            frasil::Event::PeerError {
                space,
                peer,
                answer,
            } => Self::PeerError {
                space: space.to_string(),
                peer,
                answer,
            },
            frasil::Event::ErasureCheckpoint {
                space,
                peer,
                checkpoint,
                standing,
            } => Self::ErasureCheckpoint {
                space: space.to_string(),
                peer,
                checkpoint: checkpoint.to_string(),
                standing,
            },
            frasil::Event::ErasureAwaitingWelcome { space } => Self::ErasureAwaitingWelcome {
                space: space.to_string(),
            },
            frasil::Event::ErasureCannotErase { space, peer } => Self::ErasureCannotErase {
                space: space.to_string(),
                peer,
            },
            frasil::Event::SlotHeld {
                space,
                holding,
                holder,
                erasure_waiting,
                peer,
            } => Self::SlotHeld {
                space: space.to_string(),
                holding: holding.to_string(),
                holder,
                erasure_waiting,
                peer,
            },
            frasil::Event::ErasureVoid { space } => Self::ErasureVoid {
                space: space.to_string(),
            },
            _ => return None,
        })
    }
}

/// Hears what a device reports of checkpoints.
#[uniffi::export(with_foreign)]
pub trait CheckpointListener: Send + Sync {
    /// A checkpoint waits for votes, took effect, or needs the application's
    /// attention.
    fn reported(&self, report: CheckpointReport);
}

/// What a device reports of key sets (crypto.md, 2.7 Key sets and 3.12
/// Key-set pins).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum KeySetReport {
    /// A valid key-set statement of a member device contradicts the one
    /// this device pinned for it (`KeySetConflict`): that device signed two
    /// key sets, or both its signature keys are in other hands. The pin
    /// stays and nothing else changes. Reported once per statement the
    /// device keeps with the pin, and of the others once while it runs;
    /// `Device::key_set_conflicts` gives those it keeps again.
    Conflict {
        /// The ID of the space whose unit carried the statement.
        space: String,
        /// The device's member ID.
        member: String,
        /// The statement's `seq`.
        seq: u64,
    },
    /// This device's check of its continuity key's derivation failed
    /// (`BadDerivation`): it writes no key-set statement while it is open.
    /// Reported once.
    BadDerivation,
}

impl KeySetReport {
    /// The report of a device event, if it is one of key sets.
    fn of(event: frasil::Event) -> Option<Self> {
        Some(match event {
            frasil::Event::KeySetConflict { space, member, seq } => Self::Conflict {
                space: space.to_string(),
                member: member.to_string(),
                seq,
            },
            frasil::Event::BadDerivation => Self::BadDerivation,
            _ => return None,
        })
    }
}

/// A valid key-set statement of a member device that contradicted the one
/// this device pinned for it (`KeySetConflict`), as
/// `Device::key_set_conflicts` gives it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct KeySetConflict {
    /// The ID of the space whose unit carried the statement.
    pub space: String,
    /// The statement's `seq`.
    pub seq: u64,
}

/// Hears what a device reports of key sets.
#[uniffi::export(with_foreign)]
pub trait KeySetListener: Send + Sync {
    /// A member device's key-set statement contradicts its pin, or this
    /// device's own check failed.
    fn reported(&self, report: KeySetReport);
}

/// What a device opens with. Each field left out takes the default's
/// value. None of it is stored: give it at each open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DeviceOptions {
    /// The budget of the blob cache, in bytes as the device stores them: a
    /// blob's sealed chunks and its header, a little more than its size,
    /// across all the device's spaces. 256 MiB when left out. A device
    /// fetches a blob when it is read and leaves it in the cache; when the
    /// cached blobs would pass the budget it drops whole blobs, the one
    /// read longest ago first, and a read fetches a dropped blob again.
    /// With a budget of zero a read stores nothing once it ends. Blobs the
    /// device keeps, blobs it put that no peer holds yet, and what Frasil
    /// stores for itself are outside the budget.
    #[uniffi(default = None)]
    pub blob_cache: Option<u64>,
    /// Whether the device fetches every blob its spaces name and keeps
    /// each: a full copy, for a device that must read every blob with no
    /// connection. Nothing is evicted then, the budget is not used, and
    /// `drop_local` is refused.
    #[uniffi(default = false)]
    pub keep_all_blobs: bool,
    /// Whether the device binds its own endpoints on loopback alone, with
    /// no relay: nothing leaves the machine. For tests and examples.
    #[uniffi(default = false)]
    pub loopback: bool,
    /// What the device does with a welcome nobody using it asked for, once
    /// its checks pass: one collected from its mailbox at a peer, or handed
    /// over a member connection. `FollowAll` when left out. It decides only
    /// what arrives after the open; a space held stays held whatever policy
    /// the device opens with.
    #[uniffi(default = None)]
    pub welcome_policy: Option<WelcomePolicy>,
}

/// What a device does with a welcome nobody using it asked for (admission.md,
/// 3.10 Welcomes, "A welcome held for the application").
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum WelcomePolicy {
    /// Keeps the space of every welcome whose checks pass.
    FollowAll,
    /// Holds the space of such a welcome until the application accepts or
    /// ignores it, unless the application expects the space or the grant
    /// was signed by a device of its own person.
    HoldUnrequested,
}

/// A space a welcome brought that the device holds for the application:
/// its checks passed, and the device neither lists it nor syncs it until
/// the application accepts or ignores it. Every fact here is one the device
/// verified, by the space's roster and descriptor, but for `label` and
/// `via`, which the granter wrote and nothing checks.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HeldWelcome {
    /// The space's ID.
    pub space: String,
    /// The grant by which the space's roster reaches this device, of the
    /// device or else of its person.
    pub grant: String,
    /// The ID of the device that signed that grant, when known.
    pub granter: Option<String>,
    /// The person whose device list vouches for the granter, among the
    /// lists this device holds.
    pub granter_person: Option<String>,
    /// Whether the grant is of this device's person rather than of it.
    pub through_person: bool,
    /// The level at which the space reaches this device: `read`, `write`
    /// or `administer`.
    pub level: String,
    /// Whether this device reads what was written before the grant:
    /// `with-history` or `from-now-on`.
    pub history: String,
    /// The name the grant gave this device or its person, if any: shown,
    /// never checked.
    pub label: Option<String>,
    /// How the granter says it learned this device's keys: `code`, `link`,
    /// `lookup` or `none`; shown, never checked.
    pub via: String,
    /// The kind of space the application made it, from its descriptor.
    pub kind: Option<String>,
    /// Whether the space's descriptor marks it unhosted.
    pub unhosted: bool,
    /// How long the device has held it, in seconds of its timeline.
    pub held_for_seconds: u64,
    /// Whether the space was on the forgotten list when the device held it.
    pub forgotten_before: bool,
}

impl From<frasil::HeldWelcome> for HeldWelcome {
    fn from(welcome: frasil::HeldWelcome) -> Self {
        Self {
            space: welcome.space.to_string(),
            grant: welcome.grant.to_string(),
            granter: welcome.granter.map(|id| id.to_string()),
            granter_person: welcome.granter_person.map(|id| id.to_string()),
            through_person: welcome.through_person,
            level: welcome.level.name().to_owned(),
            history: match welcome.history {
                frasil::HistoryMode::WithHistory => "with-history",
                frasil::HistoryMode::FromNowOn => "from-now-on",
            }
            .to_owned(),
            label: welcome.label,
            via: welcome.via.name().to_owned(),
            kind: welcome.kind,
            unhosted: welcome.unhosted,
            held_for_seconds: welcome.held_for.as_secs(),
            forgotten_before: welcome.forgotten_before,
        }
    }
}

/// A decline of a held space the device keeps (`Device::declines`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WelcomeDecline {
    /// The space's ID.
    pub space: String,
    /// The IDs of the members its leave requests ask to remove: this
    /// device, its person, or both.
    pub members: Vec<String>,
    /// How it stands: `pending`, while its requests are carried;
    /// `confirmed`, once, for each request, a device it was sealed to
    /// acknowledged it (the device holds no roster to check that the
    /// member was removed); `unconfirmed`, once 30 days passed without.
    pub state: String,
    /// How long ago the application declined, in seconds of the device's
    /// timeline.
    pub declined_for_seconds: u64,
    /// How long ago it was confirmed or unconfirmed, once it was.
    pub settled_for_seconds: Option<u64>,
}

impl From<frasil::WelcomeDecline> for WelcomeDecline {
    fn from(decline: frasil::WelcomeDecline) -> Self {
        Self {
            space: decline.space.to_string(),
            members: decline.members.iter().map(ToString::to_string).collect(),
            state: match decline.state {
                frasil::DeclineState::Confirmed => "confirmed",
                frasil::DeclineState::Unconfirmed => "unconfirmed",
                _ => "pending",
            }
            .to_owned(),
            declined_for_seconds: decline.declined_for.as_secs(),
            settled_for_seconds: decline.settled_for.map(|d| d.as_secs()),
        }
    }
}

/// Hears what becomes of the welcomes a device takes.
#[uniffi::export(with_foreign)]
pub trait WelcomeListener: Send + Sync {
    /// A welcome's checks passed, and the device holds its space for the
    /// application: answer with `accept_welcome` or `ignore_welcome`.
    fn held(&self, welcome: HeldWelcome);
    /// A welcome brought a space that is now the device's: its checks
    /// passed and the device kept it, or the application accepted it once
    /// held.
    fn welcomed(&self, space: String);
    /// A decline of a held space was confirmed: for each of its leave
    /// requests, a device it was sealed to acknowledged it. At most once
    /// for each decline, and missed when nothing listens then or the
    /// device stops just after the commit: `declines` keeps the outcome.
    fn decline_confirmed(&self, space: String);
    /// A decline of a held space ended unconfirmed: 30 days passed with a
    /// request unacknowledged. At most once for each decline, and missed
    /// as `decline_confirmed` can be: `declines` keeps the outcome.
    fn decline_unconfirmed(&self, space: String);
    /// Another device of the person declined a space this device held, and
    /// this device forgot it as `ignore_welcome` does, freeing its slot.
    /// The decline is the other device's: `declines` does not list it. At
    /// most once for each space, and missed when nothing listens then or
    /// the device stops just after the commit: `held_welcomes` is what is
    /// held.
    fn declined_elsewhere(&self, space: String);
}

impl DeviceOptions {
    /// The crate's options for these, or its defaults for none.
    pub(crate) fn of(options: Option<Self>) -> frasil::Options {
        let mut crossed = frasil::Options::new();
        let Some(options) = options else {
            return crossed;
        };
        if let Some(bytes) = options.blob_cache {
            crossed = crossed.blob_cache(bytes);
        }
        if options.keep_all_blobs {
            crossed = crossed.keep_all_blobs();
        }
        if options.loopback {
            crossed = crossed.loopback();
        }
        match options.welcome_policy {
            Some(WelcomePolicy::HoldUnrequested) => {
                crossed = crossed.welcome_policy(frasil::WelcomePolicy::HoldUnrequested);
            }
            Some(WelcomePolicy::FollowAll) | None => {}
        }
        crossed
    }
}

/// A device: its keys, its store and its connections.
#[derive(uniffi::Object)]
pub struct Device {
    inner: frasil::Device,
    runtime: Handle,
}

#[uniffi::export(async_runtime = "tokio")]
impl Device {
    /// Opens the device whose store is the directory `path`, creating it on
    /// first use, under its 32-byte unlock key, with `options` or the
    /// defaults.
    #[uniffi::constructor(default(options = None))]
    pub async fn open(
        path: String,
        unlock_key: Vec<u8>,
        options: Option<DeviceOptions>,
    ) -> Result<Arc<Self>> {
        let key = unlock(unlock_key)?;
        let options = DeviceOptions::of(options);
        let inner = run(async move {
            frasil::Device::open_with(frasil::Storage::directory(path), &key, options).await
        })
        .await?;
        Ok(Self::of(inner))
    }

    /// Opens a device that keeps everything in memory, for tests and
    /// devices that keep nothing, with `options` or the defaults.
    #[uniffi::constructor(default(options = None))]
    pub async fn open_in_memory(
        unlock_key: Vec<u8>,
        options: Option<DeviceOptions>,
    ) -> Result<Arc<Self>> {
        let key = unlock(unlock_key)?;
        let options = DeviceOptions::of(options);
        let inner = run(async move {
            frasil::Device::open_with(frasil::Storage::Memory, &key, options).await
        })
        .await?;
        Ok(Self::of(inner))
    }

    /// The device's ID, as 64 hex digits: the hash of its Ed25519 key and
    /// the commitment to its other keys, by which spaces name it. Show and
    /// compare devices by it.
    pub fn id(&self) -> String {
        self.inner.id().to_string()
    }

    /// Connects to the always-on peer at `url`.
    pub async fn connect(&self, url: String) -> Result<()> {
        let device = self.inner.clone();
        run(async move { device.connect(&url).await.map(drop) }).await?;
        Ok(())
    }

    /// Connects to the always-on peer at `url` as `connect` does, but
    /// returns at once, also while the peer cannot be reached, as when the
    /// device starts offline: the connection dials by itself, at once and
    /// then under the waits of a connection that was lost, until it
    /// connects. `peer_connection_reports` tells of it: retrying with no
    /// loss as this returns, back once it carries, ended when the peer
    /// refuses the device. Fails only for a URL the device may not use.
    pub async fn connect_when_reachable(&self, url: String) -> Result<()> {
        let device = self.inner.clone();
        run(async move { device.connect_when_reachable(&url).await.map(drop) }).await?;
        Ok(())
    }

    /// Creates a space this device administers.
    pub async fn create_space(&self) -> Result<Arc<Space>> {
        let device = self.inner.clone();
        let space = run(async move { device.create_space().await }).await?;
        Ok(self.space_of(space))
    }

    /// Creates a space this device administers that no always-on peer
    /// ever hosts: members' devices sync it over member connections, and
    /// this device never shows it to a peer, after a restart too. Calls
    /// that need a peer fail at once with [`FrasilError::Unhosted`].
    pub async fn create_unhosted_space(&self) -> Result<Arc<Space>> {
        let device = self.inner.clone();
        let space = run(async move { device.create_unhosted_space().await }).await?;
        Ok(self.space_of(space))
    }

    /// [`Device::create_unhosted_space`], with a descriptor that names the
    /// space's `kind`, 1 to 255 bytes, for the application's own use.
    pub async fn create_unhosted_space_of_kind(&self, kind: String) -> Result<Arc<Space>> {
        let device = self.inner.clone();
        let space = run(async move { device.create_unhosted_space_of_kind(&kind).await }).await?;
        Ok(self.space_of(space))
    }

    /// A space this device holds, by its ID.
    pub async fn space(&self, id: String) -> Result<Arc<Space>> {
        let id = parse(&id)?;
        let device = self.inner.clone();
        let space = run(async move { device.space(id).await }).await?;
        Ok(self.space_of(space))
    }

    /// Asks connected peers again about a retained erasure.
    pub async fn retry_erasure(&self, id: String) -> Result<()> {
        let id = parse(&id)?;
        let device = self.inner.clone();
        Ok(run(async move { device.retry_erasure(id).await }).await?)
    }

    /// Gives up a space this device dropped for its own erasure: it no
    /// longer waits for each peer to answer `erased`, and forgets what it
    /// kept of the space, which may live on at the peers that did not
    /// answer.
    pub async fn give_up_space(&self, id: String) -> Result<()> {
        let id = parse(&id)?;
        let device = self.inner.clone();
        Ok(run(async move { device.give_up_space(id).await }).await?)
    }

    /// The IDs of the spaces this device forgot while their rosters
    /// granted it, the one forgotten longest ago first: a welcome that
    /// rests on the grants it forgot one under does not bring it back, and
    /// an administrator's new grant does (admission.md, 3.10 Welcomes, "The
    /// forgotten list").
    pub async fn forgotten_spaces(&self) -> Vec<String> {
        let device = self.inner.clone();
        run(async move {
            device
                .forgotten_spaces()
                .await
                .iter()
                .map(ToString::to_string)
                .collect()
        })
        .await
    }

    /// Takes a space off the forgotten list, so that the next welcome of
    /// it brings it back once its checks pass: one still in the device's
    /// mailbox at a peer, collected from the mailbox's start, or one its
    /// granter hands over on their next member connection. Whether it was
    /// on the list.
    pub async fn unblock_forgotten(&self, id: String) -> Result<bool> {
        let id = parse(&id)?;
        let device = self.inner.clone();
        Ok(run(async move { device.unblock_forgotten(id).await }).await?)
    }

    /// The spaces this device holds for the application, the one held
    /// longest ago first. A device opened with
    /// `WelcomePolicy::HoldUnrequested` holds the space of a welcome nobody
    /// asked for once its checks pass, unless the application expects it
    /// (`expect_space`) or the grant was signed by a device of its own
    /// person. A held space is kept at rest, in no list of spaces, signs
    /// and acknowledges nothing, and is shown to no peer. At most 64 are
    /// held, checks under way that may end held counted with them; past
    /// that, a welcome the device would hold waits where it is and comes
    /// again once an answer frees a slot.
    pub async fn held_welcomes(&self) -> Vec<HeldWelcome> {
        let device = self.inner.clone();
        run(async move {
            device
                .held_welcomes()
                .await
                .into_iter()
                .map(HeldWelcome::from)
                .collect()
        })
        .await
    }

    /// Accepts a space held for the application: it becomes one of this
    /// device's, as if its welcome's checks had just passed. Needs no
    /// connection and nothing more of the granter.
    pub async fn accept_welcome(&self, id: String) -> Result<Arc<Space>> {
        let id = parse(&id)?;
        let device = self.inner.clone();
        let space = run(async move { device.accept_welcome(id).await }).await?;
        Ok(self.space_of(space))
    }

    /// Ignores a space held for the application: the device forgets it onto
    /// the forgotten list and sends nothing. The same grant's welcome then
    /// costs no fetch; a new grant's is checked, and held, again.
    pub async fn ignore_welcome(&self, id: String) -> Result<()> {
        let id = parse(&id)?;
        let device = self.inner.clone();
        Ok(run(async move { device.ignore_welcome(id).await }).await?)
    }

    /// Declines a space held for the application: the device signs, from
    /// the held space's roster, a leave request for each member by which
    /// the space reaches it, keeps them to deposit at the welcome's peers
    /// and hand over member connections for up to 30 days, and forgets the
    /// space onto the forgotten list, in one commit with no connection
    /// needed. The requests are ordinary leave requests, but for a device
    /// granted `administer`, which `Space.leave` refuses: its request tells
    /// an administering device that opens it that it comes from a decline,
    /// and only one of at least its rank can act on it.
    ///
    /// Beside what ignoring costs: a request for the device's person asks
    /// for the person's removal, which takes the space from the person's
    /// other devices, those that accepted it included; taking the space up
    /// again ends a pending decline, but a request an administering device
    /// already took still removes the member; and the device dials the
    /// peers the welcome's signer named, to deposit and to collect the
    /// answers, for up to 30 days, which shows them its network address and
    /// device ID, where ignoring sends nothing.
    ///
    /// `declines` lists the decline; the welcome listener hears at most
    /// once whether it was confirmed or unconfirmed. A device that keeps no
    /// deposit (no peer named, or an unhosted space) still declines, its
    /// requests going only over member connections, and ends unconfirmed
    /// after 30 days if none is made. Once the decline is kept it returns
    /// success: a deposit or a forget that fails is finished later. Errors:
    /// `UnknownSpace` when the space is not held; `NotAllowed` when no
    /// administering device's keys are held to seal to, the requests would
    /// name no grant or more than 64, or 64 declines are pending, the space
    /// staying held; the store's, from the commit that keeps the decline.
    pub async fn decline_welcome(&self, id: String) -> Result<()> {
        let id = parse(&id)?;
        let device = self.inner.clone();
        Ok(run(async move { device.decline_welcome(id).await }).await?)
    }

    /// The declines this device keeps, the one declined longest ago first:
    /// each pending one, and each settled in the last 30 days; at most 64.
    pub async fn declines(&self) -> Vec<WelcomeDecline> {
        let device = self.inner.clone();
        run(async move {
            device
                .declines()
                .await
                .into_iter()
                .map(WelcomeDecline::from)
                .collect()
        })
        .await
    }

    /// Notes that the application expects a space, as after it asked for
    /// access to it: its welcome is kept rather than held. The expectation
    /// lasts until a welcome or a route of the device's own brings the
    /// space, or 30 days; at most 4,096 are kept. Naming a space the
    /// device keeps already expects nothing, and naming a held one accepts
    /// it at once; any other leaves the forgotten list. Whether it was
    /// held.
    pub async fn expect_space(&self, id: String) -> Result<bool> {
        let id = parse(&id)?;
        let device = self.inner.clone();
        Ok(run(async move { device.expect_space(id).await }).await?)
    }

    /// Follows what becomes of the welcomes the device takes, from now on.
    pub fn welcome_reports(&self, listener: Arc<dyn WelcomeListener>) -> Arc<Subscription> {
        let mut events = self.inner.events();
        Subscription::spawn(&self.runtime, async move {
            while let Some(event) = events.next().await {
                match event {
                    frasil::Event::WelcomeHeld { welcome } => listener.held(welcome.into()),
                    frasil::Event::SpaceWelcomed { space } => listener.welcomed(space.to_string()),
                    frasil::Event::WelcomeDeclineConfirmed { space } => {
                        listener.decline_confirmed(space.to_string());
                    }
                    frasil::Event::WelcomeDeclineUnconfirmed { space } => {
                        listener.decline_unconfirmed(space.to_string());
                    }
                    frasil::Event::WelcomeDeclinedElsewhere { space } => {
                        listener.declined_elsewhere(space.to_string());
                    }
                    _ => {}
                }
            }
        })
    }

    /// The IDs of the spaces this device holds.
    pub async fn spaces(&self) -> Vec<String> {
        let device = self.inner.clone();
        run(async move {
            device
                .spaces()
                .await
                .iter()
                .map(|space| space.id().to_string())
                .collect()
        })
        .await
    }

    /// Follows each space and stream this device holds for the first time,
    /// from now on.
    pub async fn arrivals(&self, listener: Arc<dyn ArrivalListener>) -> Arc<Subscription> {
        let device = self.inner.clone();
        let mut arrivals = run(async move { device.arrivals().await }).await;
        Subscription::spawn(&self.runtime, async move {
            while let Some(arrival) = arrivals.next().await {
                listener.arrived(match arrival {
                    frasil::Arrival::Space(space) => Arrival::Space {
                        space: space.to_string(),
                    },
                    frasil::Arrival::Stream { space, stream } => Arrival::Stream {
                        space: space.to_string(),
                        stream: stream.to_string(),
                    },
                    _ => continue,
                });
            }
        })
    }

    /// Hands the device a deposit grant for the peer at `peer`, the bytes
    /// the library's issuer gave the application (ext-deposit-tokens.md,
    /// 3.1.1). The device never reads, stores or shows it: within the hour,
    /// at a random moment, it draws one batch of tokens with it there,
    /// unless it holds enough already, then forgets it.
    pub fn give_deposit_grant(&self, peer: String, grant: Vec<u8>) {
        self.inner.give_deposit_grant(&peer, grant);
    }

    /// How many deposit tokens the device holds for the peer at `peer`,
    /// and whether it draws there.
    pub async fn deposit_tokens(&self, peer: String) -> DepositTokens {
        let device = self.inner.clone();
        let tokens = run(async move { device.deposit_tokens(&peer).await }).await;
        DepositTokens {
            held: tokens.held as u64,
            paused: tokens.paused,
            distrusted: tokens.distrusted,
            grant: tokens.grant,
        }
    }

    /// Trusts the deposit keys of the peer at `peer` again after a
    /// `PeerDistrusted` report with `key_inconsistent`: the device learns
    /// them anew. Call it only when a person decided so.
    pub async fn trust_deposit_keys(&self, peer: String) -> Result<()> {
        let device = self.inner.clone();
        run(async move { device.trust_deposit_keys(&peer).await }).await?;
        Ok(())
    }

    /// How many deposits in device mailboxes the device keeps to send
    /// again.
    pub async fn waiting_deposits(&self) -> u64 {
        let device = self.inner.clone();
        run(async move { device.waiting_deposits().await as u64 }).await
    }

    /// Follows what the device's deposits report, from now on.
    pub fn deposit_reports(&self, listener: Arc<dyn DepositListener>) -> Arc<Subscription> {
        let mut events = self.inner.events();
        Subscription::spawn(&self.runtime, async move {
            while let Some(event) = events.next().await {
                listener.reported(match event {
                    frasil::Event::Delayed { peer, reason } => {
                        DepositReport::Delayed { peer, reason }
                    }
                    frasil::Event::Delivered { peer } => DepositReport::Delivered { peer },
                    frasil::Event::Undelivered { peer, reason } => {
                        DepositReport::Undelivered { peer, reason }
                    }
                    frasil::Event::DepositPeerDistrusted { peer, reason } => {
                        DepositReport::PeerDistrusted { peer, reason }
                    }
                    _ => continue,
                });
            }
        })
    }

    /// Follows what the device detects of its peers and members, from now
    /// on.
    pub fn loss_reports(&self, listener: Arc<dyn LossListener>) -> Arc<Subscription> {
        let mut events = self.inner.events();
        Subscription::spawn(&self.runtime, async move {
            while let Some(event) = events.next().await {
                listener.reported(match event {
                    frasil::Event::Withheld { space } => LossReport::Withheld {
                        space: space.to_string(),
                    },
                    frasil::Event::RolledBack { space, member } => LossReport::RolledBack {
                        space: space.to_string(),
                        member: member.map(|member| member.to_string()),
                    },
                    frasil::Event::BadStatement { space, member } => LossReport::BadStatement {
                        space: space.to_string(),
                        member: member.to_string(),
                    },
                    _ => continue,
                });
            }
        })
    }

    /// Follows what the device reports of its peer connections, from now
    /// on.
    pub fn peer_connection_reports(
        &self,
        listener: Arc<dyn PeerConnectionListener>,
    ) -> Arc<Subscription> {
        let mut events = self.inner.events();
        Subscription::spawn(&self.runtime, async move {
            while let Some(event) = events.next().await {
                if let Some(report) = PeerConnectionReport::of(event) {
                    listener.reported(report);
                }
            }
        })
    }

    /// Follows what the device reports of the checkpoints of its spaces and
    /// of its person's device list, from now on.
    pub fn checkpoint_reports(&self, listener: Arc<dyn CheckpointListener>) -> Arc<Subscription> {
        let mut events = self.inner.events();
        Subscription::spawn(&self.runtime, async move {
            while let Some(event) = events.next().await {
                if let Some(report) = CheckpointReport::of(event) {
                    listener.reported(report);
                }
            }
        })
    }

    /// The key-set statements of the device `member` that contradicted
    /// this device's pin of it, in the order found: the first 8 at most,
    /// each also reported once through `key_set_reports`. Those found in
    /// spaces kept at rest stay at rest with the pin, so a restart, or a
    /// report missed, loses none of them. Empty for a device this device
    /// holds no pin of.
    pub async fn key_set_conflicts(&self, member: String) -> Result<Vec<KeySetConflict>> {
        let member: frasil::MemberId = parse(&member)?;
        let device = self.inner.clone();
        let conflicts = run(async move { device.key_set_conflicts(member).await }).await?;
        Ok(conflicts
            .into_iter()
            .map(|conflict| KeySetConflict {
                space: conflict.space.to_string(),
                seq: conflict.seq,
            })
            .collect())
    }

    /// Follows what the device reports of key sets, from now on.
    pub fn key_set_reports(&self, listener: Arc<dyn KeySetListener>) -> Arc<Subscription> {
        let mut events = self.inner.events();
        Subscription::spawn(&self.runtime, async move {
            while let Some(event) = events.next().await {
                if let Some(report) = KeySetReport::of(event) {
                    listener.reported(report);
                }
            }
        })
    }

    /// Sets what the device does about checkpoints by itself: whether it
    /// proposes them when a space's history, or its person's device list,
    /// calls for one, and whether it forgets what came before one in
    /// effect.
    pub fn set_checkpoint_policy(&self, policy: CheckpointPolicy) {
        self.inner.set_checkpoint_policy(policy.into());
    }

    /// The device's checkpoint policy.
    pub fn checkpoint_policy(&self) -> CheckpointPolicy {
        self.inner.engine().checkpoint_policy().into()
    }

    /// Proposes a checkpoint of this device's person's device list now
    /// (identity.md, 3.16 List checkpoints); returns its ID.
    pub async fn propose_list_checkpoint(&self) -> Result<String> {
        let device = self.inner.clone();
        let id = run(async move { device.propose_list_checkpoint().await }).await?;
        Ok(id.to_string())
    }

    /// The checkpoints of this device's person's device list: the one in
    /// effect, those waiting for votes with whom each waits for, and
    /// whether the device forgot the list's earlier events. None for a
    /// device of no person.
    pub async fn list_checkpoints(&self) -> ListCheckpointStatus {
        let device = self.inner.clone();
        run(async move { device.list_checkpoints().await })
            .await
            .into()
    }

    /// Pauses the sync of these spaces with always-on peers, such as every
    /// space of one library: no store and no fetch until resumed.
    pub fn pause_sync(&self, spaces: Vec<String>) -> Result<()> {
        let ids = spaces
            .iter()
            .map(|space| parse(space))
            .collect::<Result<Vec<_>>>()?;
        self.inner.pause_sync(ids);
        Ok(())
    }

    /// Resumes the sync of these spaces with always-on peers: each catches
    /// up.
    pub fn resume_sync(&self, spaces: Vec<String>) -> Result<()> {
        let ids = spaces
            .iter()
            .map(|space| parse(space))
            .collect::<Result<Vec<_>>>()?;
        self.inner.resume_sync(ids);
        Ok(())
    }

    /// Closes the device: its upkeep and connections stop. (Named so that
    /// it does not meet the generated objects' own `close`, which frees
    /// the handle.)
    pub async fn shutdown(&self) -> Result<()> {
        let device = self.inner.clone();
        run(async move { device.close().await }).await?;
        Ok(())
    }
}

impl Device {
    fn of(inner: frasil::Device) -> Arc<Self> {
        Arc::new(Self {
            inner,
            runtime: runtime().handle().clone(),
        })
    }

    fn space_of(&self, inner: frasil::Space) -> Arc<Space> {
        Arc::new(Space {
            inner,
            runtime: self.runtime.clone(),
        })
    }
}

/// A space this device holds.
#[derive(uniffi::Object)]
pub struct Space {
    inner: frasil::Space,
    runtime: Handle,
}

#[uniffi::export(async_runtime = "tokio")]
impl Space {
    /// The space's ID.
    pub fn id(&self) -> String {
        self.inner.id().to_string()
    }

    /// Whether this device keeps nothing of the space at rest: a guest
    /// admitted with nothing at rest keeps the space's keys, events,
    /// objects and snapshot in memory only, and forgets them when the
    /// session ends, the device is removed or leaves, or the application
    /// closes the device (ext-guests.md, "Nothing at rest"). The
    /// application then keeps no copy of the space's content in its own
    /// files or caches either.
    pub async fn keeps_nothing_at_rest(&self) -> bool {
        let space = self.inner.clone();
        run(async move { space.keeps_nothing_at_rest().await }).await
    }

    /// Whether this device joined the space "from now on" and no longer
    /// finds the space snapshot it started from (at-rest.md, 2.8 Held
    /// objects): a document holding operations it cannot apply then fails
    /// as missing, and one begun before it joined and not written since
    /// reads as empty, as a new one does. The members that hold the space
    /// whole read them whole.
    pub async fn snapshot_missing(&self) -> bool {
        let space = self.inner.clone();
        run(async move { space.snapshot_missing().await }).await
    }

    /// Forgets the space on this device: its log, streams and keys at
    /// rest go, and the device no longer lists it. The roster does not
    /// change. While the roster still grants this device, the space goes
    /// on the device's forgotten list, and stays forgotten until an
    /// administrator grants the device again, or the application takes it
    /// off the list (admission.md, 3.10 Welcomes, "The forgotten list").
    /// Changes not yet durable at a peer are lost.
    pub async fn forget(&self) -> Result<()> {
        let space = self.inner.clone();
        Ok(run(async move { space.forget().await }).await?)
    }

    /// Whether every change this device made in the space is durable.
    pub async fn is_durable(&self) -> bool {
        let space = self.inner.clone();
        run(async move { space.is_durable().await }).await
    }

    /// Waits at most `within_ms` milliseconds until every change this
    /// device made in the space is durable.
    pub async fn wait_durable(&self, within_ms: u64) -> Result<()> {
        let space = self.inner.clone();
        let within = std::time::Duration::from_millis(within_ms);
        run(async move { space.wait_durable(within).await }).await?;
        Ok(())
    }

    /// Follows whether the space has nothing unsent: the current value,
    /// then each change.
    pub fn observe_durable(&self, listener: Arc<dyn DurableListener>) -> Arc<Subscription> {
        let observed = self.inner.observe_durable();
        let failing = listener.clone();
        Subscription::spawn(
            &self.runtime,
            follow(
                observed,
                move |durable| listener.durable(durable),
                move |message| failing.failed(message),
            ),
        )
    }

    /// Whether an edit in the space goes through now, and if not, why:
    /// `Waiting` while it fails for a reason that ends by itself, `Refused`
    /// while waiting does not change it. It can change more than once.
    pub async fn write_state(&self) -> Result<WriteState> {
        let space = self.inner.clone();
        Ok(run(async move { space.write_state().await }).await?.into())
    }

    /// Whether no edit in the space waits for something that ends by
    /// itself: `false` exactly while `write_state` is `Waiting`, as while a
    /// device opened as restored has not synced the space, or while it
    /// cannot open the space yet; each edit until then fails. `true` also
    /// where `write_state` is `Refused`.
    pub async fn is_write_ready(&self) -> bool {
        let space = self.inner.clone();
        run(async move { space.is_write_ready().await }).await
    }

    /// Waits at most `within_ms` milliseconds until this device may write
    /// in the space, as `is_write_ready` says, and returns at once when it
    /// already may; fails with `SyncBeforeWriting` when an edit still waits
    /// by then.
    pub async fn wait_write_ready(&self, within_ms: u64) -> Result<()> {
        let space = self.inner.clone();
        let within = std::time::Duration::from_millis(within_ms);
        run(async move { space.wait_write_ready(within).await }).await?;
        Ok(())
    }

    /// Follows whether no edit in the space waits for something that ends
    /// by itself: the current value, then each change.
    pub fn observe_write_ready(&self, listener: Arc<dyn WriteReadyListener>) -> Arc<Subscription> {
        let observed = self.inner.observe_write_ready();
        let failing = listener.clone();
        Subscription::spawn(
            &self.runtime,
            follow(
                observed,
                move |ready| listener.write_ready(ready),
                move |message| failing.failed(message),
            ),
        )
    }

    /// Follows whether an edit in the space goes through now, and if not,
    /// why: the current state, then each change.
    pub fn observe_write_state(&self, listener: Arc<dyn WriteStateListener>) -> Arc<Subscription> {
        let observed = self.inner.observe_write_state();
        let failing = listener.clone();
        Subscription::spawn(
            &self.runtime,
            follow(
                observed,
                move |state: frasil::WriteState| listener.write_state(state.into()),
                move |message| failing.failed(message),
            ),
        )
    }

    /// The space's checkpoints as this device holds them: the one in
    /// effect, those waiting for votes with whom each waits for, and the
    /// verdicts checkpoints gave (roster.md, 3.15 Checkpoints).
    pub async fn checkpoints(&self) -> Result<CheckpointStatus> {
        let space = self.inner.clone();
        Ok(run(async move { space.checkpoints().await }).await?.into())
    }

    /// What the space needs of a later version of Frasil than this build,
    /// now or soon. Show `soon` as a notice and `now` as a document that
    /// can only be read, and keep text whose write was refused.
    pub async fn update_state(&self) -> Result<UpdateState> {
        let space = self.inner.clone();
        Ok(run(async move { space.update_state().await }).await?.into())
    }

    /// The features each device that reaches the space states it
    /// implements, with its level, from its latest feature statement in the
    /// space (units.md, 3.11 "Feature statements"). A statement is a
    /// device's own claim, never its application's version, and only
    /// informs.
    pub async fn device_features(&self) -> Result<Vec<DeviceFeatures>> {
        let space = self.inner.clone();
        let features = run(async move { space.device_features().await }).await?;
        Ok(features.into_iter().map(Into::into).collect())
    }

    /// Proposes a checkpoint of the space now, whatever the device's
    /// checkpoint policy: once every administrator has written anything
    /// after it, it takes effect. Returns its ID. Fails unless this device
    /// administers the space, and while a checkpoint waits for votes.
    pub async fn propose_checkpoint(&self) -> Result<String> {
        let space = self.inner.clone();
        let id = run(async move { space.propose_checkpoint().await }).await?;
        Ok(id.to_string())
    }

    /// This device's membership changes that a checkpoint made late and
    /// that it does not make again by itself: grants and raised levels,
    /// which the administrator decides whether to make again.
    pub async fn late_changes(&self) -> Result<Vec<LateChange>> {
        let space = self.inner.clone();
        let changes = run(async move { space.late_changes().await }).await?;
        Ok(late_changes(&changes))
    }

    /// Raises a device member to administer at `rank`, 0 to 255, at most
    /// this device's own: a larger rank outranks a smaller one, and nobody
    /// changes or removes an administrator of a higher rank.
    pub async fn raise(&self, member: String, rank: u8) -> Result<()> {
        let member: frasil::MemberId = parse(&member)?;
        let space = self.inner.clone();
        Ok(run(async move { space.raise(member, rank).await }).await?)
    }

    /// Admits a device that the space `known_space` grants directly to this
    /// space at `level`, `read` or `write`, by its member ID, with no code
    /// and no peer, with history; the grant records `via` none. It commits
    /// at once; the device's welcome goes over the next member connection
    /// with it, such as the one the two hold for `known_space`, and it
    /// follows this space as it follows a person's grant. The grant rests
    /// only on `known_space`'s roster, and a removal there does not reach
    /// it. It fails unless this device administers the space, when
    /// `known_space` does not reach this device, does not grant the device
    /// directly, grants it as a guest or with no effect, and when this
    /// space has the device already.
    pub async fn admit_member(
        &self,
        known_space: String,
        member: String,
        level: String,
    ) -> Result<()> {
        let known: frasil::SpaceId = parse(&known_space)?;
        let member: frasil::MemberId = parse(&member)?;
        let level = match frasil::Level::from_name(&level) {
            Some(level) if level != frasil::Level::Administer => level,
            _ => {
                return Err(FrasilError::Failed {
                    reason: "a member is admitted at read or write; to make it an \
                             administrator, admit it with admitMemberAdministrator at a rank"
                        .into(),
                });
            }
        };
        let space = self.inner.clone();
        Ok(run(async move { space.admit_member(known, member, level).await }).await?)
    }

    /// Admits a device that `known_space` grants directly to this space as
    /// an administrator at `rank`, at most this device's own; otherwise as
    /// `admit_member`.
    pub async fn admit_member_administrator(
        &self,
        known_space: String,
        member: String,
        rank: u8,
    ) -> Result<()> {
        let known: frasil::SpaceId = parse(&known_space)?;
        let member: frasil::MemberId = parse(&member)?;
        let space = self.inner.clone();
        Ok(run(async move { space.admit_member_administrator(known, member, rank).await }).await?)
    }

    /// Changes an administrator's rank: a lowering to write, then a raise
    /// at `rank`.
    pub async fn set_rank(&self, member: String, rank: u8) -> Result<()> {
        let member: frasil::MemberId = parse(&member)?;
        let space = self.inner.clone();
        Ok(run(async move { space.set_rank(member, rank).await }).await?)
    }

    /// Makes a device member the space's recovery member: an administrator
    /// at the top rank marked dormant, so that checkpoints do not wait for
    /// it and it can excuse and remove any member. Only a device at the top
    /// rank makes one.
    pub async fn make_recovery_member(&self, member: String) -> Result<()> {
        let member: frasil::MemberId = parse(&member)?;
        let space = self.inner.clone();
        Ok(run(async move { space.make_recovery_member(member).await }).await?)
    }

    /// Marks an administrator dormant, or no longer: a checkpoint does not
    /// wait for a dormant administrator.
    pub async fn set_dormant(&self, member: String, dormant: bool) -> Result<()> {
        let member: frasil::MemberId = parse(&member)?;
        let space = self.inner.clone();
        Ok(run(async move { space.set_dormant(member, dormant).await }).await?)
    }

    /// The IDs of the space's recovery members.
    pub async fn recovery_members(&self) -> Result<Vec<String>> {
        let space = self.inner.clone();
        let members = run(async move { space.recovery_members().await }).await?;
        Ok(members.iter().map(ToString::to_string).collect())
    }

    /// The space's members, as this device's view has them.
    pub async fn members(&self) -> Result<Vec<Member>> {
        let space = self.inner.clone();
        let members = run(async move { space.members().await }).await?;
        Ok(members
            .into_iter()
            .map(|member| Member {
                id: member.id.to_string(),
                kind: match member.kind {
                    frasil::MemberKind::Device => "device",
                    frasil::MemberKind::Person => "person",
                    _ => "space",
                }
                .to_owned(),
                level: member.level.name().to_owned(),
                name: member.name,
                rank: member.rank,
                dormant: member.dormant,
            })
            .collect())
    }

    /// A member's rank while it administers.
    pub async fn rank(&self, member: String) -> Result<Option<u8>> {
        let member: frasil::MemberId = parse(&member)?;
        let space = self.inner.clone();
        Ok(run(async move { space.rank(member).await }).await?)
    }

    /// This device's rank while it administers; the space's creator holds
    /// 255.
    pub async fn my_rank(&self) -> Result<Option<u8>> {
        let space = self.inner.clone();
        Ok(run(async move { space.my_rank().await }).await?)
    }

    /// Pauses the space's sync with always-on peers.
    pub fn pause_sync(&self) {
        self.inner.pause_sync();
    }

    /// Resumes the space's sync with always-on peers: it catches up.
    pub fn resume_sync(&self) {
        self.inner.resume_sync();
    }

    /// Whether the space's sync with always-on peers is paused.
    pub fn is_sync_paused(&self) -> bool {
        self.inner.is_sync_paused()
    }

    /// Whether the space is unhosted: no always-on peer hosts it, and this
    /// device shows it to none.
    pub async fn is_unhosted(&self) -> bool {
        let space = self.inner.clone();
        run(async move { space.is_unhosted().await }).await
    }

    /// Creates a blob stream; it exists in the space from its first blob.
    pub fn create_blobs(&self) -> Result<Arc<Blobs>> {
        Ok(self.blobs_of(self.inner.create_blobs()?))
    }

    /// A blob stream of the space, by its ID.
    pub async fn blobs(&self, id: String) -> Result<Arc<Blobs>> {
        let id = parse(&id)?;
        let space = self.inner.clone();
        let blobs = run(async move { space.blobs(id).await }).await?;
        Ok(self.blobs_of(blobs))
    }
}

impl Space {
    fn blobs_of(&self, inner: frasil::Blobs) -> Arc<Blobs> {
        Arc::new(Blobs {
            inner,
            runtime: self.runtime.clone(),
        })
    }
}

/// A blob stream: files and other bytes, each kept whole.
#[derive(uniffi::Object)]
pub struct Blobs {
    inner: frasil::Blobs,
    runtime: Handle,
}

#[uniffi::export(async_runtime = "tokio")]
impl Blobs {
    /// The stream's ID.
    pub fn id(&self) -> String {
        self.inner.id().to_string()
    }

    /// Puts a blob, with a name if given; returns its ID.
    pub async fn put(&self, name: Option<String>, bytes: Vec<u8>) -> Result<String> {
        let blobs = self.inner.clone();
        let id = run(async move { blobs.put(name.as_deref(), &bytes).await }).await?;
        Ok(id.to_string())
    }

    /// Puts a blob from the file at `path`, with a name if given; returns
    /// its ID. The file is read twice, once for the blob's ID and once to
    /// seal it a chunk at a time, so a put holds a few chunks in memory
    /// whatever the file's size. The file must not change during the put:
    /// one that does fails `Changed`, and nothing is kept.
    pub async fn put_file(
        &self,
        name: Option<String>,
        path: String,
        listener: Option<Arc<dyn BlobProgressListener>>,
    ) -> Result<String> {
        let blobs = self.inner.clone();
        let id = run(async move {
            blobs
                .put_file(name.as_deref().unwrap_or(""), &path, |bytes, total| {
                    if let Some(listener) = &listener {
                        listener.progress(bytes, total);
                    }
                })
                .await
        })
        .await?;
        Ok(id.to_string())
    }

    /// A blob's bytes. A blob this device does not hold whole is fetched
    /// first from a connected peer or member, as `read` says: into the
    /// device's cache when it is left out. None when the blob is not here
    /// and is not fetched: the read is `local`, or nothing is connected
    /// that could send it.
    #[uniffi::method(default(read = None))]
    pub async fn get(&self, id: String, read: Option<ReadOptions>) -> Result<Option<Vec<u8>>> {
        let id = parse(&id)?;
        let read = ReadOptions::of(read);
        let blobs = self.inner.clone();
        Ok(run(async move { blobs.get(id, &read).await }).await?)
    }

    /// Writes a blob's bytes to a new file at `path`, replacing any file
    /// there, fetching them first from connected peers or members, as
    /// `read` says, into the device's cache when it is left out, while
    /// this device does not hold them whole. It holds a few chunks at a
    /// time, never the blob. `listener` hears the fetch, then the writing.
    /// A read that fails deletes the file, and so does a `local` read of a
    /// blob that is not whole here.
    #[uniffi::method(default(read = None))]
    pub async fn get_to_file(
        &self,
        id: String,
        path: String,
        listener: Option<Arc<dyn BlobProgressListener>>,
        read: Option<ReadOptions>,
    ) -> Result<()> {
        let id = parse(&id)?;
        let read = ReadOptions::of(read);
        let blobs = self.inner.clone();
        run(async move {
            let file =
                tokio::fs::File::create(&path)
                    .await
                    .map_err(|error| FrasilError::Failed {
                        reason: format!("the file at {path}: {error}"),
                    })?;
            let mut file = tokio::io::BufWriter::new(file);
            let progress = move |bytes, total| {
                if let Some(listener) = &listener {
                    listener.progress(bytes, total);
                }
            };
            let written = blobs.get_stream(id, &mut file, &read, progress).await;
            let read = match written {
                Ok(()) => file
                    .into_inner()
                    .sync_all()
                    .await
                    .map_err(|error| FrasilError::Failed {
                        reason: format!("the file at {path}: {error}"),
                    }),
                Err(error) => Err(error.into()),
            };
            if read.is_err() {
                let _ = tokio::fs::remove_file(&path).await;
            }
            read
        })
        .await
    }

    /// `length` bytes of a blob from byte `offset`, fewer at its end. Of a
    /// blob this device does not hold whole, only the chunks that hold
    /// the range are fetched, as `read` says, into the device's cache
    /// when it is left out; none when it is not here and is not fetched:
    /// the read is `local`, or nothing is connected that could send it.
    /// Each chunk
    /// opens under the blob's key before its bytes are given, and the
    /// checks that need the whole blob do not run on a range: a member
    /// that holds the blob's key can serve a range read other validly
    /// sealed chunks, and nothing refutes them later, so read with `get`
    /// what must be the blob's. Of a blob the device holds whole, it
    /// opens only the chunks the range needs once every check has run on
    /// the whole blob.
    #[uniffi::method(default(read = None))]
    pub async fn get_range(
        &self,
        id: String,
        offset: u64,
        length: u64,
        read: Option<ReadOptions>,
    ) -> Result<Option<Vec<u8>>> {
        let id = parse(&id)?;
        let read = ReadOptions::of(read);
        let blobs = self.inner.clone();
        Ok(run(async move { blobs.get_range(id, offset, length, &read).await }).await?)
    }

    /// Where a blob's bytes stand on this device.
    pub async fn status(&self, id: String) -> Result<BlobStatus> {
        let id = parse(&id)?;
        let blobs = self.inner.clone();
        Ok(run(async move { blobs.status(id).await }).await?.into())
    }

    /// The SHA-256 of a blob's plaintext, computed on this device. A blob
    /// this device does not hold whole is fetched first, as `read` says,
    /// into the device's cache when it is left out; none when it cannot
    /// be read whole.
    #[uniffi::method(default(read = None))]
    pub async fn content_hash(
        &self,
        id: String,
        read: Option<ReadOptions>,
    ) -> Result<Option<Vec<u8>>> {
        let id = parse(&id)?;
        let read = ReadOptions::of(read);
        let blobs = self.inner.clone();
        let hash = run(async move { blobs.content_hash(id, &read).await }).await?;
        Ok(hash.map(|hash| hash.to_vec()))
    }

    /// Follows where a blob's bytes stand: the current status, then each
    /// change.
    pub fn observe_status(
        &self,
        id: String,
        listener: Arc<dyn BlobStatusListener>,
    ) -> Result<Arc<Subscription>> {
        let observed = self.inner.observe_status(parse(&id)?);
        let failing = listener.clone();
        Ok(Subscription::spawn(
            &self.runtime,
            follow(
                observed,
                move |status: frasil::BlobStatus| listener.status(status.into()),
                move |message| failing.failed(message),
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CheckpointPolicy, CheckpointStatus, DeviceFeatures, FrasilError, PeerConnectionReport,
        UpdateState,
    };
    use frasil::advanced::{AdapterRegistry, Engine, Platform};

    /// Each change of a peer connection crosses as its own case, with the
    /// peer's URL; no other event does.
    #[test]
    fn a_peer_connection_change_crosses_as_its_report() {
        let of = |change| {
            PeerConnectionReport::of(frasil::Event::PeerConnection {
                peer: "https://peer.example".into(),
                change,
            })
        };
        let peer = || "https://peer.example".to_owned();
        assert_eq!(
            of(frasil::PeerChange::Retrying {
                lost: Some("reset".into())
            }),
            Some(PeerConnectionReport::Retrying {
                peer: peer(),
                lost: Some("reset".into())
            })
        );
        assert_eq!(
            of(frasil::PeerChange::Retrying { lost: None }),
            Some(PeerConnectionReport::Retrying {
                peer: peer(),
                lost: None
            })
        );
        assert_eq!(
            of(frasil::PeerChange::Back),
            Some(PeerConnectionReport::Back { peer: peer() })
        );
        assert_eq!(
            of(frasil::PeerChange::Ended { why: "gone".into() }),
            Some(PeerConnectionReport::Ended {
                peer: peer(),
                why: "gone".into()
            })
        );
        assert_eq!(PeerConnectionReport::of(frasil::Event::BadDerivation), None);
    }

    /// A refusal in an unhosted space crosses as its own case, with the
    /// crate's description; every other failure as `Failed`.
    #[test]
    fn an_unhosted_refusal_crosses_as_its_own_case() {
        let refused = frasil::Error::Unhosted("an invite link's drop is kept at peers");
        assert_eq!(
            FrasilError::from(refused.clone()),
            FrasilError::Unhosted {
                reason: format!("{refused:#}"),
            }
        );
        assert!(matches!(
            FrasilError::from(frasil::Error::Timeout),
            FrasilError::Failed { .. }
        ));
    }

    /// A wrong unlock key crosses as its own case; a key that does not open
    /// the device at all stays `Failed`, as damaged keys do.
    #[test]
    fn a_wrong_unlock_key_crosses_as_its_own_case() {
        let wrong = frasil::Error::WrongUnlockKey;
        assert_eq!(
            FrasilError::from(wrong.clone()),
            FrasilError::WrongUnlockKey {
                reason: format!("{wrong:#}"),
            }
        );
        assert!(matches!(
            FrasilError::from(frasil::Error::Class("Decrypt")),
            FrasilError::Failed { .. }
        ));
    }

    /// A store with no room crosses as its own case; another failure of a
    /// store stays `Failed`.
    #[test]
    fn a_full_store_crosses_as_its_own_case() {
        let full = frasil::Error::StoreFull("sqlite: database or disk is full".into());
        assert_eq!(
            FrasilError::from(full.clone()),
            FrasilError::StoreFull {
                reason: format!("{full:#}"),
            }
        );
        assert!(matches!(
            FrasilError::from(frasil::Error::Store("failed".into())),
            FrasilError::Failed { .. }
        ));
    }

    /// A peer's refusal crosses as its own case, with its status and code;
    /// a connection that failed with no refusal stays `Failed`.
    #[test]
    fn a_peer_refusal_crosses_with_its_status_and_code() {
        let refused =
            frasil::Error::peer_refused(Some(401), None, "HTTP error: 401 Unauthorized".into());
        assert_eq!(
            FrasilError::from(refused.clone()),
            FrasilError::Refused {
                reason: format!("{refused:#}"),
                status: Some(401),
                code: None,
            }
        );
        let busy = frasil::Error::peer_refused(None, Some("busy".into()), "busy".into());
        assert!(matches!(
            FrasilError::from(busy),
            FrasilError::Refused { status: None, code: Some(code), .. } if code == "busy"
        ));
        assert!(matches!(
            FrasilError::from(frasil::Error::Connection("unreachable".into())),
            FrasilError::Failed { .. }
        ));
    }

    /// The record's defaults, which the generated Swift and Kotlin glue
    /// carries as literals, are the crate's default policy.
    #[test]
    fn the_default_policy_crosses_as_the_crate_has_it() {
        let crossed = CheckpointPolicy {
            propose: true,
            forget: false,
            roster_events: 1024,
            frame_bytes: 4_194_304,
        };
        assert_eq!(crossed, frasil::CheckpointPolicy::default().into());
        assert_eq!(frasil::CheckpointPolicy::from(crossed), Default::default());
        assert_eq!(crossed.roster_events, frasil::PROPOSE_AT_ROSTER_EVENTS);
        assert_eq!(crossed.frame_bytes, frasil::PROPOSE_AT_FRAME_BYTES);
    }

    async fn engine(key: u8) -> Engine {
        let (device, _) = Engine::create(
            Platform::memory(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        device.set_checkpoint_policy(frasil::CheckpointPolicy::MANUAL.forgetting(false));
        device
    }

    /// Hands `to` every event and object of `space` that `from` holds.
    macro_rules! carry {
        ($from:expr, $to:expr, $space:expr) => {{
            let (from, to, space) = (&$from, &$to, $space);
            to.follow(space).await;
            let _ = to.ingest(space, from.events(&space).await).await;
            for locator in to.missing_objects(&space).await {
                if let Some(object) = from.stored_object(&space, &locator).await {
                    let _ = to.receive_object(space, &locator, &object).await;
                }
            }
        }};
    }

    /// Alice checkpoints her space alone, then admits Dave as an
    /// administrator, who enrols, and writes. Her next checkpoint's record
    /// is in the second form (roster.md, 3.15.7, "The form of a proposal"):
    /// it crosses with the features it uses, and with Dave, who has
    /// written nothing, among those it waits for that stated none of them.
    /// Each device's stated features cross as Alice holds them.
    #[tokio::test]
    async fn a_pending_checkpoint_crosses_with_its_features_and_who_has_not_stated_them() {
        let alice = engine(1).await;
        let dave = engine(4).await;
        let space = alice.create_space().await.unwrap();
        alice.propose_checkpoint(space).await.unwrap();
        let _ = alice.acknowledge_checkpoint(space).await;
        let first = CheckpointStatus::from(alice.checkpoint_status(&space).await.unwrap());
        assert!(first.in_effect.is_some(), "{first:?}");
        assert!(first.pending.is_empty(), "{first:?}");

        alice
            .grant_administrator(
                space,
                dave.public_keys().clone(),
                7,
                frasil::HistoryMode::WithHistory,
                frasil::Via::Code,
            )
            .await
            .unwrap();
        carry!(alice, dave, space);
        dave.enrol(&space).await.unwrap();
        carry!(dave, alice, space);
        let doc = alice.new_document().unwrap();
        alice
            .edit_document(space, &doc, |d| {
                d.get_text("body").insert(0, "Alice").unwrap();
            })
            .await
            .unwrap();
        let next = alice.propose_checkpoint(space).await.unwrap();

        let dave_id = frasil::MemberId::from_bytes(dave.device_id().0).to_string();
        let alice_id = frasil::MemberId::from_bytes(alice.device_id().0).to_string();
        let status = CheckpointStatus::from(alice.checkpoint_status(&space).await.unwrap());
        let [pending] = status.pending.as_slice() else {
            panic!("one checkpoint waits: {status:?}");
        };
        assert_eq!(
            pending.id,
            frasil::CheckpointId::from_bytes(next.0).to_string()
        );
        assert_eq!(pending.uses, vec![4]);
        assert_eq!(pending.waiting_for, vec![dave_id.clone()]);
        assert_eq!(pending.not_stated, vec![dave_id.clone()]);
        assert!(pending.slots_left_out.is_empty(), "{pending:?}");

        let features: Vec<DeviceFeatures> = alice
            .device_features(&space)
            .await
            .unwrap()
            .into_iter()
            .map(Into::into)
            .collect();
        let of = |id: &str| {
            features
                .iter()
                .find(|features| features.device == id)
                .unwrap_or_else(|| panic!("{id} is listed: {features:?}"))
        };
        assert_eq!(of(&alice_id).level, "administer");
        assert!(
            of(&alice_id)
                .stated
                .as_ref()
                .is_some_and(|stated| stated.contains(&4)),
            "{features:?}"
        );
        assert_eq!(of(&dave_id).level, "administer");
        assert_eq!(of(&dave_id).stated, None);
        assert!(features.iter().all(|features| features.missing.is_empty()));
    }

    /// An administrator's need of a feature no build has crosses as
    /// `soon`, with the feature and who asked, and each device listed
    /// crosses with what it lacks of it: all of it for one that states
    /// nothing.
    #[tokio::test]
    async fn an_announced_need_crosses_in_the_update_state_and_each_devices_features() {
        let alice = engine(5).await;
        let bob = engine(6).await;
        let space = alice.create_space().await.unwrap();
        alice
            .grant_device(
                space,
                bob.public_keys().clone(),
                frasil::Level::Write,
                frasil::HistoryMode::WithHistory,
                frasil::Via::Code,
            )
            .await
            .unwrap();
        // {1: [], 2: [65535]}: Alice states no features and that the space
        // is going to need feature 65,535, the number kept for tests.
        let statement = vec![0xa2, 0x01, 0x80, 0x02, 0x81, 0x19, 0xff, 0xff];
        alice
            .write_system(space, "frasil:features", statement)
            .await
            .unwrap();
        carry!(alice, bob, space);

        let state = UpdateState::from(bob.update_state(&space).await.unwrap());
        let alice_id = frasil::MemberId::from_bytes(alice.device_id().0).to_string();
        let bob_id = frasil::MemberId::from_bytes(bob.device_id().0).to_string();
        assert_eq!(
            state,
            UpdateState {
                need: "soon".into(),
                missing: vec![65_535],
                asked_by: vec![alice_id.clone()],
            }
        );
        let features: Vec<DeviceFeatures> = bob
            .device_features(&space)
            .await
            .unwrap()
            .into_iter()
            .map(Into::into)
            .collect();
        let of = |id: &str| {
            features
                .iter()
                .find(|features| features.device == id)
                .unwrap_or_else(|| panic!("{id} is listed: {features:?}"))
                .clone()
        };
        assert_eq!(
            of(&alice_id),
            DeviceFeatures {
                device: alice_id.clone(),
                level: "administer".into(),
                stated: Some(Vec::new()),
                missing: vec![65_535],
            }
        );
        assert_eq!(
            of(&bob_id),
            DeviceFeatures {
                device: bob_id.clone(),
                level: "write".into(),
                stated: None,
                missing: vec![65_535],
            }
        );
    }

    /// A threshold of 0 counts as 1, and the flags cross as they are.
    #[test]
    fn a_manual_policy_crosses_back() {
        let manual = CheckpointPolicy {
            propose: false,
            forget: true,
            roster_events: 0,
            frame_bytes: 0,
        };
        let policy = frasil::CheckpointPolicy::from(manual);
        assert_eq!(policy, frasil::CheckpointPolicy::MANUAL.proposing_at(1, 1),);
        assert_eq!(
            CheckpointPolicy::from(policy),
            CheckpointPolicy {
                roster_events: 1,
                frame_bytes: 1,
                ..manual
            }
        );
    }
}
