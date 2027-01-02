//! Member connections over the iroh binding (transport.md, sections 3.2 to
//! 3.9 and 3.16).
//!
//! [`run_member`] drives one side of one `frasil/p1/member` connection
//! until it closes:
//!
//! 1. **The handshake**, by `frasil-transport`'s [`MemberSession`] on the
//!    control stream: the dialer offers the states it holds of a space,
//!    the responder matches them against its candidates, both bind their
//!    Ed25519 keys and keys commitments with `Identify`, which give each
//!    side's device ID, and each runs the roster check on that device ID
//!    against its own current view, which admits, detaches or starts probation.
//!    Further spaces attach on the same connection: once the other device
//!    has identified itself, each side offers every other space it holds
//!    that the other device reaches in its own view, and again as its
//!    spaces and their rosters change (transport.md, "Further attaches").
//! 2. **Sync** on each attach's sync stream, opened by the attach's
//!    initiator: [`SyncSession`] behind the device, every message a
//!    `Sync` frame scoped by the attach. A side serves nothing before it
//!    admits the other, and only catch-up during probation.
//! 3. **Live delivery and the re-check**: every event the device places
//!    in an attached space goes to the other side, space events first, and
//!    every change of the device's view runs the roster check again, which
//!    detaches a device that is out.
//! 4. **Objects**: once a side admits the other for a space, it announces
//!    the objects it holds whole in `ObjectHave`, and the other asks for
//!    those it lacks; answers travel on object streams, one per transfer
//!    (units.md, "Sync", objects). Each object that becomes whole at the
//!    device afterwards is announced too, gathered with the others that do
//!    within a tick; a connection that falls behind on them announces
//!    every object again, at most once per `reannounce_interval`. A side
//!    asked for an object it does not hold whole answers `ObjectMissing`
//!    (units.md, "Sync", sources between members).
//! 5. **Welcomes**: a welcome waiting for the other device, such as one for
//!    a space that grants its person, goes over as an item of its device
//!    mailbox; the other side follows the space, attaches it on the same
//!    connection, and keeps it only once the checks a welcome collected
//!    from a mailbox gets pass, at most 8 of one connection at a time
//!    (admission.md, 3.10 Welcomes, "Taking a welcome"; transport.md,
//!    "Mailboxes").
//! 6. **Member addresses**: once both sides admitted each other for a
//!    space, each tells the other where the space's other members are, in
//!    `Addresses`, and dials the members the other lists (transport.md,
//!    "The iroh binding", member addresses).
//! 7. **Next endpoints**, with `ext-next-endpoints`: on the same attaches,
//!    each side tells the other the member endpoint key it takes at its
//!    next rotation, in `NextEndpoint`, and keeps the one the other sends
//!    (ext-next-endpoints.md, "Announcing" and "Receiving").

use crate::device::{Engine, Notice};
use crate::error::{Error, Result};
use crate::outbox::Acknowledger;
use crate::sync::SyncSession;
use frasil_admission::welcome::Welcome;
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_iroh::{Connection, FrameReceiver, FrameSender, Role, Stream};
use frasil_keys::RotationSet;
use frasil_transport::addresses::{Addresses, Known, Outcome, Receiver, judge};
use frasil_transport::frame::{ConnectionKind, Message, MessageType};
use frasil_transport::mailbox::{self, Kind as MailboxKind, MailboxPut};
use frasil_transport::member::OFFER_TAGS;
use frasil_transport::messages::{Scope, Sync};
use frasil_transport::roster::{Probation, SELF_REMOVED, Serving, Standing, Verdict, check};
use frasil_transport::session::{Event, MemberSession};
use frasil_transport::ticket::Ticket;
use frasil_transport::{Closed, Code};
use frasil_units::messages::Message as UnitMessage;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc};

/// What a session's attach holds: the space and the proof state.
type Attached = (EventId, RotationSet);

/// Something one of the connection's readers received.
enum Incoming {
    /// A message of the control stream, or its end.
    Control(std::result::Result<Option<Message>, frasil_iroh::Error>),
    /// A stream the other side opened.
    Stream(std::result::Result<Stream, frasil_iroh::Error>),
    /// A message of an attach's sync stream, or its end.
    Sync(
        u32,
        std::result::Result<Option<Message>, frasil_iroh::Error>,
    ),
    /// An `Ephemeral` message, from a datagram or an ephemeral stream.
    #[cfg_attr(not(feature = "ephemeral"), allow(dead_code))]
    Ephemeral(Message),
    /// A welcome taken over the connection was settled, by the task that
    /// checked it: its space's turn on the connection is over.
    Checked(EventId),
}

/// The most welcomes of one connection being checked at once, each from
/// following its space to keeping or forgetting it (admission.md, 3.10
/// Welcomes, "Taking a welcome").
const CHECKING: usize = 8;
/// The most welcomes of one connection waiting their turn: the most a
/// signer keeps waiting. A connection takes no more of them than it has
/// attach numbers left ([`frasil_transport::member::MAX_ATTACHES`]).
const WAITING: usize = 4_096;
/// The most bytes of sealed welcomes waiting on one connection.
const WAITING_BYTES: usize = 16 * 1024 * 1024;

/// The most device mailbox items other than welcomes a device takes over
/// one member connection in any minute, counted from the first, and hands
/// over in any [`SEND_SPAN`] (transport.md, "Over a member connection").
const ITEM_PUTS: u32 = 64;

/// The span a device takes at most [`ITEM_PUTS`] item puts in.
const TAKE_SPAN: Duration = Duration::from_secs(60);

/// The span a device hands over at most [`ITEM_PUTS`] items in, ending at
/// any instant: the minute the other side counts, and 10 seconds for the
/// items to arrive, so that none it hands over is dropped.
const SEND_SPAN: Duration = Duration::from_secs(70);

/// A span of a connection's item puts, and how many went in it: the
/// minute a device counts the items the other side hands over in.
#[derive(Debug)]
struct PutWindow {
    /// How long a span lasts.
    span: Duration,
    /// When the current span began: at the first put after the last span
    /// ended.
    since: Option<Instant>,
    /// The puts in it.
    taken: u32,
}

impl PutWindow {
    /// A window of `span`, with no put yet.
    fn new(span: Duration) -> Self {
        Self {
            span,
            since: None,
            taken: 0,
        }
    }

    /// Whether the current span still runs at `now`.
    fn runs(&self, now: Instant) -> bool {
        self.since
            .is_some_and(|since| now.duration_since(since) < self.span)
    }

    /// Whether a put at `now` fits: at most [`ITEM_PUTS`] in a span.
    fn admit(&mut self, now: Instant) -> bool {
        if !self.runs(now) {
            self.since = Some(now);
            self.taken = 0;
        }
        if self.taken >= ITEM_PUTS {
            return false;
        }
        self.taken += 1;
        true
    }
}

/// The items a device handed over on one connection in the last
/// [`SEND_SPAN`]: an item goes only while fewer than [`ITEM_PUTS`] went in
/// the [`SEND_SPAN`] before it, so that any [`SEND_SPAN`] holds at most
/// [`ITEM_PUTS`] (transport.md, "Over a member connection"). Every minute
/// the other side counts in, from wherever it starts, takes only items
/// handed over in the [`SEND_SPAN`] that ends with it, since each arrives
/// within 10 seconds.
#[derive(Debug, Default)]
struct SendWindow {
    /// When each item of the last [`SEND_SPAN`] went, oldest first: at most
    /// [`ITEM_PUTS`].
    sent: std::collections::VecDeque<Instant>,
}

impl SendWindow {
    /// Forgets the items that went [`SEND_SPAN`] or more before `now`.
    fn expire(&mut self, now: Instant) {
        while self
            .sent
            .front()
            .is_some_and(|sent| now.saturating_duration_since(*sent) >= SEND_SPAN)
        {
            self.sent.pop_front();
        }
    }

    /// How many items may go at `now`.
    fn room(&mut self, now: Instant) -> usize {
        self.expire(now);
        ITEM_PUTS as usize - self.sent.len()
    }

    /// Whether an item may go at `now`, counting it if so.
    fn admit(&mut self, now: Instant) -> bool {
        if self.room(now) == 0 {
            return false;
        }
        self.sent.push_back(now);
        true
    }
}

/// The welcomes taken over one connection: those being checked, by space,
/// and those waiting their turn, in the order they arrived, with the size
/// each arrived at (admission.md, 3.10 Welcomes, "Taking a welcome").
#[derive(Debug, Default)]
struct Welcomes {
    /// The spaces of the welcomes being checked.
    checking: BTreeSet<EventId>,
    /// The welcomes waiting their turn, with their sealed sizes.
    waiting: std::collections::VecDeque<(Welcome, usize)>,
    /// The spaces of the welcomes waiting or being checked.
    spaces: BTreeSet<EventId>,
    /// The sealed bytes of the welcomes waiting.
    bytes: usize,
}

impl Welcomes {
    /// Puts a welcome, `bytes` long sealed, at the end of the line. `false`
    /// when it is dropped: past either bound of the line, or of a space
    /// whose welcome waits or is being checked.
    fn put(&mut self, welcome: Welcome, bytes: usize) -> bool {
        let space = EventId(welcome.space);
        if self.spaces.contains(&space)
            || self.waiting.len() >= WAITING
            || self.bytes.saturating_add(bytes) > WAITING_BYTES
        {
            return false;
        }
        self.spaces.insert(space);
        self.bytes += bytes;
        self.waiting.push_back((welcome, bytes));
        true
    }

    /// The next welcome to check, while fewer than [`CHECKING`] are.
    fn next(&mut self) -> Option<Welcome> {
        if self.checking.len() >= CHECKING {
            return None;
        }
        let (welcome, bytes) = self.waiting.pop_front()?;
        self.bytes -= bytes;
        self.checking.insert(EventId(welcome.space));
        Some(welcome)
    }

    /// The next welcome to check, as [`Self::next`], while the connection
    /// has an attach number left for its space beyond the `offering`
    /// spaces it has yet to offer, of the `attaches_left` it has: with none
    /// left, every welcome waiting is dropped, to come again on the next
    /// connection (admission.md, 3.10 Welcomes, "Taking a welcome").
    fn next_within(&mut self, attaches_left: usize, offering: usize) -> Option<Welcome> {
        if self.checking.len() >= CHECKING {
            return None;
        }
        if attaches_left <= offering {
            self.drop_waiting();
            return None;
        }
        self.next()
    }

    /// A welcome's check is over, or it was never begun.
    fn done(&mut self, space: &EventId) {
        self.checking.remove(space);
        self.spaces.remove(space);
    }

    /// Drops every welcome waiting its turn.
    fn drop_waiting(&mut self) {
        for (welcome, _) in std::mem::take(&mut self.waiting) {
            self.spaces.remove(&EventId(welcome.space));
        }
        self.bytes = 0;
    }
}

/// Waits for the checks of a welcome whose space the device follows to
/// pass or fail, polling as a welcome collected from a mailbox is, until
/// `welcome_check_deadline` passes on the device's timeline with nothing
/// more of the space arriving or `welcome_check_limit` since the check
/// began, then settles the welcome itself, whatever became of the
/// connection meanwhile, and tells the connection its turn is over
/// (admission.md, 3.10 Welcomes, "Taking a welcome"). A check that no
/// longer decides its space, as one a route of the device's own took up or
/// one of a device that closed, ends at once and settles nothing.
fn spawn_check(
    device: Engine,
    welcome: Welcome,
    taken: crate::received::Taken,
    incoming: mpsc::UnboundedSender<Incoming>,
) {
    tokio::spawn(async move {
        let mut waiting = device.begin_waiting(&taken.space).await;
        let result = loop {
            if !device.decides(&taken).await {
                break None;
            }
            match device.check_welcome(&welcome).await {
                Err(Error::Class("Pending" | "Sealed")) => {
                    if device.out_of_time(&mut waiting, &taken.space).await {
                        break Some(Err(Error::Timeout));
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                result => break Some(result),
            }
        };
        if let Some(result) = result {
            #[cfg(test)]
            hooks::add(
                &hooks::CHECKED,
                (
                    device.device_id(),
                    taken.space,
                    match &result {
                        Ok(()) => "ok",
                        Err(Error::Class(class)) => class,
                        Err(_) => "other",
                    },
                ),
            );
            let _ = device.settle_received(&welcome, &taken, result).await;
            #[cfg(test)]
            while hooks::has(&hooks::PAUSE_AFTER_SETTLE, &device.device_id()) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        device
            .welcome_counts()
            .checking
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        let _ = incoming.send(Incoming::Checked(taken.space));
    });
}

/// Frames this device sends on the ephemeral channel, with their spaces
/// and targets.
#[cfg(feature = "ephemeral")]
type Outgoing = broadcast::Receiver<crate::ephemeral::OutgoingFrame>;
#[cfg(not(feature = "ephemeral"))]
type Outgoing = ();
#[cfg(feature = "ephemeral")]
type OutgoingFrame = crate::ephemeral::OutgoingFrame;
#[cfg(not(feature = "ephemeral"))]
type OutgoingFrame = std::convert::Infallible;

async fn outgoing_next(outgoing: &mut Outgoing) -> OutgoingFrame {
    #[cfg(feature = "ephemeral")]
    loop {
        match outgoing.recv().await {
            Ok(frame) => return frame,
            Err(broadcast::error::RecvError::Lagged(_)) => {}
            Err(broadcast::error::RecvError::Closed) => std::future::pending::<()>().await,
        }
    }
    #[cfg(not(feature = "ephemeral"))]
    {
        let () = *outgoing;
        std::future::pending().await
    }
}

/// Reads `Ephemeral` messages from the connection's datagrams.
#[cfg(feature = "ephemeral")]
fn spawn_datagrams(connection: Arc<Connection>, incoming: mpsc::UnboundedSender<Incoming>) {
    tokio::spawn(async move {
        while let Ok(message) = connection.receive_datagram().await {
            if incoming.send(Incoming::Ephemeral(message)).is_err() {
                return;
            }
        }
    });
}

/// The channel starts on an attach both sides have sent `Admit` for: this
/// device's receiver nonce, and its live ephemeral slots for the other side
/// (ext-ephemeral.md, "Sending", "Freshness across restarts").
#[cfg(feature = "ephemeral")]
async fn start_ephemeral(device: &Engine, space: EventId) {
    let _ = device.start_receiving(space).await;
    let _ = device.republish_slots(space, true).await;
}

/// Reads an ephemeral stream's `Ephemeral` messages.
#[cfg(feature = "ephemeral")]
fn spawn_ephemeral(mut receiver: FrameReceiver, incoming: mpsc::UnboundedSender<Incoming>) {
    tokio::spawn(async move {
        while let Ok(Some(message)) = receiver.receive().await {
            if incoming.send(Incoming::Ephemeral(message)).is_err() {
                return;
            }
        }
    });
}

/// This side's view of the other device on one attach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Local {
    /// The roster check has not run.
    Pending,
    /// The other device is in probation since this instant.
    Probation(Probation),
    /// This side admitted the other.
    Admitted,
}

/// The most messages of a sync stream an attach keeps until this side's
/// roster check has run.
const EARLY_MESSAGES: usize = 16;
/// The most bytes those messages hold together: room for heads, a head
/// statement and what the device has, and not for a part of an object,
/// which a device that never identifies itself could otherwise have every
/// attach hold.
const EARLY_BYTES: usize = 64 * 1024;

/// The most an attach of a space whose welcome's checks passed, and that
/// the device holds for its application, goes on taking what the other side
/// offers before it ends: `welcome_check_deadline` (admission.md, 3.10
/// Welcomes, "A welcome held for the application").
const TAKE_OFFERED: Duration = crate::received::WELCOME_DEADLINE;

/// How long an attach of an unhosted space stays after this device removed
/// itself, for a member to hold the removal (ext-unhosted-spaces.md,
/// "Leaving"): as long as a leave waits for it.
const LEAVING_HOLD: std::time::Duration = std::time::Duration::from_secs(30);

/// How long a connection whose last attach this side detached for a
/// membership of an unhosted space that ended stays open for the other
/// side to close it, so that what this side sent before the `Detach`, the
/// removal or the `Ack` of it, reaches the other side; and how long a
/// device whose attach of an unhosted space the other side detached so
/// still takes what its sync stream carries (ext-unhosted-spaces.md,
/// "Leaving").
const LEAVING_LINGER: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a close with `done` takes at most: reading what the other end
/// still hands over on the control stream, and waiting for it to
/// acknowledge what this side sent there (transport.md, 3.16 The iroh
/// binding). An end that is there answers within a few round trips, and a
/// lost packet is sent again after QUIC's first probe timeout, about a
/// second on a path with no round trip measured yet (three times the 333 ms
/// initial estimate, RFC 9002): 3 seconds cover both on any path a member
/// connection serves, while an end that vanished, does not acknowledge,
/// never ends its side of the stream, or leaves no room to send on it keeps
/// the connection, its node entry and its driver no longer than that,
/// instead of until the idle timeout or for ever. Only an item being taken
/// when the time runs out is taken to its end ([`Driver::read_left`]).
pub(crate) const CLOSE_WAIT: Duration = Duration::from_secs(3);

/// How reading the other side's control stream at a close with `done`
/// ended ([`Driver::read_left`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Left {
    /// The other side ended its side of the stream.
    Ended,
    /// The other side detached an attach: it closes too.
    Closing,
    /// The connection was lost, or a send on it failed.
    Lost,
    /// A check of what the other side sent failed, and closed the
    /// connection with its code.
    Failed,
    /// The close's time ran out.
    Late,
    /// An offer of the other side's, read on the way, attached a space:
    /// the connection carries an attach again, and does not close.
    Resumed,
}

/// One attach of the connection.
struct Attach {
    space: EventId,
    sync: SyncSession,
    sender: Option<FrameSender>,
    queued: Vec<Vec<u8>>,
    /// What the sync stream carried before this side's roster check ran,
    /// taken once it has. The control stream and the sync stream are read
    /// apart, so the other side's first messages can come before its
    /// `Identify` is read.
    early: Vec<Message>,
    local: Local,
    started: bool,
    offers: usize,
    /// When this side last sent its head statement, and its heads then.
    stated: Option<(Instant, Vec<EventId>)>,
    /// The other side sent `Admit` for the attach.
    remote_admitted: bool,
    /// What this side last listed in `Addresses` on the attach.
    shared: Shared,
    /// The next key this side last announced on the attach.
    #[cfg(feature = "ext-next-endpoints")]
    announced: Option<[u8; 32]>,
    /// When this device learned that it removed itself from the space, an
    /// unhosted one, while the removal was not yet durable, or when the
    /// other side detached it from an unhosted space for a membership that
    /// ended: the attach stays for a member to hold the removal, or for
    /// this device to learn of it (ext-unhosted-spaces.md, "Leaving").
    leaving: Option<Instant>,
    /// The other side detached while this device was leaving, or detached
    /// it for a membership of an unhosted space that ended: the attach
    /// takes only what may still come on its sync stream, which the other
    /// side sent before it detached, the `Ack` of the removal or the
    /// removal itself.
    remote_detached: bool,
    /// When this side began to serve, as in probation, a device whose
    /// membership of the space, an unhosted one, ended, on an attach it
    /// offered after: for [`LEAVING_LINGER`], so that the device receives
    /// the removal it lacks before it is detached (ext-unhosted-spaces.md,
    /// "Leaving").
    telling: Option<Instant>,
    /// When this side began to hold in probation, rather than detach, a
    /// device that removed itself from the space, an unhosted one, whose
    /// removal this device holds, so that the `Ack` this side owes it goes
    /// on the attach: for [`LEAVING_LINGER`] at most
    /// (ext-unhosted-spaces.md, 3.6 Leaving).
    acking: Option<Instant>,
    /// The attach as a source of its space, while both sides admitted it
    /// and the other side has not detached ([`Driver::note_source`]).
    source: Option<crate::sync_state::Source>,
}

/// What a side last listed in `Addresses` on an attach.
#[derive(Default)]
struct Shared {
    /// The links' version the list was last made at.
    version: Option<u64>,
    /// When the last `Addresses` went.
    at: Option<Instant>,
    /// What it listed.
    sent: Vec<(DeviceId, Ticket)>,
}

/// A sync session for an attach: no `Ack` goes on it until both sides
/// have sent `Admit` (transport.md, 3.9 "Sync, head statements, list
/// events and adapter sync"), which [`Driver::note_gates`] notes.
pub(crate) fn member_sync(space: EventId) -> SyncSession {
    let mut sync = SyncSession::new(space);
    sync.set_admitted_each_other(false);
    sync
}

impl Attach {
    fn new(space: EventId, offers: usize) -> Self {
        Self {
            space,
            sync: member_sync(space),
            sender: None,
            queued: Vec::new(),
            early: Vec::new(),
            local: Local::Pending,
            started: false,
            offers,
            stated: None,
            remote_admitted: false,
            shared: Shared::default(),
            #[cfg(feature = "ext-next-endpoints")]
            announced: None,
            leaving: None,
            remote_detached: false,
            telling: None,
            acking: None,
            source: None,
        }
    }
}

/// A units.md message as a `Sync` message of an attach's sync stream.
fn sync_frame(attach: u32, message: &frasil_units::messages::SyncMessage) -> Vec<u8> {
    Sync {
        scope: Scope::Attach(attach.into()),
        message: message.encode(),
    }
    .encode()
}

/// One side of one member connection.
struct Driver {
    device: Engine,
    connection: Arc<Connection>,
    /// When this side last detached another device whose membership of an
    /// unhosted space ended, on the roster check; never set when this
    /// device detaches itself on its own removal. A close the session
    /// asks for within [`LEAVING_LINGER`] of it waits for the other side
    /// to close the connection, until that much time has passed, so that
    /// what this side sent just before, the removal or the `Ack` of it,
    /// reaches it (ext-unhosted-spaces.md, "Leaving").
    linger: Option<Instant>,
    /// The close the session asked for while an attach the other side
    /// detached still waits for what its sync stream may carry, or while
    /// this side lingers: made once neither holds, unless the connection
    /// carries an attach made meanwhile.
    close_after: Option<Code>,
    /// This side closed the connection for a failure of the other side's,
    /// or a reader of it did: nothing more the other side sent is taken
    /// ([`Self::take_items_left`], [`Self::read_left`]).
    faulted: bool,
    /// The attaches whose work found that the device no longer follows
    /// their space, as one the application forgot while the attach
    /// started: each ends with `done` once the step under way is over
    /// ([`Self::end_failed`]), and the connection carries its other
    /// attaches on ([`Self::unfollowed`]).
    failed: BTreeSet<u32>,
    /// The close the session asked for came from the other side's
    /// `Detach` of the connection's last attach: the other side closes
    /// too, and hands nothing more over ([`Self::close_done`]).
    closed_by_other: bool,
    /// This side's own `Detach` of the connection's last attach asked for
    /// the close, which waited, and meanwhile this side read the other
    /// side's `Detach` of that attach, which crossed its own: the other
    /// side closes too, and all it handed over before has been read, so
    /// the close does not wait for a `Detach` of the other side's
    /// ([`Self::close_done`]).
    crossed: bool,
    /// This side closes the connection with `done`, or closed it
    /// ([`Self::close_done`]): its traffic is over, though the call that
    /// closed it went on.
    closed: bool,
    /// While this side closes the connection with `done`, the instant by
    /// which the close ends: each send on the connection ends by then too.
    close_deadline: Option<tokio::time::Instant>,
    /// Set while this side closes the connection with `done`: the node
    /// sends no further space to attach on it, and dials afresh instead.
    closing: Arc<AtomicBool>,
    /// Set once this side admitted the other for an attach: the node dials
    /// the other side again when such a connection ends (transport.md,
    /// "Reconnecting").
    served: Arc<AtomicBool>,
    session: MemberSession<Attached>,
    control: FrameSender,
    attaches: BTreeMap<u32, Attach>,
    /// Spaces this side still means to attach, after attach 0.
    to_offer: Vec<EventId>,
    /// The spaces the other side refused or detached on this connection:
    /// this side does not offer them again of its own accord. The other
    /// side offers one once its own view admits it.
    declined: BTreeSet<EventId>,
    /// The device's spaces or their rosters may have changed since this
    /// side last looked for spaces it shares with the other device.
    shared_due: bool,
    /// The space attach 0 led with, once the other side refused every
    /// offer of it with `no_common_state`: it holds none of the states
    /// offered of that space, and the dial goes again without it (transport.md,
    /// "Reconnecting").
    refused_lead: Option<EventId>,
    incoming: mpsc::UnboundedSender<Incoming>,
    /// What the readers received, in order.
    inbox: mpsc::UnboundedReceiver<Incoming>,
    opened: Instant,
    started: Instant,
    /// The welcomes this connection handed over, by space and the event
    /// each waits on: a new grant's welcome for the same space is handed
    /// over too.
    handed: BTreeSet<(EventId, EventId)>,
    /// The leave requests this connection handed over, by space and
    /// request ID (admission.md, 3.17 Leave requests, "How the leaver
    /// sends").
    leaves_handed: BTreeSet<(EventId, [u8; 16])>,
    /// The device mailbox items other than welcomes the other side handed
    /// over in the current minute (transport.md, "Over a member
    /// connection").
    item_puts: PutWindow,
    /// The device mailbox items other than welcomes this side handed over
    /// in the last [`SEND_SPAN`].
    items_sent: SendWindow,
    /// The welcomes the other side handed over, being checked or waiting
    /// their turn.
    welcomes: Welcomes,
    /// Spaces whose welcome this connection handed over that the device
    /// now holds for its application, each with the instant past which its
    /// attach ends: until then, or until the device holds every head the
    /// other side last sent on it, the attach takes what the other side
    /// offers, as while the check ran, and then ends ([`TAKE_OFFERED`]).
    draining: BTreeMap<EventId, Instant>,
    /// The admitted attaches the device's links count, with their spaces.
    counted: BTreeMap<u32, (EventId, Option<DeviceId>)>,
    /// The admitted attaches whose member the links count as reached, with
    /// their tokens.
    reached: BTreeMap<u32, u64>,
    /// When every object held whole is announced again, after the
    /// connection missed some that became whole.
    reannounce: Reannounce,
    /// The device's number for this connection, which names what it
    /// delivered on the ephemeral channel (ext-ephemeral.md, "Relaying").
    #[cfg(feature = "ephemeral")]
    ephemeral_connection: u64,
    /// Roster checks held back by [`hooks::CHECK_AFTER_HEADS`], with the
    /// device each is of.
    #[cfg(test)]
    deferred_checks: Vec<(u32, DeviceId)>,
    /// Messages held back by [`hooks::AFTER_SETTLE`], by space.
    #[cfg(test)]
    after_settle: Vec<(EventId, u32, frasil_units::messages::SyncMessage)>,
    /// `Events` held back by [`hooks::EVENTS_AFTER_DETACH`], by attach.
    #[cfg(test)]
    held_events: Vec<(u32, Message)>,
    /// A `Detach` held back by [`hooks::DETACH_AFTER_REMOVAL`].
    #[cfg(test)]
    held_detach: Option<Message>,
    /// `Admit`s held back by [`hooks::ADMIT_AFTER_HEADS`], by attach.
    #[cfg(test)]
    held_admits: Vec<(u32, Message)>,
    /// `Admit`s held back by [`hooks::ADMIT_AFTER_REMOVAL`], by attach.
    #[cfg(test)]
    removal_admits: Vec<(u32, Message)>,
}

/// Hooks a test sets on a device's member connections, to fix the order
/// in which what the other side sends is taken. Each names devices by ID,
/// so that tests running at once do not meet.
#[cfg(test)]
pub(crate) mod hooks {
    use frasil_crypto::device::DeviceId;
    use frasil_events::EventId;
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    /// Devices whose roster check of the other side of an attach waits
    /// until the attach's sync stream carried `Heads`, so that they take
    /// those `Heads` as messages that came before the check.
    pub(crate) static CHECK_AFTER_HEADS: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Pairs of a device and another whose `Events` it drops on member
    /// connections, those it takes on an attach the other side detached
    /// among them, so that what it holds of the other's comes by another
    /// route.
    pub(crate) static DROP_EVENTS: Mutex<BTreeSet<(DeviceId, DeviceId)>> =
        Mutex::new(BTreeSet::new());

    /// Pairs of a device and another, admitted each by the other, to which
    /// it looked for an `Ack` due, as `Heads` arrived or later, and sent
    /// none.
    pub(crate) static HELD_BACK: Mutex<BTreeSet<(DeviceId, DeviceId)>> =
        Mutex::new(BTreeSet::new());

    /// The `Ack`s a device took on a member connection: by whom, and of
    /// which heads.
    pub(crate) static ACKS_TAKEN: Mutex<BTreeSet<(DeviceId, DeviceId, Vec<EventId>)>> =
        Mutex::new(BTreeSet::new());

    /// The welcomes a device checked over member connections: of which
    /// space, and the class its check ended with, `ok` when it passed.
    pub(crate) static CHECKED: Mutex<BTreeSet<(DeviceId, EventId, &'static str)>> =
        Mutex::new(BTreeSet::new());

    /// The welcomes devices handed over nearby or on a direct connection,
    /// in the order sent: by the approver, of which space, whether it
    /// carries key 10, and whether it names a peer.
    pub(crate) static WELCOMED: Mutex<Vec<(DeviceId, EventId, bool, bool)>> =
        Mutex::new(Vec::new());

    /// Notes a welcome handed over in [`WELCOMED`].
    pub(crate) fn welcomed(welcome: &frasil_admission::welcome::Welcome) {
        WELCOMED.lock().unwrap_or_else(|e| e.into_inner()).push((
            welcome.approver,
            EventId(welcome.space),
            welcome.unhosted,
            !welcome.peers.is_empty(),
        ));
    }

    /// Devices that sign in a space this build holds as needing a later
    /// version, and hand a new device of their person such a space, as a
    /// build that implements that version signs and hands it: the approver
    /// of a test of a build that lacks an extension.
    pub(crate) static SIGNS_LATER: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices that, once they signed the `add` of a person's new device
    /// over a direct connection, send the Result only after the connection
    /// closed, as an approver does whose deliveries take longer to sign
    /// than the new device waits after its Cancel: the send finds the
    /// connection closed, with the Cancel read.
    pub(crate) static RESULT_AFTER_CLOSE: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose welcome checks over member connections wait, once
    /// they settled their space, for the device to leave this set before
    /// the connection hears that the check is over.
    pub(crate) static PAUSE_AFTER_SETTLE: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose side of a member connection, once the other side's
    /// `Identify` has verified, hands its items over only after the
    /// connection closed, as on one the other side closes at once: the
    /// hand-over finds it closed.
    pub(crate) static HAND_OVER_AFTER_CLOSE: Mutex<BTreeSet<DeviceId>> =
        Mutex::new(BTreeSet::new());

    /// Devices that, once they signed a space's grant over a nearby
    /// connection, send the Result only after the connection closed, as a
    /// host does whose newcomer's snapshot takes longer to make than the
    /// newcomer waits after its Cancel: the send would find the connection
    /// closed, with the Cancel read.
    pub(crate) static GRANT_RESULT_AFTER_CLOSE: Mutex<BTreeSet<DeviceId>> =
        Mutex::new(BTreeSet::new());

    /// Devices that close a member connection, where they would close it
    /// with `done`, with `malformed` instead, as for a failure of the other
    /// side's.
    pub(crate) static CLOSE_FAILED: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose side of a member connection, once it sent its own
    /// `Identify`, sends nothing more until the connection closed, and then
    /// sends it again: the send finds the connection closed with the other
    /// side's `Identify` still unread.
    pub(crate) static SEND_AFTER_CLOSE: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices that, where they would close a member connection with
    /// `done`, neither read nor end anything more and wait for the other
    /// side to close it: an other end that never ends its side of the
    /// control stream.
    pub(crate) static NEVER_END: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose side of a member connection, once the other side's
    /// `Identify` has verified, sends an `Admit` of an attach that does not
    /// exist before it hands its items over: the other side's check of it
    /// fails, and the connection closes with `malformed`.
    pub(crate) static MALFORMED_BEFORE_ITEMS: Mutex<BTreeSet<DeviceId>> =
        Mutex::new(BTreeSet::new());

    /// Devices that, as they start to close a member connection with
    /// `done`, find a check of what the other side sent failed, as a
    /// reader of it would: the connection closes with `malformed`, a moment
    /// after, so that what the other side sent just before has arrived.
    pub(crate) static FAILED_AT_CLOSE: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose side of a member connection, as it starts to close
    /// with `done`, counts as many items other than welcomes sent on it as
    /// the span allows: no answer goes back during the close.
    pub(crate) static FULL_SEND_WINDOW: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices that, where they detached the last attach of a member
    /// connection, wait for the connection to be closed before they read
    /// what the other side sent: they read it as left on a closed
    /// connection.
    pub(crate) static READ_AFTER_CLOSE: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose side of a live member connection, once the other
    /// side's `Identify` has verified, waits for the connection to be
    /// closed before it takes anything more: it reads what the other side
    /// handed over as left on a closed connection.
    pub(crate) static TAKE_AFTER_CLOSE: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose side of a member connection, once the other side's
    /// `Identify` has verified, hands its items over, ends its side of the
    /// control stream once the other side's transport took them, and a
    /// moment later closes the connection with `done`.
    pub(crate) static DONE_AFTER_ITEMS: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// As [`DONE_AFTER_ITEMS`], with `malformed` for `done`.
    pub(crate) static FAILED_AFTER_ITEMS: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose side of a member connection, once the other side's
    /// `Identify` has verified, detaches every attach it proved before it
    /// hands its items over, and then closes: what it hands over follows
    /// its `Detach` of the last attach.
    pub(crate) static ITEMS_AFTER_DETACH: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose side of a member connection, where the other side's
    /// `Detach` detached the last attach, opens a stream as its close
    /// begins and sends on it twice, a while apart.
    pub(crate) static STREAM_AT_CLOSE: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices that, where they detached the last attach of a member
    /// connection, begin to read what the other side sent only once the
    /// close's time has run out, with all of it already received.
    pub(crate) static READ_LATE: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose sends on the control stream of a member connection
    /// they close with `done` never end, as when the other end leaves no
    /// room on the stream.
    pub(crate) static SEND_STALLS: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Pairs of a device and another whose `Events` it takes on a member
    /// connection only once it read the other's `Detach` of the attach, as
    /// when they arrive just after it.
    pub(crate) static EVENTS_AFTER_DETACH: Mutex<BTreeSet<(DeviceId, DeviceId)>> =
        Mutex::new(BTreeSet::new());

    /// Devices that read the other side's `Detach` on a member connection
    /// only once they hold their own removal from each space it carries, as
    /// when it arrives just after the removal reached them on the attach's
    /// sync stream, or once they no longer carry the space; a `Detach` held
    /// back is read again when the device next places events, and when it
    /// begins to close the connection.
    pub(crate) static DETACH_AFTER_REMOVAL: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose close of a member connection with `done` began after
    /// they read the other side's `Detach` of the last attach, which
    /// crossed their own.
    pub(crate) static CLOSED_CROSSED: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// The other side's `Detach`es a device read on member connections: of
    /// which space, and with which code.
    pub(crate) static DETACHED: Mutex<BTreeSet<(DeviceId, EventId, frasil_transport::Code)>> =
        Mutex::new(BTreeSet::new());

    /// Devices that read the other side's `Admit` of an attach only once
    /// an `Ack` waits on the attach for it, as after they took the other
    /// side's `Heads`: as when it arrives just after them.
    pub(crate) static ADMIT_AFTER_HEADS: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Triples of a device, a space and a step of an attach at which the
    /// device forgets the space once, just after it looked whether it
    /// follows it, as when the application forgets it at that moment:
    /// `check` as its roster check of the other side begins, `verdict` as
    /// its roster check's outcome starts the attach, `sync` as it takes a
    /// message of the attach's sync stream after its roster check ran,
    /// `statement` as it takes a head statement there, `admit` as it takes
    /// the other side's `Admit`, `told` as it sends the space events a
    /// notice placed in an unhosted space before its re-check, `offer` as
    /// it sends what a notice placed after its re-check, `last_ack` as it
    /// takes what the sync stream of an attach the other side detached
    /// still carries, and `resync` as it offers the attach everything
    /// after its notices lagged.
    pub(crate) static FORGET_AT: Mutex<BTreeSet<(DeviceId, EventId, &'static str)>> =
        Mutex::new(BTreeSet::new());

    /// Devices that, where [`FORGET_AT`] has them forget a space, drop it
    /// for their own erasure instead, keeping its residue.
    pub(crate) static ERASES: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose work on an attach of a space they no longer follow
    /// fails as a store failure would, rather than finding the space
    /// unknown.
    pub(crate) static FAILS_OTHERWISE: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose member connections take each notice as if the
    /// notice stream lagged: each attach is offered everything again.
    pub(crate) static NOTICES_LAG: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices whose member connections take, just before a notice that
    /// places events of an unhosted space that end the other side's
    /// membership or the device's own, a notice of that space that places
    /// nothing, as one queued before the removal and taken after it: its
    /// re-check finds the membership ended before the removal's own notice
    /// is taken.
    pub(crate) static NOTICE_BEFORE_REMOVAL: Mutex<BTreeSet<DeviceId>> =
        Mutex::new(BTreeSet::new());

    /// Devices whose sends on a sync stream that must end by a deadline
    /// never end, as toward a device that stopped reading the stream.
    pub(crate) static SYNC_SEND_STALLS: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices that leave unread what the other side sends on an attach's
    /// sync stream once they hold the other side's removal from its space,
    /// so that nothing they send there answers it.
    pub(crate) static SYNC_AFTER_REMOVAL: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices that read the other side's `Admit` of an attach only once
    /// they hold the other side's removal from its space and took the
    /// notice that placed it, as when it arrives just after the removal.
    pub(crate) static ADMIT_AFTER_REMOVAL: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// When each device began each close of a member connection with
    /// `done`, in order.
    pub(crate) static CLOSES: Mutex<Vec<(DeviceId, std::time::Instant)>> = Mutex::new(Vec::new());

    /// When `device` last began to close a member connection with `done`.
    pub(crate) fn closed_at(device: &DeviceId) -> Option<std::time::Instant> {
        CLOSES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .rev()
            .find(|(of, _)| of == device)
            .map(|(_, at)| *at)
    }

    /// For each device of [`STREAM_AT_CLOSE`], whether both sends went.
    pub(crate) static STREAM_AT_CLOSE_SENT: Mutex<BTreeSet<(DeviceId, bool)>> =
        Mutex::new(BTreeSet::new());

    /// Devices that close a member connection with `done` just before they
    /// send back the answer to a leave request handed over it: the send
    /// fails.
    pub(crate) static CLOSE_BEFORE_ANSWER: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// The `Ack`s a device sent on member connections: by whom, in which
    /// space.
    pub(crate) static ACKS_SENT: Mutex<BTreeSet<(DeviceId, EventId)>> = Mutex::new(BTreeSet::new());

    /// Pairs of a device and an event it takes on member connections only
    /// once the check of the welcome of the event's space settled, as if it
    /// arrived just after.
    pub(crate) static AFTER_SETTLE: Mutex<BTreeSet<(DeviceId, EventId)>> =
        Mutex::new(BTreeSet::new());

    /// The outer frames a device wrote on member connections: by whom, to
    /// which device, and the frame.
    pub(crate) static EPHEMERAL_SENT: Mutex<Vec<(DeviceId, DeviceId, Vec<u8>)>> =
        Mutex::new(Vec::new());

    /// Notes an outer frame written in [`EPHEMERAL_SENT`].
    #[cfg_attr(not(feature = "ephemeral"), allow(dead_code))]
    pub(crate) fn ephemeral_sent(by: DeviceId, to: DeviceId, frame: &[u8]) {
        EPHEMERAL_SENT
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((by, to, frame.to_vec()));
    }

    pub(crate) fn has<T: Ord>(set: &Mutex<BTreeSet<T>>, item: &T) -> bool {
        set.lock().unwrap_or_else(|e| e.into_inner()).contains(item)
    }

    pub(crate) fn add<T: Ord>(set: &Mutex<BTreeSet<T>>, item: T) {
        set.lock().unwrap_or_else(|e| e.into_inner()).insert(item);
    }

    /// Whether `item` was in the set, which no longer holds it.
    pub(crate) fn take<T: Ord>(set: &Mutex<BTreeSet<T>>, item: &T) -> bool {
        set.lock().unwrap_or_else(|e| e.into_inner()).remove(item)
    }

    /// Devices whose member connection is cut at its next tick, once for
    /// each time the device is added: closed with `timeout`, as a path
    /// that stopped carrying data ends it.
    pub(crate) static CUT: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());
}

/// `reannounce_interval`: how often at most a connection announces again
/// every object the device holds whole, after it missed some that became
/// whole (units.md, "Sync", sources between members).
fn reannounce_interval() -> Duration {
    Duration::from_secs(
        frasil_base::time::Timer::ReannounceInterval
            .spec()
            .default
            .unwrap_or(30),
    )
}

/// When a connection announces again every object the device holds
/// whole: once it missed some that became whole, on its next tick, and
/// at most once per `reannounce_interval`, however often it misses some
/// meanwhile (units.md, "Sync", sources between members).
#[derive(Debug, Default)]
struct Reannounce {
    /// It missed some since it last announced every object.
    due: bool,
    /// When it last announced every object again.
    last: Option<Instant>,
}

impl Reannounce {
    /// The connection missed objects that became whole.
    fn lagged(&mut self) {
        self.due = true;
    }

    /// Whether to announce every object again now.
    fn take(&mut self, now: Instant) -> bool {
        if !self.due
            || self
                .last
                .is_some_and(|last| now.saturating_duration_since(last) < reannounce_interval())
        {
            return false;
        }
        self.due = false;
        self.last = Some(now);
        true
    }
}

/// Further spaces to attach on a connection, as its node learns of them,
/// such as from a local announcement (transport.md, "Member
/// announcements").
pub type Further = mpsc::UnboundedReceiver<EventId>;

/// Of a sync message from a device this side has not admitted for the
/// attach, what it takes: during probation the verifier fetches from the
/// device and judges what it receives by its own rules (transport.md, "The
/// roster check"), so it takes the device's `Heads`, `Want` and `Events`,
/// and of a `Missing` the IDs it names. Everything else rests on trust in
/// the sender and waits for `Admit`: an `Ack`, which counts toward
/// durability (units.md, "Heads, acknowledgements and durability"); object
/// chunks and announcements; a space snapshot; and the stubs' carriers of
/// a `Missing`.
fn taken_before_admission(
    message: frasil_units::messages::SyncMessage,
) -> Option<frasil_units::messages::SyncMessage> {
    match message.message {
        UnitMessage::Heads { .. } | UnitMessage::Want { .. } | UnitMessage::Events { .. } => {
            Some(message)
        }
        UnitMessage::Missing { ids, .. } if !ids.is_empty() => {
            Some(frasil_units::messages::SyncMessage {
                space: message.space,
                message: UnitMessage::Missing {
                    ids,
                    carried: Vec::new(),
                },
            })
        }
        _ => None,
    }
}

/// Of a sync message from a device this side has not admitted for the
/// attach, whether it is the space snapshot this side asked that device for
/// on the attach, or a chunk that follows the one it took: a replica that
/// cannot judge the space's roster before it holds a snapshot admits no one
/// before it (admission.md, 3.11 The newcomer's snapshot). It verifies
/// the snapshot as any space snapshot; its base is not in use, and may
/// give way to another member's snapshot, until the view grants this
/// device and shows the sender reaching the space (units.md, 3.10 The
/// space snapshot, "Using it"; transport.md, 3.5 The roster check).
fn asked_snapshot(sync: &SyncSession, message: &frasil_units::messages::SyncMessage) -> bool {
    match message.message {
        UnitMessage::SnapshotOffer { .. } => sync.snapshot_ask() == crate::sync::SnapshotAsk::Asked,
        UnitMessage::ObjectChunks { .. } => {
            sync.snapshot_ask() == crate::sync::SnapshotAsk::Adopted
        }
        _ => false,
    }
}

async fn further_next(further: &mut Option<Further>) -> EventId {
    if let Some(receiver) = further {
        if let Some(space) = receiver.recv().await {
            return space;
        }
        *further = None;
    }
    std::future::pending().await
}

impl Drop for Driver {
    fn drop(&mut self) {
        let mut links = self.device.links();
        for (space, remote) in self.counted.values() {
            links.detach(space, *remote);
        }
        for token in self.reached.values() {
            links.unreach(*token);
        }
    }
}

fn random<const N: usize>(device: &Engine) -> Result<[u8; N]> {
    device.platform().nonce::<N>()
}

fn fillers(device: &Engine) -> Result<[[u8; 32]; OFFER_TAGS]> {
    let mut out = [[0u8; 32]; OFFER_TAGS];
    for filler in &mut out {
        *filler = random(device)?;
    }
    Ok(out)
}

fn connection_error(error: impl core::fmt::Display) -> Error {
    Error::Connection(error.to_string())
}

/// Runs one side of a member connection until it closes. The dialer
/// attaches `spaces` in turn, the first as attach 0; the listener answers,
/// and may attach `spaces` too once attach 0 is proved. Once the other
/// device has identified itself, each side attaches too every other space
/// the device shares with it ([`Engine::spaces_shared_with`]).
///
/// # Errors
///
/// The connection's failure, or a refusal that ends it.
pub async fn run_member(
    device: Engine,
    connection: Connection,
    spaces: Vec<EventId>,
) -> Result<()> {
    run_member_with(device, connection, spaces, None).await
}

/// [`run_member`], attaching too each space `further` names while the
/// connection runs.
///
/// # Errors
///
/// As [`run_member`].
pub async fn run_member_with(
    device: Engine,
    connection: Connection,
    spaces: Vec<EventId>,
    further: Option<Further>,
) -> Result<()> {
    run_member_led(device, connection, spaces, further, None, None)
        .await
        .map(|_| ())
}

/// [`run_member_with`], which also gives the space the dialer's attach 0
/// led with when the other side refused every offer of it with
/// `no_common_state` and the connection closed: the other side holds none
/// of the states offered of that space, and a dial of the other spaces goes
/// again without it (transport.md, "Reconnecting"). `closing` is set while
/// the connection closes with `done`, and cleared again if the close is
/// called off ([`Driver::close_done`]). `served` is set once this side
/// admits the other for an attach.
pub(crate) async fn run_member_led(
    device: Engine,
    connection: Connection,
    spaces: Vec<EventId>,
    mut further: Option<Further>,
    closing: Option<Arc<AtomicBool>>,
    served: Option<Arc<AtomicBool>>,
) -> Result<Option<EventId>> {
    let connection = Arc::new(connection);
    let identity_seed = device.identity_seed();
    let session: MemberSession<Attached> = connection
        .member_session(&identity_seed, *device.signer().kc())
        .map_err(connection_error)?;
    let (control, receiver) = connection.control().await.map_err(connection_error)?;
    let (incoming, inbox) = mpsc::unbounded_channel();
    spawn_control(receiver, incoming.clone());
    spawn_streams(connection.clone(), incoming.clone());
    #[cfg(feature = "ephemeral")]
    spawn_datagrams(connection.clone(), incoming.clone());
    #[cfg(feature = "ephemeral")]
    let mut outgoing: Outgoing = device.ephemeral_outgoing().await?;
    #[cfg(not(feature = "ephemeral"))]
    let mut outgoing: Outgoing = ();
    #[cfg(feature = "ephemeral")]
    let closed = ClosedReport {
        device: device.clone(),
        connection: crate::ephemeral::ephemeral_connection(),
        reported: false,
    };
    let mut driver = Driver {
        device: device.clone(),
        connection,
        linger: None,
        close_after: None,
        faulted: false,
        failed: BTreeSet::new(),
        closed_by_other: false,
        crossed: false,
        closed: false,
        close_deadline: None,
        closing: closing.unwrap_or_default(),
        served: served.unwrap_or_default(),
        session,
        control,
        attaches: BTreeMap::new(),
        to_offer: spaces,
        declined: BTreeSet::new(),
        shared_due: false,
        refused_lead: None,
        incoming,
        inbox,
        opened: Instant::now(),
        started: Instant::now(),
        handed: BTreeSet::new(),
        leaves_handed: BTreeSet::new(),
        item_puts: PutWindow::new(TAKE_SPAN),
        items_sent: SendWindow::default(),
        welcomes: Welcomes::default(),
        draining: BTreeMap::new(),
        counted: BTreeMap::new(),
        reached: BTreeMap::new(),
        reannounce: Reannounce::default(),
        #[cfg(feature = "ephemeral")]
        ephemeral_connection: closed.connection,
        #[cfg(test)]
        deferred_checks: Vec::new(),
        #[cfg(test)]
        after_settle: Vec::new(),
        #[cfg(test)]
        held_events: Vec::new(),
        #[cfg(test)]
        held_detach: None,
        #[cfg(test)]
        held_admits: Vec::new(),
        #[cfg(test)]
        removal_admits: Vec::new(),
    };
    let ended = drive(&mut driver, &mut outgoing, &mut further).await;
    if ended.is_err() {
        driver.take_items_left().await;
    }
    // The ephemeral slot values this connection delivered go with it
    // (ext-ephemeral.md, "Relaying").
    #[cfg(feature = "ephemeral")]
    closed.report().await;
    ended.map(|()| driver.refused_lead)
}

/// A member connection's close, reported to the device's ephemeral state
/// so that the ephemeral slot values the connection delivered go with it
/// (ext-ephemeral.md, 3.7 Relaying): awaited where the connection ends,
/// or, when its task ends otherwise, by abort as a node closes or by
/// panic, as the task drops it.
#[cfg(feature = "ephemeral")]
struct ClosedReport {
    device: Engine,
    connection: u64,
    reported: bool,
}

#[cfg(feature = "ephemeral")]
impl ClosedReport {
    async fn report(mut self) {
        self.device.ephemeral_closed(self.connection).await;
        self.reported = true;
    }
}

#[cfg(feature = "ephemeral")]
impl Drop for ClosedReport {
    fn drop(&mut self) {
        if self.reported {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (device, connection) = (self.device.clone(), self.connection);
        runtime.spawn(async move { device.ephemeral_closed(connection).await });
    }
}

/// A member connection's traffic, until it closes.
async fn drive(
    driver: &mut Driver,
    outgoing: &mut Outgoing,
    further: &mut Option<Further>,
) -> Result<()> {
    let device = driver.device.clone();
    let mut notices = device.subscribe();
    // Objects as they become whole at the device, announced to each
    // admitted attach of their space on the next tick.
    let mut wholes = device.subscribe_wholes();
    if driver.connection.role() == Role::Dialer {
        driver.offer_next().await?;
    }
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    // How long chunks asked for have been awaited, every few seconds.
    let mut waited = tokio::time::interval(crate::fetch::AWAIT_TICK);
    waited.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    waited.reset();
    // The device's requests for chunks of objects, as they are made.
    let mut requests = device.fetches().follow();
    loop {
        if driver.closed {
            return Ok(());
        }
        // An attach whose space the device no longer follows ends alone.
        if !driver.failed.is_empty() {
            driver.end_failed().await?;
            continue;
        }
        let requested = async {
            if requests.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            () = requested => driver.on_requests().await?,
            incoming = driver.inbox.recv() => {
                let Some(incoming) = incoming else { return Ok(()) };
                if !driver.on_incoming(incoming).await? {
                    return Ok(());
                }
            }
            notice = notices.recv() => match notice {
                #[cfg(test)]
                Ok(_) if hooks::has(&hooks::NOTICES_LAG, &device.device_id()) => {
                    driver.shared_due = true;
                    driver.resync().await?;
                }
                Ok(notice) => driver.on_notice(notice).await?,
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    driver.shared_due = true;
                    driver.resync().await?;
                }
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
            whole = wholes.recv() => match whole {
                Ok((space, locator)) => driver.on_whole(space, locator),
                // Some were missed: every object held whole is announced
                // again, at most once per `reannounce_interval`.
                Err(broadcast::error::RecvError::Lagged(_)) => driver.reannounce.lagged(),
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
            _ = tick.tick() => {
                #[cfg(test)]
                if hooks::take(&hooks::CUT, &device.device_id()) {
                    driver.connection.close(Code::Timeout);
                    return Err(Error::Connection("cut".into()));
                }
                if !driver.on_tick().await? {
                    return Ok(());
                }
            }
            _ = waited.tick() => driver.on_waited().await?,
            frame = outgoing_next(outgoing) => driver.send_ephemeral(frame).await,
            space = further_next(further) => driver.attach_further(space).await?,
        }
    }
}

fn spawn_control(mut receiver: FrameReceiver, incoming: mpsc::UnboundedSender<Incoming>) {
    tokio::spawn(async move {
        loop {
            let message = receiver.receive().await;
            let end = !matches!(message, Ok(Some(_)));
            if incoming.send(Incoming::Control(message)).is_err() || end {
                return;
            }
        }
    });
}

fn spawn_streams(connection: Arc<Connection>, incoming: mpsc::UnboundedSender<Incoming>) {
    tokio::spawn(async move {
        loop {
            let stream = connection.accept_stream().await;
            let end = stream.is_err();
            if incoming.send(Incoming::Stream(stream)).is_err() || end {
                return;
            }
        }
    });
}

fn spawn_sync(attach: u32, mut receiver: FrameReceiver, incoming: mpsc::UnboundedSender<Incoming>) {
    tokio::spawn(async move {
        loop {
            let message = receiver.receive().await;
            let end = !matches!(message, Ok(Some(_)));
            if incoming.send(Incoming::Sync(attach, message)).is_err() || end {
                return;
            }
        }
    });
}

impl Driver {
    /// Offers the next space this side means to attach.
    async fn offer_next(&mut self) -> Result<()> {
        let mut deferred = Vec::new();
        let offered = self.offer_one(&mut deferred).await;
        // A restricted space waits for its parent's attach.
        self.to_offer.extend(deferred);
        offered
    }

    /// Whether this connection may carry a space: a restricted space only
    /// once its parent is attached on it (ext-restricted-spaces.md,
    /// "Keys of a restricted space", connections).
    #[cfg_attr(not(feature = "ext-restricted-spaces"), allow(unused_variables))]
    async fn may_attach(&self, space: &EventId) -> bool {
        #[cfg(feature = "ext-restricted-spaces")]
        if let Some(parent) = self
            .device
            .read(space, crate::replica::Replica::restricted_parent)
            .await
            .ok()
            .flatten()
        {
            let attached = self
                .attaches
                .keys()
                .any(|n| self.session.state(*n).is_some_and(|(s, _)| *s == parent));
            return frasil_transport::ext_restricted_spaces::may_attach(attached);
        }
        true
    }

    async fn offer_one(&mut self, deferred: &mut Vec<EventId>) -> Result<()> {
        while let Some(space) = self.to_offer.first().copied() {
            self.to_offer.remove(0);
            // The other side attached it meanwhile.
            if self.carries(&space) {
                continue;
            }
            if !self.may_attach(&space).await {
                deferred.push(space);
                continue;
            }
            let states = self.device.offered_states(&space).await;
            if states.is_empty() {
                continue;
            }
            let offered = self.session.offer_with(
                states.into_iter().map(|(state, key)| (state, *key)),
                random(&self.device)?,
                &fillers(&self.device)?,
            );
            let (attach, events) = match offered {
                Ok(offered) => offered,
                // The session has no attach number left: the connection
                // keeps what it carries and offers no more.
                Err(frasil_transport::TransportClass::AttachLimit) => {
                    self.to_offer.clear();
                    return Ok(());
                }
                Err(class) => return Err(Error::class(class)),
            };
            self.attaches.insert(attach, Attach::new(space, 1));
            self.handle(events).await?;
            return Ok(());
        }
        Ok(())
    }

    /// Whether an attach of the connection carries a space, or an offer of
    /// this side's for it awaits its answer.
    fn carries(&self, space: &EventId) -> bool {
        self.attaches.values().any(|a| a.space == *space)
    }

    /// The spaces this side leaves out of its candidates for an offer of
    /// the other side's (transport.md, "Further attaches"): each space an
    /// attach of the connection carries, and each space this side is
    /// offering for the first time under a lower attach number. Of two
    /// offers of one space sent at the same moment, the one with the lower
    /// number is then answered and the other refused.
    fn taken(&self, offer: u32) -> BTreeSet<EventId> {
        let role = self.connection.role();
        self.attaches
            .iter()
            .filter(|(attach, state)| {
                self.session.state(**attach).is_some()
                    || (frasil_transport::member::Role::of_attach(**attach) == role
                        && **attach < offer
                        && state.offers == 1)
            })
            .map(|(_, state)| state.space)
            .collect()
    }

    /// Whether an offer of this side's awaits its answer. This side offers
    /// one space at a time, so that a restricted space follows its parent.
    fn offering(&self) -> bool {
        let role = self.connection.role();
        self.attaches.keys().any(|attach| {
            frasil_transport::member::Role::of_attach(*attach) == role
                && self.session.state(*attach).is_none()
        })
    }

    /// Means to attach every space this device shares with the other
    /// device, in its own current view, that the connection does not carry
    /// yet (transport.md, "Further attaches"): each space it holds that the
    /// other device reaches. A space the other device does not reach in
    /// this view is never offered, and neither is one the other side
    /// refused or detached on this connection. Nothing before the other
    /// side's `Identify` has verified.
    async fn offer_shared(&mut self) -> Result<()> {
        self.shared_due = false;
        let Some(remote) = self.session.remote_device().copied() else {
            return Ok(());
        };
        for space in self.device.spaces_shared_with(&remote).await {
            if !self.declined.contains(&space)
                && !self.to_offer.contains(&space)
                && !self.carries(&space)
            {
                self.to_offer.push(space);
            }
        }
        if !self.to_offer.is_empty() && !self.offering() {
            self.offer_next().await?;
        }
        Ok(())
    }

    /// Attaches a further space the device holds, unless the connection
    /// carries it or means to (transport.md, "Further attaches"). The
    /// listener offers once attach 0 is proved.
    async fn attach_further(&mut self, space: EventId) -> Result<()> {
        let attaching = self.to_offer.contains(&space) || self.carries(&space);
        // A space followed only to check a welcome goes over the connection
        // that handed the welcome over, and no other.
        if attaching
            || self.declined.contains(&space)
            || self.device.is_checking(&space).await
            || self.device.offered_states(&space).await.is_empty()
        {
            return Ok(());
        }
        self.to_offer.push(space);
        if self.connection.role() == Role::Dialer || self.session.state(0).is_some() {
            self.offer_next().await?;
        }
        Ok(())
    }

    /// Takes what a reader received. `false` once the connection is over.
    async fn on_incoming(&mut self, incoming: Incoming) -> Result<bool> {
        match incoming {
            Incoming::Control(Ok(Some(message))) => {
                #[cfg(test)]
                if self.holds_detach(&message).await
                    || self.holds_admit(&message)
                    || self.holds_admit_for_removal(&message).await
                {
                    return Ok(true);
                }
                match self.session.receive(&message) {
                    Ok(events) => {
                        // A `Detach` that crossed this side's own `Detach`
                        // of the attach reads as nothing. When this side
                        // carries nothing more and the close its `Detach`
                        // asked for waits, the other side, whose last
                        // attach that was, closes too ([`Driver::crossed`]).
                        if message.kind == MessageType::Detach
                            && events.is_empty()
                            && self.attaches.is_empty()
                            && self.close_after.is_some()
                        {
                            self.crossed = true;
                        }
                        let handled = self.handle(events).await;
                        #[cfg(test)]
                        self.release_admits();
                        handled
                    }
                    Err(closed) => {
                        self.fail(closed.code);
                        Ok(false)
                    }
                }
            }
            Incoming::Control(_) => Ok(false),
            Incoming::Stream(Ok(Stream::Sync {
                scope: Scope::Attach(attach),
                sender,
                receiver,
            })) => {
                let Ok(attach) = u32::try_from(attach) else {
                    self.fail(Code::Malformed);
                    return Ok(false);
                };
                spawn_sync(attach, receiver, self.incoming.clone());
                if let Some(state) = self.attaches.get_mut(&attach) {
                    state.sender = Some(sender);
                    self.flush(attach).await?;
                }
                Ok(true)
            }
            #[cfg(feature = "ephemeral")]
            Incoming::Stream(Ok(Stream::Ephemeral { receiver })) => {
                spawn_ephemeral(receiver, self.incoming.clone());
                Ok(true)
            }
            // One object transfer: its `Sync` messages go to the attach.
            Incoming::Stream(Ok(Stream::Object {
                scope: Scope::Attach(attach),
                receiver,
            })) => {
                let Ok(attach) = u32::try_from(attach) else {
                    self.fail(Code::Malformed);
                    return Ok(false);
                };
                spawn_sync(attach, receiver, self.incoming.clone());
                Ok(true)
            }
            Incoming::Stream(Ok(_)) => Ok(true),
            Incoming::Ephemeral(message) => {
                self.on_ephemeral(&message).await;
                Ok(true)
            }
            Incoming::Stream(Err(error)) => {
                self.reader_failed(&error);
                Ok(true)
            }
            Incoming::Sync(attach, Ok(Some(message))) => {
                self.on_sync(attach, &message).await?;
                #[cfg(test)]
                self.deferred_check(attach).await?;
                #[cfg(test)]
                self.release_admits();
                Ok(true)
            }
            Incoming::Sync(_, Err(error)) => {
                self.reader_failed(&error);
                Ok(true)
            }
            Incoming::Sync(_, Ok(None)) => Ok(true),
            Incoming::Checked(space) => {
                self.on_checked(space).await?;
                Ok(true)
            }
        }
    }

    async fn handle(&mut self, events: Vec<Event>) -> Result<bool> {
        let mut pending = events;
        // The session asks for a close just after the `Detach` that
        // detached the last attach: the other side's, read here, or this
        // side's, sent here.
        let mut after_detached = false;
        while !pending.is_empty() {
            for event in std::mem::take(&mut pending) {
                let follows_detached =
                    std::mem::replace(&mut after_detached, matches!(event, Event::Detached { .. }));
                match event {
                    Event::Send(message) => {
                        self.send_control(&message).await?;
                        #[cfg(test)]
                        if hooks::has(&hooks::SEND_AFTER_CLOSE, &self.device.device_id())
                            && frasil_transport::frame::read_message(
                                &message,
                                frasil_transport::frame::StreamClass::Control,
                                ConnectionKind::Member,
                                frasil_transport::frame::Extensions::NONE,
                            )
                            .is_ok_and(|read| {
                                read.is_some_and(|read| read.kind == MessageType::Identify)
                            })
                        {
                            let _ = self.connection.closed().await;
                            self.control
                                .send(&message)
                                .await
                                .map_err(connection_error)?;
                        }
                    }
                    Event::OfferReceived { attach } => {
                        // A space is attached once on a connection.
                        let taken = self.taken(attach);
                        let candidates = self.device.candidate_states().await;
                        let events = self
                            .session
                            .respond_with(
                                attach,
                                candidates
                                    .into_iter()
                                    .filter(|((space, _), _)| !taken.contains(space))
                                    .map(|(state, key)| (state, *key)),
                                random(&self.device)?,
                            )
                            .map_err(Error::class)?;
                        pending.extend(events);
                    }
                    Event::Proved { attach } => pending.extend(self.on_proved(attach).await?),
                    Event::Refused {
                        attach,
                        code,
                        may_retry,
                    } => {
                        // The other side's offer of the space, sent at the
                        // same moment, attached it: this offer is no longer
                        // wanted (transport.md, "Further attaches").
                        let space = self.attaches.get(&attach).map(|state| state.space);
                        let crossed = space.is_some_and(|space| {
                            self.attaches
                                .iter()
                                .any(|(other, state)| *other != attach && state.space == space)
                        });
                        if crossed {
                            self.remove_attach(attach);
                            let events = self
                                .session
                                .detach(attach, Code::Done)
                                .map_err(Error::class)?;
                            pending.extend(events);
                            Box::pin(self.offer_next()).await?;
                        } else if !self.retry(attach, may_retry).await? {
                            if let Some(space) = space {
                                self.declined.insert(space);
                            }
                            self.remove_attach(attach);
                            if attach == 0 {
                                if code == Code::NoCommonState {
                                    self.refused_lead = space;
                                }
                                if self.close_done(Code::Done).await {
                                    return Ok(false);
                                }
                                continue;
                            }
                            // The next space in turn.
                            if frasil_transport::member::Role::of_attach(attach)
                                == self.connection.role()
                            {
                                Box::pin(self.offer_next()).await?;
                            }
                            // Nothing is attached or offered any more: the
                            // other side's `Detach` of the last attach
                            // crossed this offer. The connection closes as
                            // the end that `Detach` detached (transport.md,
                            // 3.6 Further attaches, and 3.16 The iroh
                            // binding).
                            if self.attaches.is_empty() && !self.closed {
                                self.closed_by_other = true;
                                if self.close_done(Code::Done).await {
                                    return Ok(false);
                                }
                            }
                        }
                    }
                    Event::Identified { .. } => {
                        #[cfg(test)]
                        if hooks::has(&hooks::TAKE_AFTER_CLOSE, &self.device.device_id()) {
                            let _ = self.connection.closed().await;
                        }
                        #[cfg(test)]
                        if hooks::has(&hooks::HAND_OVER_AFTER_CLOSE, &self.device.device_id()) {
                            let _ = self.connection.closed().await;
                        }
                        #[cfg(test)]
                        if hooks::has(&hooks::MALFORMED_BEFORE_ITEMS, &self.device.device_id()) {
                            let admit = frasil_transport::messages::Admit { attach: 1_023 };
                            self.control
                                .send(&admit.encode())
                                .await
                                .map_err(connection_error)?;
                        }
                        #[cfg(test)]
                        if hooks::has(&hooks::ITEMS_AFTER_DETACH, &self.device.device_id()) {
                            let proved: Vec<u32> =
                                self.session.proved().map(|(attach, _)| attach).collect();
                            for attach in proved {
                                self.remove_attach(attach);
                                let events = self
                                    .session
                                    .detach(attach, Code::Done)
                                    .map_err(Error::class)?;
                                for event in events {
                                    if let Event::Send(message) = event {
                                        self.send_control(&message).await?;
                                    }
                                }
                            }
                            self.hand_welcomes().await?;
                            self.hand_leaves().await?;
                            self.close_done(Code::Done).await;
                            return Ok(false);
                        }
                        self.hand_welcomes().await?;
                        self.hand_leaves().await?;
                        #[cfg(test)]
                        {
                            let me = self.device.device_id();
                            let code = if hooks::has(&hooks::DONE_AFTER_ITEMS, &me) {
                                Some(Code::Done)
                            } else if hooks::has(&hooks::FAILED_AFTER_ITEMS, &me) {
                                Some(Code::Malformed)
                            } else {
                                None
                            };
                            if let Some(code) = code {
                                let _ = self.control.end().await;
                                tokio::time::sleep(Duration::from_millis(100)).await;
                                self.connection.close(code);
                                return Ok(false);
                            }
                        }
                        // The dialer offers the spaces it shares with the
                        // other device at once, and the listener at its
                        // next tick, which offers what the dialer's view
                        // left out: both at once would offer each space
                        // twice, for one of the two to be refused.
                        if self.connection.role() == Role::Dialer {
                            Box::pin(self.offer_shared()).await?;
                        } else {
                            self.shared_due = true;
                        }
                    }
                    Event::CheckRoster { attach, device } => {
                        pending.extend(self.check(attach, &device).await?);
                    }
                    Event::Admitted { attach } => {
                        #[cfg_attr(not(feature = "ephemeral"), allow(unused_variables))]
                        let both = self.attaches.get_mut(&attach).and_then(|state| {
                            state.remote_admitted = true;
                            (state.local == Local::Admitted).then_some(state.space)
                        });
                        #[cfg(feature = "ephemeral")]
                        if let Some(space) = both {
                            start_ephemeral(&self.device, space).await;
                        }
                        #[cfg(test)]
                        self.forget_at(attach, "admit").await;
                        self.share(attach).await?;
                        self.sources_known(attach).await?;
                        self.note_source(attach).await;
                        self.acknowledge(attach).await?;
                    }
                    Event::Detached { attach, code } => {
                        #[cfg(test)]
                        if let Some(state) = self.attaches.get(&attach) {
                            hooks::add(
                                &hooks::DETACHED,
                                (self.device.device_id(), state.space, code),
                            );
                        }
                        // An unhosted space: what the other side sent
                        // before its `Detach` may still be on the sync
                        // stream, read after it: the member's `Ack` of
                        // this device's own removal, which it has yet to
                        // see held, or the removal by another device that
                        // ended this device's membership, which it has yet
                        // to learn of.
                        if let Some(space) = self.attaches.get(&attach).map(|state| state.space)
                            && self.takes_after_detach(&space, code).await
                            && let Some(state) = self.attaches.get_mut(&attach)
                        {
                            state.remote_detached = true;
                            state.leaving = Some(Instant::now());
                            state.source = None;
                            #[cfg(test)]
                            self.release_events(attach);
                            continue;
                        }
                        let space = self.attaches.get(&attach).map(|state| state.space);
                        self.remove_attach(attach);
                        // Unless another attach still carries the space.
                        if let Some(space) = space
                            && !self.carries(&space)
                        {
                            self.declined.insert(space);
                        }
                    }
                    // A close under way, which an offer read in it led
                    // here, carries on ([`Self::read_left`]).
                    Event::Close(_) if self.closed => {}
                    // An unhosted space's removal or its `Ack` may still be
                    // on its way on an attach's sync stream: the close
                    // waits for it, in this side's ticks.
                    Event::Close(code)
                        if self.attaches.values().any(|a| a.remote_detached) || self.lingers() =>
                    {
                        self.closed_by_other = follows_detached;
                        self.crossed = false;
                        self.close_after = Some(code);
                    }
                    Event::Close(code) => {
                        self.closed_by_other = follows_detached;
                        self.crossed = false;
                        if self.close_done(code).await {
                            return Ok(false);
                        }
                    }
                    Event::Other(message) if message.kind == MessageType::MailboxPut => {
                        self.on_mailbox_put(&message).await?;
                    }
                    Event::Other(message) if message.kind == MessageType::Addresses => {
                        if !self.on_addresses(&message).await? {
                            return Ok(false);
                        }
                    }
                    #[cfg(feature = "ext-next-endpoints")]
                    Event::Other(message) if message.kind == MessageType::NextEndpoint => {
                        if !self.on_next_endpoint(&message).await? {
                            return Ok(false);
                        }
                    }
                    Event::Other(_) => {}
                }
            }
        }
        Ok(true)
    }

    /// After a refusal: offer again with the states this side holds, while
    /// it may.
    async fn retry(&mut self, attach: u32, may_retry: bool) -> Result<bool> {
        let Some(state) = self.attaches.get_mut(&attach) else {
            return Ok(false);
        };
        if !may_retry || state.offers >= 4 {
            return Ok(false);
        }
        state.offers += 1;
        let space = state.space;
        let states = self.device.offered_states(&space).await;
        let events = self
            .session
            .retry_with(
                attach,
                states.into_iter().map(|(state, key)| (state, *key)),
                random(&self.device)?,
                &fillers(&self.device)?,
            )
            .map_err(Error::class)?;
        Box::pin(self.handle(events)).await
    }

    /// An attach is proved: the space is fixed. Its initiator opens the
    /// attach's sync stream.
    async fn on_proved(&mut self, attach: u32) -> Result<Vec<Event>> {
        let Some((space, _)) = self.session.state(attach).cloned() else {
            return Ok(Vec::new());
        };
        let entry = self
            .attaches
            .entry(attach)
            .or_insert_with(|| Attach::new(space, 0));
        entry.space = space;
        entry.sync = member_sync(space);
        // Being made: it takes the space's requests once it has started.
        entry.sync.expect(self.device.fetches());
        // What the other side holds is known once it admits this side.
        entry.sync.set_sources_known(false);
        let own = frasil_transport::member::Role::of_attach(attach) == self.connection.role();
        if own {
            let (sender, receiver) = self
                .connection
                .open_sync(Scope::Attach(attach.into()))
                .await
                .map_err(connection_error)?;
            spawn_sync(attach, receiver, self.incoming.clone());
            if let Some(state) = self.attaches.get_mut(&attach) {
                state.sender = Some(sender);
            }
            self.flush(attach).await?;
        }
        // The next space is offered once this side's last attach is
        // proved, so that a restricted space follows its parent.
        if attach == 0 || own {
            Box::pin(self.offer_next()).await?;
        } else {
            // A restricted space of this side's may follow the parent the
            // other side attached.
            self.shared_due = true;
        }
        Ok(Vec::new())
    }

    /// The roster check (transport.md, "The roster check"), and what
    /// follows from its outcome.
    async fn check(&mut self, attach: u32, device: &DeviceId) -> Result<Vec<Event>> {
        let Some(space) = self.attaches.get(&attach).map(|a| a.space) else {
            return Ok(Vec::new());
        };
        #[cfg(test)]
        self.forget_at(attach, "check").await;
        // A space the device no longer follows has no roster to check
        // against: its attach ends.
        if self.unfollowed(attach, &space).await {
            return Ok(Vec::new());
        }
        #[cfg(test)]
        if self.defers_check(attach, device) {
            return Ok(Vec::new());
        }
        let standing = self.device.standing(&space, device).await;
        let now = self.opened.elapsed().as_secs();
        let verdict = match self.attaches.get(&attach).map(|a| a.local) {
            Some(Local::Probation(probation)) => match probation.decide(standing, now) {
                Some(verdict) => verdict,
                None => return Ok(Vec::new()),
            },
            _ => check(standing),
        };
        if verdict == Verdict::Detach(Code::MembershipEnded)
            && self.holds_for_ack(attach, &space, device).await
        {
            return self.apply(attach, Verdict::Probation).await;
        }
        if verdict == Verdict::Detach(Code::MembershipEnded) && self.tells(attach, &space).await {
            return self.apply(attach, Verdict::Probation).await;
        }
        if verdict == Verdict::Detach(Code::MembershipEnded)
            && self.device.is_unhosted(&space).await
        {
            self.tell_removal(attach).await?;
            // An attach whose space the device no longer follows ends with
            // `done` instead ([`Self::end_failed`]).
            if self.failed.contains(&attach) {
                return Ok(Vec::new());
            }
            // The member that detaches a device whose membership of an
            // unhosted space ended waits for it to close the connection, so
            // that what it sent just before reaches it (ext-unhosted-spaces.md,
            // 3.6 Leaving). A device that detaches itself on learning of its
            // own removal is no such member, and closes at once.
            self.linger = Some(Instant::now());
        }
        self.apply(attach, verdict).await
    }

    /// Before this side detaches the other from an unhosted space for a
    /// membership that ended, or itself on learning of its own removal: in
    /// an unhosted space only a member can tell a device of a removal, so
    /// each space event the other side lacks as far as the attach shows,
    /// the removal among them, goes on the attach first, and the device
    /// receives them before the `Detach` (ext-unhosted-spaces.md, 3.6
    /// Leaving); those the notices sent already are not sent again. The
    /// sends end within [`LEAVING_LINGER`]:
    /// what a device that stopped reading has not taken by then is dropped,
    /// and the `Detach` goes.
    async fn tell_removal(&mut self, attach: u32) -> Result<()> {
        let Some(state) = self.attaches.get_mut(&attach) else {
            return Ok(());
        };
        if !state.started || state.remote_detached {
            return Ok(());
        }
        let space = state.space;
        let messages = match self.device.sync_offer_space_events(&mut state.sync).await {
            Ok(messages) => messages,
            Err(error) => return self.attach_failed(attach, &space, error).await,
        };
        let Some(state) = self.attaches.get_mut(&attach) else {
            return Ok(());
        };
        for message in messages {
            state.queued.push(sync_frame(attach, &message));
        }
        let bound = tokio::time::Instant::now() + LEAVING_LINGER;
        let deadline = self.close_deadline.map_or(bound, |close| close.min(bound));
        self.flush_by(attach, Some(deadline)).await.map(drop)
    }

    /// Whether a device whose membership of `space` ended is served, as in
    /// probation, rather than detached: in an unhosted space, on an attach
    /// it offered after the removal, which no member else can tell it of,
    /// for [`LEAVING_LINGER`] from the first check. It takes its removal
    /// among the space events served, and detaches itself; past the time,
    /// it is detached (ext-unhosted-spaces.md, "Leaving").
    async fn tells(&mut self, attach: u32, space: &EventId) -> bool {
        let fresh = self
            .attaches
            .get(&attach)
            .is_some_and(|state| state.local == Local::Pending || state.telling.is_some());
        if !fresh || !self.device.is_unhosted(space).await {
            return false;
        }
        let Some(state) = self.attaches.get_mut(&attach) else {
            return false;
        };
        state.telling.get_or_insert_with(Instant::now).elapsed() < LEAVING_LINGER
    }

    /// Whether a device whose membership of `space`, an unhosted one, ended
    /// by a removal it signed itself, as when it left, is held in probation
    /// rather than detached, so that the member acknowledges that removal on
    /// the attach before it detaches the device (ext-unhosted-spaces.md, 3.6
    /// Leaving): for at most [`LEAVING_LINGER`] from the first check that
    /// held it. Meanwhile the `Ack` goes once the device's `Admit` is read
    /// ([`Self::note_gates`]), as when it arrives after the removal, and on
    /// an attach the device made after this device came to hold the
    /// removal.
    async fn holds_for_ack(&mut self, attach: u32, space: &EventId, device: &DeviceId) -> bool {
        if !self.device.is_unhosted(space).await || !self.device.left_by_itself(space, device).await
        {
            return false;
        }
        self.attaches.get_mut(&attach).is_some_and(|state| {
            state.acking.get_or_insert_with(Instant::now).elapsed() < LEAVING_LINGER
        })
    }

    /// Whether [`hooks::CHECK_AFTER_HEADS`] holds back the roster check of
    /// an attach, as none of what its sync stream carried so far is
    /// `Heads`; the check is noted to run once some are.
    #[cfg(test)]
    fn defers_check(&mut self, attach: u32, device: &DeviceId) -> bool {
        if !hooks::has(&hooks::CHECK_AFTER_HEADS, &self.device.device_id()) {
            return false;
        }
        let Some(state) = self.attaches.get(&attach) else {
            return false;
        };
        let is_heads = |message: &Message| {
            Sync::read(message, ConnectionKind::Member)
                .ok()
                .and_then(|sync| crate::intake::read_sync(&sync.message).ok().flatten())
                .is_some_and(|units| matches!(units.message, UnitMessage::Heads { .. }))
        };
        if state.local != Local::Pending || state.early.iter().any(is_heads) {
            return false;
        }
        if !self.deferred_checks.iter().any(|(held, _)| *held == attach) {
            self.deferred_checks.push((attach, *device));
        }
        true
    }

    /// Runs a roster check [`Driver::defers_check`] held back, once the
    /// attach's sync stream carried `Heads`.
    #[cfg(test)]
    async fn deferred_check(&mut self, attach: u32) -> Result<()> {
        let Some(at) = self
            .deferred_checks
            .iter()
            .position(|(held, _)| *held == attach)
        else {
            return Ok(());
        };
        let (_, device) = self.deferred_checks[at];
        if self.defers_check(attach, &device) {
            return Ok(());
        }
        self.deferred_checks.remove(at);
        let events = self.check(attach, &device).await?;
        self.handle(events).await?;
        Ok(())
    }

    async fn apply(&mut self, attach: u32, verdict: Verdict) -> Result<Vec<Event>> {
        let now = self.opened.elapsed().as_secs();
        #[cfg(test)]
        if !matches!(verdict, Verdict::Detach(_)) {
            self.forget_at(attach, "verdict").await;
        }
        let Some(state) = self.attaches.get_mut(&attach) else {
            return Ok(Vec::new());
        };
        let changed = !matches!(
            (state.local, verdict),
            (Local::Admitted, Verdict::Admit) | (Local::Probation(_), Verdict::Probation)
        );
        if !changed {
            return Ok(Vec::new());
        }
        let events = self
            .session
            .verdict(attach, verdict)
            .map_err(Error::class)?;
        match verdict {
            Verdict::Admit => {
                state.local = Local::Admitted;
                state.sync.set_serving(Serving::Everything);
                // A device admitted here may reach other spaces through
                // this one.
                self.shared_due = true;
                // The channel starts once both sides have sent `Admit`;
                // the other side takes no frame before its own.
                #[cfg(feature = "ephemeral")]
                if state.remote_admitted {
                    let space = state.space;
                    start_ephemeral(&self.device, space).await;
                }
            }
            Verdict::Probation => {
                state.local = Local::Probation(Probation::start(now));
                state.sync.set_serving(Serving::CatchUp);
            }
            Verdict::Detach(code) => {
                // A member this side admitted, and so told its next key,
                // whose membership ended: that key is withdrawn
                // (ext-next-endpoints.md, "Announcing").
                #[cfg(feature = "ext-next-endpoints")]
                if state.local == Local::Admitted && code == Code::MembershipEnded {
                    self.device.withdraw_next_endpoint().await?;
                }
                #[cfg(not(feature = "ext-next-endpoints"))]
                let _ = code;
                self.remove_attach(attach);
                return Ok(events);
            }
        }
        let start = !state.started;
        state.started = true;
        if start {
            let space = state.space;
            match self.device.sync_start(&mut state.sync).await {
                Ok(messages) => self.queue(attach, messages).await?,
                // The verdict still goes; the attach then ends.
                Err(error) => {
                    self.attach_failed(attach, &space, error).await?;
                    return Ok(events);
                }
            }
        }
        match verdict {
            Verdict::Admit => self.admitted(attach).await?,
            _ => self.uncount(attach),
        }
        self.state_heads(attach).await?;
        // What the sync stream carried before this outcome, taken under
        // this outcome's gates.
        self.note_gates(attach).await;
        let early = self
            .attaches
            .get_mut(&attach)
            .map(|state| std::mem::take(&mut state.early))
            .unwrap_or_default();
        for message in &early {
            self.on_sync(attach, message).await?;
        }
        self.sources_known(attach).await?;
        self.acknowledge(attach).await?;
        self.note_source(attach).await;
        Ok(events)
    }

    /// Sends the `Ack`s due on an attach (units.md, 3.14 "Sync", step 5),
    /// after noting whether both sides have sent `Admit` for it and whether
    /// its space is not the device's own yet, followed only to check a
    /// welcome or held for the application: no `Ack` goes before the one or
    /// during the other, and those held back go once neither holds. None
    /// goes for a space the device holds for its application.
    async fn acknowledge(&mut self, attach: u32) -> Result<()> {
        self.note_gates(attach).await;
        // Nothing of a space held for the application.
        let Some(space) = self.attaches.get(&attach).map(|state| state.space) else {
            return Ok(());
        };
        if self.device.is_held(&space).await {
            return Ok(());
        }
        let Some(state) = self.attaches.get_mut(&attach) else {
            return Ok(());
        };
        if !state.sync.acknowledgement_due() {
            return Ok(());
        }
        let acks = match self.device.sync_acknowledge(&mut state.sync).await {
            Ok(acks) => acks,
            Err(error) => return self.attach_failed(attach, &space, error).await,
        };
        #[cfg(test)]
        if acks.is_empty()
            && state.local == Local::Admitted
            && state.remote_admitted
            && let Some(remote) = self.session.remote_device()
        {
            hooks::add(&hooks::HELD_BACK, (self.device.device_id(), *remote));
        }
        self.queue(attach, acks).await
    }

    /// Notes on an attach's session whether both sides have sent `Admit`
    /// for it and whether its space is not the device's own yet, followed
    /// only to check a welcome or held for the application, the gates of
    /// its `Ack`s. Toward a device this side holds for the `Ack` of its own
    /// removal ([`Self::holds_for_ack`]), the `Ack` goes once the device's
    /// `Admit` is read, though this side holds it in probation
    /// (ext-unhosted-spaces.md, 3.6 Leaving).
    async fn note_gates(&mut self, attach: u32) {
        let Some(space) = self.attaches.get(&attach).map(|state| state.space) else {
            return;
        };
        let checking = self.device.is_hidden(&space).await;
        let Some(state) = self.attaches.get_mut(&attach) else {
            return;
        };
        state.sync.set_admitted_each_other(
            state.remote_admitted && (state.local == Local::Admitted || state.acking.is_some()),
        );
        state.sync.set_under_check(checking);
    }

    /// The other side admitted this side for an attach this side started,
    /// and so announced the objects it holds whole: the attach declines
    /// each request for an object it does not count the other side a
    /// source of, so that one no other connection serves ends (units.md,
    /// "Sync", sources between members).
    async fn sources_known(&mut self, attach: u32) -> Result<()> {
        let Some(state) = self.attaches.get_mut(&attach) else {
            return Ok(());
        };
        if !state.started || !state.remote_admitted || state.sync.sources_known() {
            return Ok(());
        }
        state.sync.set_sources_known(true);
        let wants = self.device.want_requests(&mut state.sync, true).await;
        self.queue(attach, wants).await
    }

    /// This side admitted the other for an attach: the links count it, a
    /// welcome of its space no longer waits for the other device, and the
    /// objects this side holds whole are announced (units.md, "Sync",
    /// objects).
    async fn admitted(&mut self, attach: u32) -> Result<()> {
        let Some(space) = self.attaches.get(&attach).map(|a| a.space) else {
            return Ok(());
        };
        let remote = self.session.remote_device().copied();
        if self.counted.insert(attach, (space, remote)).is_some() {
            return Ok(());
        }
        self.served.store(true, Ordering::Relaxed);
        self.device.links().attach(space, remote);
        // Where the other device is, for dialing it again after a restart
        // (transport.md, "Reconnecting"), and for member addresses.
        if let Some(remote) = self.session.remote_device().copied()
            && let Some(ticket) = self
                .connection
                .remote_ticket(frasil_transport::ticket::TicketKind::Member)
        {
            let _ = self
                .device
                .remember_endpoint(&space, &remote, &ticket)
                .await;
            let token = self.device.links().reach(space, remote, ticket);
            if let Some(old) = self.reached.insert(attach, token) {
                self.device.links().unreach(old);
            }
        }
        self.share(attach).await?;
        let have = self.device.whole_objects_have(&space).await;
        self.queue(attach, have).await
    }

    /// An attach both sides admitted, and the other side has not detached,
    /// is a source of its space: connected, and listed by the other side's
    /// last `Heads` once they came. Any other attach is none.
    async fn note_source(&mut self, attach: u32) {
        let Some(remote) = self.session.remote_device().copied() else {
            return;
        };
        let device = self.device.clone();
        let Some(state) = self.attaches.get_mut(&attach) else {
            return;
        };
        if state.local != Local::Admitted || !state.remote_admitted || state.remote_detached {
            state.source = None;
            return;
        }
        let space = state.space;
        let source = state.source.get_or_insert_with(|| {
            let source = crate::sync_state::Source::new(
                &device,
                space,
                Acknowledger::Member(remote.0),
                device.next_source_link(),
            );
            source.connect();
            source
        });
        if let Some(heads) = state.sync.their_heads() {
            source.listed(heads).await;
        }
    }

    /// The links stop counting an attach, and it is no source of its space.
    fn uncount(&mut self, attach: u32) {
        if let Some(state) = self.attaches.get_mut(&attach) {
            state.source = None;
        }
        if let Some((space, remote)) = self.counted.remove(&attach) {
            self.device.links().detach(&space, remote);
        }
        if let Some(token) = self.reached.remove(&attach) {
            self.device.links().unreach(token);
        }
    }

    /// Sends the other side this side's `Addresses` for an attach both
    /// sides admitted, when what it would list changed since it last
    /// listed, at most once per `gossip_interval`, and never an empty list
    /// (transport.md, "The iroh binding", member addresses).
    async fn share(&mut self, attach: u32) -> Result<()> {
        #[cfg(feature = "ext-next-endpoints")]
        self.announce(attach).await?;
        let version = self.device.links().version();
        let Some(state) = self.attaches.get(&attach) else {
            return Ok(());
        };
        if state.local != Local::Admitted || !state.remote_admitted {
            return Ok(());
        }
        let shared = &state.shared;
        if shared.version == Some(version)
            || shared
                .at
                .is_some_and(|at| at.elapsed() < crate::statements::gossip_interval())
        {
            return Ok(());
        }
        let space = state.space;
        let Some(remote) = self.session.remote_device().copied() else {
            return Ok(());
        };
        let listed = self.device.address_list(&space, &remote).await;
        let message = Addresses::fitting(attach.into(), listed);
        let Some(state) = self.attaches.get_mut(&attach) else {
            return Ok(());
        };
        state.shared.version = Some(version);
        let Some(message) = message else {
            return Ok(());
        };
        if message.entries == state.shared.sent {
            return Ok(());
        }
        state.shared.at = Some(Instant::now());
        state.shared.sent.clone_from(&message.entries);
        self.control
            .send(&message.encode())
            .await
            .map_err(connection_error)
    }

    /// An `Addresses` from the other side (transport.md, "The iroh
    /// binding", member addresses): one that does not read closes the
    /// connection; one on an attach both sides have not admitted is
    /// dropped; each entry the receiver's checks pass is held among the
    /// learned tickets and dialed, and never written to the `endpoint`
    /// table: it is kept only once a dial to it is admitted
    /// ("Reconnecting"). `false` once the connection is over.
    async fn on_addresses(&mut self, message: &Message) -> Result<bool> {
        // 1 and 2.
        let addresses = match Addresses::read(message) {
            Ok(addresses) => addresses,
            Err(class) => {
                self.fail(Closed::of(class).code);
                return Ok(false);
            }
        };
        // 3.
        let Some(state) = u32::try_from(addresses.attach)
            .ok()
            .and_then(|attach| self.attaches.get(&attach))
        else {
            return Ok(true);
        };
        if state.local != Local::Admitted || !state.remote_admitted {
            return Ok(true);
        }
        let space = state.space;
        let Some(sender) = self.session.remote_device().copied() else {
            return Ok(true);
        };
        let receiver = Receiver {
            device: self.device.device_id(),
            sender,
            endpoint: self.connection.local(),
        };
        // 4 to 7, for each entry in order.
        for (member, ticket) in addresses.entries {
            let reaches = matches!(
                self.device.standing(&space, &member).await,
                Standing::Reaches(_)
            );
            let known = Known {
                reaches,
                attached: self.device.links().reaches(&space, &member),
            };
            if judge(&receiver, &member, &ticket, known) == Outcome::Dial {
                self.device
                    .links()
                    .learned(space, member, ticket, Instant::now());
            }
        }
        Ok(true)
    }

    /// Tells the other side this side's next member endpoint key on an
    /// attach both sides admitted, once per key (ext-next-endpoints.md,
    /// "Announcing").
    #[cfg(feature = "ext-next-endpoints")]
    async fn announce(&mut self, attach: u32) -> Result<()> {
        let Some(key) = self.device.next_endpoint_key() else {
            return Ok(());
        };
        let Some(state) = self.attaches.get_mut(&attach) else {
            return Ok(());
        };
        if state.local != Local::Admitted || !state.remote_admitted || state.announced == Some(key)
        {
            return Ok(());
        }
        state.announced = Some(key);
        let message = frasil_transport::ext_next_endpoints::NextEndpoint {
            attach: attach.into(),
            key,
        };
        self.control
            .send(&message.encode())
            .await
            .map_err(connection_error)
    }

    /// A `NextEndpoint` from the other side (ext-next-endpoints.md,
    /// "Receiving"): one that does not read closes the connection; one on
    /// an attach both sides have not admitted, or naming the key the other
    /// side is at, is dropped; otherwise it is kept beside the ticket this
    /// side keeps of the other. `false` once the connection is over.
    #[cfg(feature = "ext-next-endpoints")]
    async fn on_next_endpoint(&mut self, message: &Message) -> Result<bool> {
        use frasil_transport::ext_next_endpoints::{NextEndpoint, Outcome, judge};
        // 1 and 2.
        let announced = match NextEndpoint::read(message, ConnectionKind::Member) {
            Ok(announced) => announced,
            Err(class) => {
                self.fail(Closed::of(class).code);
                return Ok(false);
            }
        };
        // 3 and 4.
        let Some(state) = u32::try_from(announced.attach)
            .ok()
            .and_then(|attach| self.attaches.get(&attach))
        else {
            return Ok(true);
        };
        let admitted = state.local == Local::Admitted && state.remote_admitted;
        let space = state.space;
        if judge(&announced, admitted, &self.connection.peer()) != Outcome::Kept {
            return Ok(true);
        }
        // 5.
        if let Some(sender) = self.session.remote_device().copied() {
            self.device
                .remember_announced(&space, &sender, announced.key)
                .await?;
        }
        Ok(true)
    }

    /// An attach is over.
    fn remove_attach(&mut self, attach: u32) {
        self.attaches.remove(&attach);
        self.uncount(attach);
    }

    /// Hands the other device the welcomes waiting for it, each once on
    /// this connection, as items of its device mailbox (transport.md,
    /// "Mailboxes"), once its `Identify` has verified. A welcome kept
    /// `welcome_retention` ago, or of a space whose roster no longer
    /// reaches the other device, waits no longer, and goes nowhere
    /// (admission.md, 3.10 Welcomes, "A welcome that waits").
    async fn hand_welcomes(&mut self) -> Result<()> {
        let Some(remote) = self.session.remote_device().copied() else {
            return Ok(());
        };
        self.device.expire_welcomes().await;
        let waiting = self.device.links().welcomes_for(&remote);
        // Those the roster no longer reaches end at once, in one commit.
        let (mut handing, mut unreached) = (Vec::new(), Vec::new());
        for welcome in waiting {
            if self.handed.contains(&(welcome.space, welcome.event)) {
                continue;
            }
            let reaches = self
                .device
                .read(&welcome.space, |replica| {
                    replica.level_of(&remote).is_some()
                })
                .await
                .unwrap_or(false);
            if reaches {
                handing.push(welcome);
            } else {
                unreached.push(welcome.space);
            }
        }
        self.device.end_welcomes(remote, &unreached).await;
        for welcome in handing {
            self.handed.insert((welcome.space, welcome.event));
            let put = MailboxPut {
                request: 0,
                address: mailbox::address(MailboxKind::Device, &remote.0),
                item: welcome.sealed,
                kind: MailboxKind::Device,
            };
            self.control
                .send(&put.encode())
                .await
                .map_err(connection_error)?;
        }
        Ok(())
    }

    /// Hands the other device the leave requests this device keeps sealed
    /// to it, each once on this connection, and the acknowledgements it
    /// keeps for it, each once, as items of its device mailbox, once its
    /// `Identify` has verified (admission.md, 3.17 Leave requests, "How
    /// the leaver sends" and "The answer"). Items whose 30 days have
    /// passed, or that the roster settled, end first. At most
    /// [`ITEM_PUTS`] go in any [`SEND_SPAN`], so that the other side drops
    /// none (transport.md, "Over a member connection"): the others wait for
    /// a later call, which each tick makes.
    async fn hand_leaves(&mut self) -> Result<()> {
        let Some(remote) = self.session.remote_device().copied() else {
            return Ok(());
        };
        let now = Instant::now();
        let room = self.items_sent.room(now);
        if room == 0 {
            return Ok(());
        }
        let mut items = Vec::new();
        for handing in self.device.leave_items_for(&remote).await {
            if items.len() >= room {
                break;
            }
            if self.leaves_handed.insert((handing.space, handing.request)) {
                items.push(handing.item);
            }
        }
        let left = room - items.len();
        for item in items {
            self.items_sent.admit(now);
            self.put_item(&remote, item).await?;
        }
        // Taken out of those kept: one the connection could not send is
        // kept again, with those after it.
        let mut answers = self.device.answers_for(&remote, left).await.into_iter();
        while let Some(answer) = answers.next() {
            self.items_sent.admit(now);
            if let Err(error) = self.put_item(&remote, answer.clone()).await {
                for kept in std::iter::once(answer).chain(answers) {
                    self.device.keep_answer(remote, kept).await;
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// The other device and the item of a `MailboxPut` it handed over for
    /// this device's own mailbox, once its `Identify` has verified; `None`
    /// for a put of another kind or address, or one that does not read
    /// (transport.md, 3.14 Mailboxes, "Over a member connection").
    fn own_item(&self, message: &Message) -> Option<(DeviceId, Vec<u8>)> {
        let remote = self.session.remote_device().copied()?;
        let me = self.device.device_id();
        let put = MailboxPut::read(message, self.connection.extensions())
            .ok()
            .flatten()?;
        (put.kind == MailboxKind::Device
            && put.address == mailbox::address(MailboxKind::Device, &me.0))
        .then_some((remote, put.item))
    }

    /// Takes an item other than a welcome that `remote` handed over, within
    /// [`ITEM_PUTS`] in a minute, and gives the answer to send back, if any.
    async fn take_item(&mut self, remote: &DeviceId, item: &[u8]) -> Option<Vec<u8>> {
        if !self.item_puts.admit(Instant::now()) {
            return None;
        }
        self.device
            .take_handed_item(remote, item)
            .await
            .ok()
            .flatten()
    }

    /// Hands `remote` an item of its device mailbox.
    async fn put_item(&mut self, remote: &DeviceId, item: Vec<u8>) -> Result<()> {
        let put = MailboxPut {
            request: 0,
            address: mailbox::address(MailboxKind::Device, &remote.0),
            item,
            kind: MailboxKind::Device,
        };
        self.send_control(&put.encode()).await
    }

    /// Sends a message on the control stream. While this side closes the
    /// connection with `done`, the send ends by the close's deadline, and
    /// one that has not ended by then fails (transport.md, 3.16 The iroh
    /// binding): an other end that grants no room on the stream holds the
    /// close no longer.
    async fn send_control(&mut self, message: &[u8]) -> Result<()> {
        let deadline = self.close_deadline;
        #[cfg(test)]
        let stalls =
            deadline.is_some() && hooks::has(&hooks::SEND_STALLS, &self.device.device_id());
        let control = &mut self.control;
        let sent = async move {
            #[cfg(test)]
            if stalls {
                std::future::pending::<()>().await;
            }
            control.send(message).await
        };
        match deadline {
            None => sent.await.map_err(connection_error),
            Some(deadline) => tokio::time::timeout_at(deadline, sent)
                .await
                .map_err(|_| connection_error("the close's time ran out"))?
                .map_err(connection_error),
        }
    }

    /// An item of this device's own mailbox, handed over by the other
    /// device. A welcome its signer hands over waits its turn, and then
    /// makes this device follow the space and attach it on this
    /// connection, to be checked (admission.md, 3.10 Welcomes, "Taking a
    /// welcome"). A leave request its signer hands over is taken as one
    /// from the mailbox, and its answer, if any, goes back on this
    /// connection, or is kept for a later one when the span's room is
    /// used or the send fails; so is a leave acknowledgement its signer
    /// hands over (admission.md, 3.17 Leave requests). Each put is tried as
    /// a welcome first; past [`ITEM_PUTS`] other puts in a minute, the
    /// others of that minute are dropped before they are opened as items,
    /// so each costs at most two opens. Anything else is dropped, and so is
    /// a welcome past the bounds of the line.
    async fn on_mailbox_put(&mut self, message: &Message) -> Result<()> {
        let Some((remote, item)) = self.own_item(message) else {
            return Ok(());
        };
        if !self.takes_more().await {
            return Ok(());
        }
        let me = self.device.device_id();
        let Ok(welcome) = Welcome::open(&item, &me, self.device.xwing_seed()) else {
            let Some(answer) = self.take_item(&remote, &item).await else {
                return Ok(());
            };
            // Within the span it goes back at once; otherwise it waits to
            // be handed over later.
            if !self.items_sent.admit(Instant::now()) {
                self.device.keep_answer(remote, answer).await;
                return Ok(());
            }
            #[cfg(test)]
            if hooks::has(&hooks::CLOSE_BEFORE_ANSWER, &me) {
                self.connection.close(Code::Done);
            }
            if let Err(error) = self.put_item(&remote, answer.clone()).await {
                self.device.keep_answer(remote, answer).await;
                return Err(error);
            }
            return Ok(());
        };
        if welcome.approver != remote {
            return Ok(());
        }
        self.device
            .welcome_counts()
            .received
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if !self.welcomes.put(welcome, item.len()) {
            return Ok(());
        }
        self.take_welcomes().await
    }

    /// Begins the checks of the welcomes waiting their turn, while fewer
    /// than [`CHECKING`] are being checked: the device takes each one
    /// unless it may not (admission.md, 3.10 Welcomes, "Taking a
    /// welcome"), which follows its space, attaches the space on this
    /// connection, and checks it beside the connection. A connection with
    /// no attach number left for it takes no welcome: those waiting are
    /// dropped, to come again on the next connection.
    async fn take_welcomes(&mut self) -> Result<()> {
        // An attach of a space the device forgot meanwhile is no attach:
        // its space's welcome is taken.
        self.end_unfollowed().await?;
        while let Some(welcome) = self
            .welcomes
            .next_within(self.session.attaches_left() as usize, self.to_offer.len())
        {
            let space = EventId(welcome.space);
            let attaching = self.to_offer.contains(&space) || self.carries(&space);
            let taken = if attaching {
                None
            } else {
                self.device
                    .take_received(&welcome, crate::received::Route::Member)
                    .await
                    .ok()
                    .flatten()
            };
            let Some(taken) = taken else {
                self.welcomes.done(&space);
                continue;
            };
            spawn_check(self.device.clone(), welcome, taken, self.incoming.clone());
            self.to_offer.push(space);
            Box::pin(self.offer_next()).await?;
        }
        Ok(())
    }

    /// A welcome's check settled its space. A space the device forgot for
    /// it leaves this connection: its attach ends (`done`), and it is
    /// offered no more. One the device holds for its application leaves it
    /// too, once its attach took what the other side offered on it, as while
    /// the check ran, or [`TAKE_OFFERED`] passed (admission.md, 3.10
    /// Welcomes, "A welcome held for the application"). Then the next
    /// welcome waiting its turn is taken.
    async fn on_checked(&mut self, space: EventId) -> Result<()> {
        if self.device.is_held(&space).await && self.attaches.values().any(|a| a.space == space) {
            self.draining.insert(space, Instant::now() + TAKE_OFFERED);
        }
        if !self.device.attachable(&space).await {
            self.to_offer.retain(|offered| *offered != space);
            self.end_unfollowed().await?;
        }
        #[cfg(test)]
        self.after_settle(space).await?;
        self.end_drained(space).await?;
        self.welcomes.done(&space);
        self.take_welcomes().await
    }

    /// Whether the connection takes what the other side sends of `space`:
    /// the device follows it as one of its own or for a welcome's check,
    /// or holds it for its application while its attach still takes what
    /// was offered, from the moment the check settled it
    /// ([`Self::on_checked`]).
    async fn takes(&self, space: &EventId) -> bool {
        if self.device.attachable(space).await {
            return true;
        }
        (self.draining.contains_key(space) || self.welcomes.checking.contains(space))
            && self.device.is_held(space).await
    }

    /// Ends the attach of `space`, held for the application, once it took
    /// what the other side offered: the device holds every head the other
    /// side last sent on it, or [`TAKE_OFFERED`] passed. Not for a space
    /// accepted meanwhile, whose attach goes on as any.
    async fn end_drained(&mut self, space: EventId) -> Result<()> {
        let Some(until) = self.draining.get(&space).copied() else {
            return Ok(());
        };
        let mut done = Instant::now() >= until || !self.device.is_held(&space).await;
        if !done {
            done = true;
            for state in self.attaches.values().filter(|a| a.space == space) {
                if !self.device.holds_offered(&state.sync).await {
                    done = false;
                }
            }
        }
        if done {
            self.draining.remove(&space);
            self.end_unfollowed().await?;
        }
        Ok(())
    }

    /// Takes the messages [`hooks::AFTER_SETTLE`] held back for `space`, as
    /// [`Self::on_sync`] would have.
    #[cfg(test)]
    async fn after_settle(&mut self, space: EventId) -> Result<()> {
        let (held, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.after_settle)
            .into_iter()
            .partition(|(of, _, _)| *of == space);
        self.after_settle = kept;
        for (_, attach, message) in held {
            if !self.takes(&space).await {
                return self.end_unfollowed().await;
            }
            let Some(remote) = self.session.remote_device().copied() else {
                return Ok(());
            };
            let Some(state) = self.attaches.get_mut(&attach) else {
                continue;
            };
            let received = self
                .device
                .sync_receive(&mut state.sync, Acknowledger::Member(remote.0), message)
                .await;
            match received {
                Ok(replies) => self.queue(attach, replies).await?,
                Err(error) => return self.attach_failed(attach, &space, error).await,
            }
        }
        Ok(())
    }

    /// Sends units.md's messages on an attach's sync stream, or keeps them
    /// until the stream is open.
    async fn queue(
        &mut self,
        attach: u32,
        messages: Vec<frasil_units::messages::SyncMessage>,
    ) -> Result<()> {
        // Chunks that answer `ObjectWant` travel on an object stream of
        // their own; a snapshot's follow its `SnapshotOffer` on the sync
        // stream, so that the receiver knows their objects.
        let offers = messages
            .iter()
            .any(|m| matches!(m.message, UnitMessage::SnapshotOffer { .. }));
        let (chunks, messages): (Vec<_>, Vec<_>) = if offers {
            (Vec::new(), messages)
        } else {
            messages
                .into_iter()
                .partition(|m| matches!(m.message, UnitMessage::ObjectChunks { .. }))
        };
        if !chunks.is_empty() {
            self.send_object(attach, chunks);
        }
        let Some(state) = self.attaches.get_mut(&attach) else {
            return Ok(());
        };
        #[cfg(test)]
        if messages
            .iter()
            .any(|m| matches!(m.message, UnitMessage::Ack { .. }))
        {
            hooks::add(&hooks::ACKS_SENT, (self.device.device_id(), state.space));
        }
        for message in messages {
            state.queued.push(sync_frame(attach, &message));
        }
        self.flush(attach).await
    }

    /// One object transfer, on an object stream the sender opens
    /// (transport.md, "Sync, head statements, list events and adapter
    /// sync"), sent beside the driver so that sync does not wait for it.
    fn send_object(&self, attach: u32, chunks: Vec<frasil_units::messages::SyncMessage>) {
        let connection = self.connection.clone();
        tokio::spawn(async move {
            let scope = Scope::Attach(attach.into());
            let Ok(mut sender) = connection.open_object(scope).await else {
                return;
            };
            for chunk in chunks {
                let frame = Sync {
                    scope,
                    message: chunk.encode(),
                }
                .encode();
                if sender.send(&frame).await.is_err() {
                    return;
                }
            }
            let _ = sender.finish();
        });
    }

    /// Sends what waits on an attach's sync stream, within a close's
    /// deadline, as on the control stream.
    async fn flush(&mut self, attach: u32) -> Result<()> {
        if self.flush_by(attach, self.close_deadline).await? {
            Ok(())
        } else {
            Err(connection_error("the close's time ran out"))
        }
    }

    /// Sends what waits on an attach's sync stream, each send by `deadline`
    /// when there is one: `false` when the time ran out first, and what
    /// was not sent then is dropped.
    async fn flush_by(
        &mut self,
        attach: u32,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<bool> {
        #[cfg(test)]
        let stalls =
            deadline.is_some() && hooks::has(&hooks::SYNC_SEND_STALLS, &self.device.device_id());
        let Some(state) = self.attaches.get_mut(&attach) else {
            return Ok(true);
        };
        let Some(sender) = state.sender.as_mut() else {
            return Ok(true);
        };
        for message in std::mem::take(&mut state.queued) {
            let sent = async {
                #[cfg(test)]
                if stalls {
                    std::future::pending::<()>().await;
                }
                sender.send(&message).await
            };
            match deadline {
                None => sent.await.map_err(connection_error)?,
                Some(deadline) => match tokio::time::timeout_at(deadline, sent).await {
                    Ok(sent) => sent.map_err(connection_error)?,
                    Err(_) => return Ok(false),
                },
            }
        }
        Ok(true)
    }

    /// A message of an attach's sync stream.
    async fn on_sync(&mut self, attach: u32, message: &Message) -> Result<()> {
        if message.kind != MessageType::Sync {
            return Ok(());
        }
        let Ok(sync) = Sync::read(message, ConnectionKind::Member) else {
            self.fail(Code::Malformed);
            return Ok(());
        };
        if sync.scope != Scope::Attach(attach.into()) {
            self.fail(Code::Malformed);
            return Ok(());
        }
        let Some(space) = self.attaches.get(&attach).map(|state| state.space) else {
            return Ok(());
        };
        if !self.takes(&space).await {
            return self.end_unfollowed().await;
        }
        if self
            .attaches
            .get(&attach)
            .is_some_and(|state| state.remote_detached)
        {
            return self.on_last_ack(attach, space, &sync.message).await;
        }
        let Some(state) = self.attaches.get_mut(&attach) else {
            return Ok(());
        };
        // Before the roster check: kept, and taken by its outcome's rule.
        if state.local == Local::Pending {
            let held: usize = state.early.iter().map(|early| early.bytes.len()).sum();
            if state.early.len() < EARLY_MESSAGES
                && held.saturating_add(message.bytes.len()) <= EARLY_BYTES
            {
                state.early.push(message.clone());
            }
            return Ok(());
        }
        let Some(remote) = self.session.remote_device().copied() else {
            return Ok(());
        };
        #[cfg(test)]
        if hooks::has(&hooks::SYNC_AFTER_REMOVAL, &self.device.device_id())
            && matches!(
                self.device.standing(&space, &remote).await,
                Standing::Ended(_)
            )
        {
            return Ok(());
        }
        let Ok(Some(units_message)) = crate::intake::read_sync(&sync.message) else {
            return Ok(());
        };
        // The space a message names is the attach's (transport.md, "Sync,
        // head statements, list events and adapter sync").
        if units_message.space != state.space {
            self.fail(Code::Malformed);
            return Ok(());
        }
        if let frasil_units::messages::Message::Statement { statements } = &units_message.message {
            // Statements are gossip: taken from an admitted attach only.
            // The heads of the other device's statements this device lacks
            // are asked of it first (units.md, 3.13 "Head statements").
            if state.local == Local::Admitted {
                let space = state.space;
                #[cfg(test)]
                self.forget_at(attach, "statement").await;
                let Some(state) = self.attaches.get_mut(&attach) else {
                    return Ok(());
                };
                let stated = match self.device.take_statements(&space, statements).await {
                    Ok(_) => self.device.sync_stated(&mut state.sync, &remote).await,
                    Err(error) => Err(error),
                };
                return match stated {
                    Ok(wants) => self.queue(attach, wants).await,
                    Err(error) => self.attach_failed(attach, &space, error).await,
                };
            }
            return Ok(());
        }
        // Before this side admits the other, it takes only what it fetches
        // from a device in probation (transport.md, "The roster check"):
        // nothing that acts on trust in the sender, such as an
        // acknowledgement, an object or a snapshot it did not ask for.
        let units_message =
            if state.local == Local::Admitted || asked_snapshot(&state.sync, &units_message) {
                units_message
            } else {
                let Some(taken) = taken_before_admission(units_message) else {
                    return Ok(());
                };
                taken
            };
        #[cfg(test)]
        let me = self.device.device_id();
        #[cfg(test)]
        if matches!(units_message.message, UnitMessage::Events { .. })
            && hooks::has(&hooks::EVENTS_AFTER_DETACH, &(me, remote))
        {
            self.held_events.push((attach, message.clone()));
            return Ok(());
        }
        #[cfg(test)]
        if matches!(units_message.message, UnitMessage::Events { .. })
            && hooks::has(&hooks::DROP_EVENTS, &(me, remote))
        {
            return Ok(());
        }
        let heads = matches!(units_message.message, UnitMessage::Heads { .. });
        #[cfg(test)]
        if let UnitMessage::Ack { heads } = &units_message.message {
            hooks::add(&hooks::ACKS_TAKEN, (me, remote, heads.clone()));
        }
        #[cfg(test)]
        let units_message = {
            let mut units_message = units_message;
            if let UnitMessage::Events { events } = &mut units_message.message
                && self.device.is_checking(&space).await
            {
                let (later, now): (Vec<_>, Vec<_>) =
                    std::mem::take(events).into_iter().partition(|event| {
                        crate::intake::read_event(event)
                            .is_ok_and(|event| hooks::has(&hooks::AFTER_SETTLE, &(me, event.id())))
                    });
                *events = now;
                if !later.is_empty() {
                    self.after_settle.push((
                        space,
                        attach,
                        frasil_units::messages::SyncMessage {
                            space,
                            message: UnitMessage::Events { events: later },
                        },
                    ));
                }
            }
            units_message
        };
        #[cfg(test)]
        self.forget_at(attach, "sync").await;
        let Some(state) = self.attaches.get_mut(&attach) else {
            return Ok(());
        };
        if let Local::Probation(probation) = &mut state.local
            && let frasil_units::messages::Message::Events { events } = &units_message.message
        {
            probation.received(events.len() as u64);
        }
        let received = self
            .device
            .sync_receive(
                &mut state.sync,
                Acknowledger::Member(remote.0),
                units_message,
            )
            .await;
        let replies = match received {
            Ok(replies) => replies,
            Err(error) => return self.attach_failed(attach, &space, error).await,
        };
        #[cfg(test)]
        if heads
            && state.local == Local::Admitted
            && state.remote_admitted
            && !replies
                .iter()
                .any(|reply| matches!(reply.message, UnitMessage::Ack { .. }))
        {
            hooks::add(&hooks::HELD_BACK, (me, remote));
        }
        self.queue(attach, replies).await?;
        // What the other side listed: the attach's source entry lists it.
        if heads {
            self.note_source(attach).await;
        }
        self.end_drained(space).await
    }

    /// The device placed events: live delivery to each attach of the
    /// space, and the re-check.
    async fn on_notice(&mut self, notice: Notice) -> Result<()> {
        #[cfg(test)]
        if self.notice_before_removal(&notice).await {
            let early = Notice {
                space: notice.space,
                placed: Vec::new(),
                withdrawn: Vec::new(),
                wanted: Vec::new(),
            };
            Box::pin(self.on_notice(early)).await?;
        }
        self.hand_welcomes().await?;
        self.hand_leaves().await?;
        // A space held for the application, its attach ending or gone:
        // nothing goes for it (admission.md, 3.10 Welcomes, "A welcome
        // held for the application").
        if self.device.is_held(&notice.space).await && !self.takes(&notice.space).await {
            return self.end_unfollowed().await;
        }
        // Events of a space the connection does not carry, as when the
        // device joins a space or admits the other device to one: the next
        // tick looks again for spaces it shares with the other device.
        if !notice.placed.is_empty() && !self.carries(&notice.space) {
            self.shared_due = true;
        }
        let attaches: Vec<u32> = self
            .attaches
            .iter()
            .filter(|(_, a)| a.space == notice.space)
            .map(|(n, _)| *n)
            .collect();
        // In an unhosted space only a member can tell a device of its
        // removal: the space events placed go on each attach before the
        // re-check, so that one whose membership they end receives them
        // before its `Detach` (ext-unhosted-spaces.md, "Leaving"). A
        // re-check that detaches such a device sends it first what else it
        // lacks ([`Self::tell_removal`]).
        let told = if notice.placed.is_empty() || !self.device.is_unhosted(&notice.space).await {
            Vec::new()
        } else {
            self.device
                .space_events_of(&notice.space, &notice.placed)
                .await
        };
        for attach in attaches {
            #[cfg(test)]
            if !told.is_empty() {
                self.forget_at(attach, "told").await;
            }
            if !told.is_empty()
                && let Some(state) = self.attaches.get_mut(&attach)
                && state.started
                && !state.remote_detached
            {
                match self.device.sync_offer(&mut state.sync, &told).await {
                    Ok(messages) => self.queue(attach, messages).await?,
                    Err(error) => {
                        self.attach_failed(attach, &notice.space, error).await?;
                        continue;
                    }
                }
            }
            if self
                .attaches
                .get(&attach)
                .is_some_and(|state| state.remote_detached)
            {
                continue;
            }
            self.recheck(attach).await?;
            let Some(state) = self.attaches.get_mut(&attach) else {
                continue;
            };
            if !state.started {
                continue;
            }
            #[cfg(test)]
            self.forget_at(attach, "offer").await;
            let Some(state) = self.attaches.get_mut(&attach) else {
                continue;
            };
            let rest: Vec<EventId> = notice
                .placed
                .iter()
                .filter(|id| !told.contains(id))
                .copied()
                .collect();
            let offered = match self.device.sync_offer(&mut state.sync, &rest).await {
                Ok(mut messages) if !notice.wanted.is_empty() => self
                    .device
                    .sync_want(&mut state.sync, &notice.wanted)
                    .await
                    .map(|wants| {
                        messages.extend(wants);
                        messages
                    }),
                offered => offered,
            };
            match offered {
                Ok(messages) => self.queue(attach, messages).await?,
                Err(error) => {
                    self.attach_failed(attach, &notice.space, error).await?;
                    continue;
                }
            }
            // Heads the other side sent that the device placed now, from
            // any route.
            self.acknowledge(attach).await?;
            self.state_heads(attach).await?;
        }
        #[cfg(test)]
        if let Some(message) = self.held_detach.take() {
            let _ = self.incoming.send(Incoming::Control(Ok(Some(message))));
        }
        #[cfg(test)]
        self.release_admits_for_removal().await;
        Ok(())
    }

    /// An object became whole at the device: each admitted attach of its
    /// space notes it, and announces it on the next tick if the device
    /// still holds it whole then (units.md, "Sync", sources between
    /// members). An attach not admitted yet announces every object held
    /// whole once it is.
    fn on_whole(&mut self, space: EventId, locator: frasil_adapter::Locator) {
        for state in self.attaches.values_mut() {
            if state.space == space && state.local == Local::Admitted {
                state.sync.note_whole(&[locator]);
            }
        }
    }

    /// Announces every object held whole again on each admitted attach,
    /// as after the admission, when some objects that became whole were
    /// not heard of: at most once per `reannounce_interval`.
    async fn announce_all(&mut self) -> Result<()> {
        if !self.reannounce.take(Instant::now()) {
            return Ok(());
        }
        let attaches: Vec<(u32, EventId)> = self
            .attaches
            .iter()
            .filter(|(_, a)| a.local == Local::Admitted)
            .map(|(n, a)| (*n, a.space))
            .collect();
        for (attach, space) in attaches {
            let have = self.device.whole_objects_have(&space).await;
            self.queue(attach, have).await?;
        }
        Ok(())
    }

    /// `ObjectHave` on each attach for the objects that became whole since
    /// its last tick, and not announced with the units that name them.
    async fn announce_whole(&mut self) -> Result<()> {
        let attaches: Vec<u32> = self.attaches.keys().copied().collect();
        for attach in attaches {
            let Some(state) = self.attaches.get_mut(&attach) else {
                continue;
            };
            let have = self.device.sync_announce(&mut state.sync).await;
            self.queue(attach, have).await?;
        }
        Ok(())
    }

    /// The device's requests for chunks changed: each attach asks the
    /// other side for those of its space made since, of objects it
    /// announced (units.md, "Sync", objects).
    async fn on_requests(&mut self) -> Result<()> {
        let attaches: Vec<u32> = self
            .attaches
            .iter()
            .filter(|(_, a)| a.started)
            .map(|(n, _)| *n)
            .collect();
        for attach in attaches {
            let Some(state) = self.attaches.get_mut(&attach) else {
                continue;
            };
            let wants = self.device.want_requests(&mut state.sync, true).await;
            self.queue(attach, wants).await?;
        }
        Ok(())
    }

    /// A few seconds passed: each attach gives up the chunks it awaited
    /// too long with no answer, and asks for what it has yet to ask for
    /// (units.md, "Sync", objects).
    async fn on_waited(&mut self) -> Result<()> {
        let attaches: Vec<u32> = self
            .attaches
            .iter()
            .filter(|(_, a)| a.started)
            .map(|(n, _)| *n)
            .collect();
        for attach in attaches {
            let Some(state) = self.attaches.get_mut(&attach) else {
                continue;
            };
            let wants = self
                .device
                .sync_waited(&mut state.sync, crate::fetch::AWAIT_TICK)
                .await;
            self.queue(attach, wants).await?;
        }
        Ok(())
    }

    /// Sends an outer frame on every admitted attach of its space, lossy
    /// (transport.md, "Priority and the lossy channel"). A frame that does
    /// not go is dropped. A targeted ephemeral message goes only on
    /// connections whose device is a target or that relay
    /// (ext-ephemeral.md, 3.1 Sending): this device knows of no member that
    /// relays, so it goes here only when the other device is a target.
    #[cfg(feature = "ephemeral")]
    async fn send_ephemeral(&mut self, outgoing: OutgoingFrame) {
        let crate::ephemeral::OutgoingFrame {
            space,
            frame,
            targets,
        } = outgoing;
        if let Some(targets) = targets {
            let target = self
                .session
                .remote_device()
                .is_some_and(|remote| targets.contains(remote));
            if !target {
                return;
            }
        }
        let attaches: Vec<u32> = self
            .attaches
            .iter()
            .filter(|(_, a)| a.space == space && a.local == Local::Admitted)
            .map(|(n, _)| *n)
            .collect();
        for attach in attaches {
            #[cfg(test)]
            if let Some(remote) = self.session.remote_device() {
                hooks::ephemeral_sent(self.device.device_id(), *remote, &frame);
            }
            let message = frasil_transport::messages::Ephemeral {
                scope: Scope::Attach(attach.into()),
                frame: frame.clone(),
                origin: None,
            }
            .encode();
            let _ = self.connection.send_lossy(&message).await;
        }
    }

    #[cfg(not(feature = "ephemeral"))]
    #[allow(clippy::unused_async)]
    async fn send_ephemeral(&mut self, outgoing: OutgoingFrame) {
        match outgoing {}
    }

    /// An `Ephemeral` message from the other device: taken on an admitted
    /// attach only, and dropped when the receiver's checks refuse it.
    #[cfg_attr(not(feature = "ephemeral"), allow(clippy::unused_async))]
    async fn on_ephemeral(&mut self, message: &Message) {
        let Ok(ephemeral) =
            frasil_transport::messages::Ephemeral::read(message, ConnectionKind::Member)
        else {
            return;
        };
        let Scope::Attach(attach) = ephemeral.scope else {
            return;
        };
        let Some(state) = u32::try_from(attach)
            .ok()
            .and_then(|attach| self.attaches.get(&attach))
        else {
            return;
        };
        #[cfg(feature = "ephemeral")]
        if state.local == Local::Admitted {
            let space = state.space;
            let delivery = frasil_ephemeral::replay::Delivery {
                connection: self.ephemeral_connection,
                origin: None,
            };
            let _ = self
                .device
                .receive_ephemeral(space, &ephemeral.frame, delivery)
                .await;
        }
        #[cfg(not(feature = "ephemeral"))]
        let _ = (state, ephemeral.frame);
    }

    /// Sends this device's head statement on an admitted attach when its
    /// heads changed since the last one, at most once per
    /// `gossip_interval`.
    async fn state_heads(&mut self, attach: u32) -> Result<()> {
        let Some(state) = self.attaches.get(&attach) else {
            return Ok(());
        };
        if state.local != Local::Admitted || !state.started {
            return Ok(());
        }
        let space = state.space;
        let Ok((signed, heads)) = self.device.head_statement(&space).await else {
            return Ok(());
        };
        let Some(state) = self.attaches.get_mut(&attach) else {
            return Ok(());
        };
        let due = match &state.stated {
            None => true,
            Some((at, last)) => {
                *last != heads && at.elapsed() >= crate::statements::gossip_interval()
            }
        };
        if !due {
            return Ok(());
        }
        state.stated = Some((Instant::now(), heads));
        self.queue(
            attach,
            vec![frasil_units::messages::SyncMessage {
                space,
                message: frasil_units::messages::Message::Statement {
                    statements: vec![signed],
                },
            }],
        )
        .await
    }

    /// The re-check (transport.md, "Order on a connection, and the
    /// re-check"): a device now out is detached at once; a device that
    /// learns it was removed itself detaches every attach of the space.
    async fn recheck(&mut self, attach: u32) -> Result<()> {
        let Some(space) = self.attaches.get(&attach).map(|a| a.space) else {
            return Ok(());
        };
        // An attach not proved yet takes its verdict once proved.
        if self.session.state(attach).is_none() {
            return Ok(());
        }
        let me = self.device.device_id();
        let standing = self.device.standing(&space, &me).await;
        if matches!(standing, Standing::Ended(_)) && self.stays_for_removal(attach, &space).await {
            return Ok(());
        }
        if matches!(standing, Standing::Ended(_) | Standing::Forked) {
            // In an unhosted space only a member can tell the others of a
            // removal, and this device stores its own: each space event the
            // other side lacks goes on the attach before this device
            // detaches itself, whichever notice led to this re-check
            // (ext-unhosted-spaces.md, 3.6 Leaving).
            if matches!(standing, Standing::Ended(_)) && self.device.is_unhosted(&space).await {
                self.tell_removal(attach).await?;
                if self.failed.contains(&attach) {
                    return Ok(());
                }
            }
            let events = self.apply(attach, SELF_REMOVED).await?;
            self.handle(events).await?;
            return Ok(());
        }
        let Some(remote) = self.session.remote_device().copied() else {
            return Ok(());
        };
        let events = self.check(attach, &remote).await?;
        self.handle(events).await?;
        Ok(())
    }

    /// A sync message of an attach of an unhosted space the other side
    /// detached ([`Self::takes_after_detach`]): only an `Ack`, which makes
    /// this device's own removal durable, and `Events`, which carry the
    /// removal another device signed, count (ext-unhosted-spaces.md,
    /// "Leaving"). The events are judged as any.
    async fn on_last_ack(&mut self, attach: u32, space: EventId, message: &[u8]) -> Result<()> {
        let Some(remote) = self.session.remote_device().copied() else {
            return Ok(());
        };
        let Ok(Some(units)) = crate::intake::read_sync(message) else {
            return Ok(());
        };
        if units.space != space {
            return Ok(());
        }
        #[cfg(test)]
        self.forget_at(attach, "last_ack").await;
        let taken = match units.message {
            frasil_units::messages::Message::Ack { heads } => {
                self.device
                    .acknowledge(space, Acknowledger::Member(remote.0), &heads)
                    .await
            }
            frasil_units::messages::Message::Events { events } => {
                #[cfg(test)]
                if hooks::has(&hooks::DROP_EVENTS, &(self.device.device_id(), remote)) {
                    return Ok(());
                }
                self.device.ingest(space, events).await.map(|_| ())
            }
            _ => Ok(()),
        };
        match taken {
            Ok(()) => Ok(()),
            Err(error) => self.attach_failed(attach, &space, error).await,
        }
    }

    /// Whether an attach of an unhosted space stays although this device
    /// was removed: it removed itself, and no member the space still
    /// grants holds the removal yet. The attach stays until one has
    /// acknowledged it, and for at most [`LEAVING_HOLD`]
    /// (ext-unhosted-spaces.md, "Leaving"). A removal by another device
    /// detaches at once, as in any space.
    async fn stays_for_removal(&mut self, attach: u32, space: &EventId) -> bool {
        if !self.device.is_unhosted(space).await
            || !self.device.is_leaving(space).await
            || self.device.removal_held(space).await
        {
            return false;
        }
        let Some(state) = self.attaches.get_mut(&attach) else {
            return false;
        };
        let since = *state.leaving.get_or_insert_with(Instant::now);
        since.elapsed() < LEAVING_HOLD
    }

    /// Whether an attach of `space` that the other side detached with
    /// `code` stays to take what its sync stream still carries: in an
    /// unhosted space, while this device is leaving and no member holds
    /// its removal yet, for the `Ack` of it, or when the other side ended
    /// this device's membership, which this device has yet to learn of,
    /// for the removal (ext-unhosted-spaces.md, "Leaving").
    async fn takes_after_detach(&self, space: &EventId, code: Code) -> bool {
        if !self.device.is_unhosted(space).await {
            return false;
        }
        if self.device.is_leaving(space).await {
            return !self.device.removal_held(space).await;
        }
        let me = self.device.device_id();
        code == Code::MembershipEnded
            && !matches!(self.device.standing(space, &me).await, Standing::Ended(_))
    }

    /// Whether an attach the other side detached, kept since `since` to
    /// take what its sync stream still carries, ends: a leaving device's
    /// once a member holds its removal, or [`LEAVING_HOLD`] after; another
    /// device's once it learned of its removal, or [`LEAVING_LINGER`]
    /// after.
    async fn remote_detach_ends(&self, space: &EventId, since: Option<Instant>) -> bool {
        let waited = since.map_or(Duration::MAX, |since| since.elapsed());
        if self.device.is_leaving(space).await {
            return self.device.removal_held(space).await || waited >= LEAVING_HOLD;
        }
        let me = self.device.device_id();
        matches!(self.device.standing(space, &me).await, Standing::Ended(_))
            || waited >= LEAVING_LINGER
    }

    /// After this side failed on a connection the other end closed with
    /// `done`, as a send that found it closed: takes the leave requests and
    /// acknowledgements the other side handed over before it closed, which
    /// the control stream still gives (transport.md, 3.14 Mailboxes, "Over
    /// a member connection"), such as the acknowledgement an administering
    /// device hands over just before it closes a connection on which it has
    /// nothing left to attach (admission.md, 3.17 Leave requests, "The
    /// answer"). Nothing is taken after a close with another code, or once
    /// this side closed the connection or a reader of it failed.
    ///
    /// The session reads each control message as it would have: the other
    /// side's `Identify`, which may still wait there when this side failed
    /// first, verifies before the items after it are taken, and a message
    /// that fails the session's checks ends the taking. A welcome is not
    /// taken: its check attaches its space on the connection (admission.md,
    /// 3.10 Welcomes, "Taking a welcome"), and its signer hands it over
    /// again on the next one. An answer a request makes is kept for a later
    /// connection. Nothing else is done and nothing is sent.
    async fn take_items_left(&mut self) {
        if self.faulted {
            return;
        }
        let closed = tokio::select! {
            biased;
            closed = self.connection.closed() => closed,
            () = std::future::ready(()) => return,
        };
        let frasil_iroh::Error::ClosedByPeer(code) = closed else {
            return;
        };
        if Code::from_number(code) != Some(Code::Done) {
            return;
        }
        while let Some(incoming) = self.inbox.recv().await {
            match incoming {
                Incoming::Control(Ok(Some(message))) => {
                    let Ok(events) = self.session.receive(&message) else {
                        return;
                    };
                    for event in events {
                        if let Event::Other(message) = event
                            && message.kind == MessageType::MailboxPut
                        {
                            // Nothing is sent: an answer is kept.
                            let _ = self.take_put_left(&message, false).await;
                        }
                    }
                }
                // The control stream ended: nothing more is left.
                Incoming::Control(_) => return,
                Incoming::Stream(Err(frasil_iroh::Error::Protocol(_)))
                | Incoming::Sync(_, Err(frasil_iroh::Error::Protocol(_))) => return,
                _ => {}
            }
        }
    }

    /// A `MailboxPut` the other side handed over on the control stream of
    /// a connection that is closing ([`Self::read_left`]) or that the other
    /// end closed with `done` ([`Self::take_items_left`]): an item other
    /// than a welcome is taken as over a live connection, unless this side
    /// takes nothing more of the connection ([`Self::takes_more`]). Its
    /// answer goes back when `send` and the span has room, as over a live
    /// connection, and is otherwise kept for a later one, as is one whose
    /// send fails or does not end within the close's deadline.
    ///
    /// # Errors
    ///
    /// The send's failure.
    async fn take_put_left(&mut self, message: &Message, send: bool) -> Result<()> {
        let Some((remote, item)) = self.own_item(message) else {
            return Ok(());
        };
        let me = self.device.device_id();
        if Welcome::open(&item, &me, self.device.xwing_seed()).is_ok() || !self.takes_more().await {
            return Ok(());
        }
        let Some(answer) = self.take_item(&remote, &item).await else {
            return Ok(());
        };
        if !send || !self.items_sent.admit(Instant::now()) {
            self.device.keep_answer(remote, answer).await;
            return Ok(());
        }
        #[cfg(test)]
        if hooks::has(&hooks::CLOSE_BEFORE_ANSWER, &me) {
            self.connection.close(Code::Done);
        }
        if let Err(error) = self.put_item(&remote, answer.clone()).await {
            self.device.keep_answer(remote, answer).await;
            return Err(error);
        }
        Ok(())
    }

    /// Whether this side still takes what the other side hands over on
    /// the connection (transport.md, 3.14 Mailboxes, "Over a member
    /// connection"): not once a check this side made of what it sent
    /// failed, nor once the connection closed with a code other than
    /// `done`, which the other end gives, or this end for a failed check.
    async fn takes_more(&self) -> bool {
        if self.faulted {
            return false;
        }
        tokio::select! {
            biased;
            closed = self.connection.closed() => match closed {
                frasil_iroh::Error::ClosedByPeer(code) => Code::from_number(code) == Some(Code::Done),
                frasil_iroh::Error::ClosedLocally => false,
                _ => true,
            },
            () = std::future::ready(()) => true,
        }
    }

    /// A stream the other side opened while the connection closes: it is
    /// read, as any, and what it carries is left unused, so that the other
    /// side's sends on it do not fail before the close (a receiver dropped
    /// unread asks the other side to stop sending).
    fn read_unused(&self, stream: Stream) {
        match stream {
            Stream::Sync {
                scope: Scope::Attach(attach),
                receiver,
                ..
            }
            | Stream::Object {
                scope: Scope::Attach(attach),
                receiver,
            } => {
                if let Ok(attach) = u32::try_from(attach) {
                    spawn_sync(attach, receiver, self.incoming.clone());
                }
            }
            #[cfg(feature = "ephemeral")]
            Stream::Ephemeral { receiver } => spawn_ephemeral(receiver, self.incoming.clone()),
            _ => {}
        }
    }

    /// At a close with `done`, reads what the other side sent on the
    /// control stream until `deadline` (transport.md, 3.16 The iroh
    /// binding), and takes the items other than welcomes it handed over
    /// for this device's mailbox ([`Self::take_put_left`]), sending their
    /// answers back when `send`. The session reads each message as it would
    /// have, and one that fails its checks closes the connection as
    /// [`Self::fail`] does. An item already being taken when the deadline
    /// passes is taken to its end; no other is taken after it.
    ///
    /// With `send`, this side's half of the control stream is still open:
    /// the other side's `Detach` ends the reading, since it closes too and
    /// waits for this side's end of the stream, and an `Offer` of the other
    /// side's, which crossed the `Detach` that detached the last attach, is
    /// answered as on a live connection ([`Self::handle`]). When that
    /// attaches a space, the connection carries an attach again and the
    /// reading ends with [`Left::Resumed`]; a refusal goes back, and the
    /// reading goes on. A welcome's check that settles meanwhile is taken
    /// up again then, as on a live connection ([`Self::on_checked`]), so
    /// that its turn on the connection ends; no welcome is taken before.
    async fn read_left(&mut self, deadline: tokio::time::Instant, send: bool) -> Left {
        let mut settled = Vec::new();
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Left::Late;
            }
            let incoming = match tokio::time::timeout_at(deadline, self.inbox.recv()).await {
                Ok(Some(incoming)) => incoming,
                Ok(None) => return Left::Lost,
                Err(_) => return Left::Late,
            };
            match incoming {
                Incoming::Control(Ok(Some(message))) => {
                    let kind = message.kind;
                    let events = match self.session.receive(&message) {
                        Ok(events) => events,
                        Err(closed) => {
                            self.fail(closed.code);
                            return Left::Failed;
                        }
                    };
                    if send && kind == MessageType::Offer {
                        if Box::pin(self.handle(events)).await.is_err() {
                            return Left::Lost;
                        }
                        if self
                            .attaches
                            .keys()
                            .any(|attach| self.session.state(*attach).is_some())
                        {
                            for space in settled {
                                let _ = self.incoming.send(Incoming::Checked(space));
                            }
                            return Left::Resumed;
                        }
                        continue;
                    }
                    for event in events {
                        if let Event::Other(message) = event
                            && message.kind == MessageType::MailboxPut
                            && self.take_put_left(&message, send).await.is_err()
                        {
                            return Left::Lost;
                        }
                    }
                    if send && kind == MessageType::Detach {
                        return Left::Closing;
                    }
                }
                Incoming::Control(Ok(None)) => return Left::Ended,
                Incoming::Control(Err(_)) => return Left::Lost,
                Incoming::Checked(space) => settled.push(space),
                Incoming::Stream(Ok(stream)) => self.read_unused(stream),
                Incoming::Stream(Err(error)) | Incoming::Sync(_, Err(error)) => {
                    self.reader_failed(&error);
                    if self.faulted {
                        return Left::Failed;
                    }
                }
                _ => {}
            }
        }
    }

    /// Closes the connection for a failure of the other side's, with its
    /// `code`.
    fn fail(&mut self, code: Code) {
        self.faulted = true;
        self.connection.close(code);
    }

    /// A reader of the connection ended with `error`: one that failed a
    /// check closed the connection, as [`Self::fail`] does.
    fn reader_failed(&mut self, error: &frasil_iroh::Error) {
        if matches!(error, frasil_iroh::Error::Protocol(_)) {
            self.faulted = true;
        }
    }

    /// Closes the connection with a normal close's `code`, within
    /// [`CLOSE_WAIT`] (transport.md, 3.16 The iroh binding), unless the
    /// close is called off: `false` then, and the connection carries on. A
    /// QUIC close drops what was sent and not yet acknowledged, and what
    /// was received and not yet read, such as the leave request a leaver
    /// hands over just as an administering device that holds it out
    /// detaches the last attach, or the acknowledgement that answers it
    /// (admission.md, 3.17 Leave requests, "The answer"). So, once the
    /// other side's `Identify` has verified:
    ///
    /// - When this side detached the last attach, it first reads what the
    ///   other side sends on the control stream, answering the requests it
    ///   hands over, until the other side ends its side of the stream or
    ///   sends a `Detach` of its own ([`Self::read_left`]). It then ends
    ///   its own side and waits for the other side to acknowledge all it
    ///   sent there, and after a `Detach` of the other side's reads on
    ///   until the other side ends its side. An offer of the other side's
    ///   read in the first step that attaches a space calls the close off.
    ///   When the close waited after this side's `Detach`, as in an
    ///   unhosted space ([`Self::lingers`]), and the other side's `Detach`
    ///   that crossed it was read meanwhile, the first step is over before
    ///   the close begins ([`Driver::crossed`]).
    /// - When the other side's `Detach` detached the last attach, or this
    ///   side has nothing attached or offered once the other side refused
    ///   its last offer, this side ends its side of the stream at once, and
    ///   reads the other's, taking what it hands over and keeping the
    ///   answers for a later connection, until the other side ends it.
    ///
    /// Each step ends early when the connection is lost or the deadline
    /// passes; every send in them ends by the deadline too
    /// ([`Self::send_control`]). A failed check of what the other side
    /// sent closes the connection with its code instead, and so does one
    /// that failed before: nothing more is taken then. Before the other
    /// side's `Identify`, nothing it sends could be taken: this side ends
    /// its side of the stream and waits for it to be acknowledged.
    async fn close_done(&mut self, code: Code) -> bool {
        let deadline = tokio::time::Instant::now() + CLOSE_WAIT;
        self.closed = true;
        self.close_deadline = Some(deadline);
        self.closing.store(true, Ordering::Relaxed);
        #[cfg(test)]
        hooks::CLOSES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((self.device.device_id(), Instant::now()));
        // A device closes only once it holds its removal, or no longer
        // waits for it: a `Detach` held back for it is read now.
        #[cfg(test)]
        if let Some(message) = self.held_detach.take() {
            let _ = self.incoming.send(Incoming::Control(Ok(Some(message))));
        }
        #[cfg(test)]
        if hooks::has(&hooks::NEVER_END, &self.device.device_id()) {
            let _ = self.connection.closed().await;
            return true;
        }
        #[cfg(test)]
        if hooks::has(&hooks::FAILED_AT_CLOSE, &self.device.device_id()) {
            tokio::time::sleep(Duration::from_millis(200)).await;
            self.fail(Code::Malformed);
        }
        #[cfg(test)]
        if hooks::has(&hooks::FULL_SEND_WINDOW, &self.device.device_id()) {
            while self.items_sent.admit(Instant::now()) {}
        }
        if self.session.remote_device().is_none() {
            let _ = tokio::time::timeout_at(deadline, self.control.end()).await;
        } else if self.closed_by_other {
            #[cfg(test)]
            self.stream_at_close().await;
            let _ = self.control.finish();
            if self.read_left(deadline, false).await == Left::Failed {
                return true;
            }
        } else {
            // The other side's `Detach` that crossed this side's was read
            // while the close waited: the first step is over.
            let left = if self.crossed {
                #[cfg(test)]
                hooks::add(&hooks::CLOSED_CROSSED, self.device.device_id());
                Left::Closing
            } else {
                #[cfg(test)]
                if hooks::has(&hooks::READ_AFTER_CLOSE, &self.device.device_id()) {
                    let _ = self.connection.closed().await;
                }
                #[cfg(test)]
                if hooks::has(&hooks::READ_LATE, &self.device.device_id()) {
                    tokio::time::sleep_until(deadline).await;
                }
                self.read_left(deadline, true).await
            };
            match left {
                Left::Resumed => {
                    self.closed = false;
                    self.close_deadline = None;
                    self.closing.store(false, Ordering::Relaxed);
                    return false;
                }
                Left::Failed => return true,
                Left::Lost => {
                    self.connection.close(code);
                    return true;
                }
                Left::Closing | Left::Ended | Left::Late => {}
            }
            let _ = tokio::time::timeout_at(deadline, self.control.end()).await;
            if left == Left::Closing && self.read_left(deadline, false).await == Left::Failed {
                return true;
            }
        }
        #[cfg(test)]
        let code = if hooks::has(&hooks::CLOSE_FAILED, &self.device.device_id()) {
            Code::Malformed
        } else {
            code
        };
        self.connection.close(code);
        true
    }

    /// [`hooks::DETACH_AFTER_REMOVAL`]: holds back a `Detach` read while
    /// the device does not hold its own removal from a space the connection
    /// carries, until the device next places events or begins to close the
    /// connection, when it is read again.
    #[cfg(test)]
    async fn holds_detach(&mut self, message: &Message) -> bool {
        let me = self.device.device_id();
        if message.kind != MessageType::Detach
            || self.held_detach.is_some()
            || !hooks::has(&hooks::DETACH_AFTER_REMOVAL, &me)
        {
            return false;
        }
        let spaces: Vec<EventId> = self.attaches.values().map(|state| state.space).collect();
        for space in spaces {
            if !matches!(self.device.standing(&space, &me).await, Standing::Ended(_)) {
                self.held_detach = Some(message.clone());
                return true;
            }
        }
        false
    }

    /// [`hooks::ADMIT_AFTER_HEADS`]: holds back an `Admit` of an attach on
    /// which no `Ack` waits yet, until one does.
    #[cfg(test)]
    fn holds_admit(&mut self, message: &Message) -> bool {
        if message.kind != MessageType::Admit
            || !hooks::has(&hooks::ADMIT_AFTER_HEADS, &self.device.device_id())
        {
            return false;
        }
        let Some(attach) = frasil_transport::messages::Admit::read(message)
            .ok()
            .and_then(|admit| u32::try_from(admit.attach).ok())
        else {
            return false;
        };
        if self
            .attaches
            .get(&attach)
            .is_none_or(|state| state.sync.acknowledgement_due())
        {
            return false;
        }
        self.held_admits.push((attach, message.clone()));
        true
    }

    /// [`hooks::ADMIT_AFTER_HEADS`]: the `Admit`s held back are read again
    /// once an `Ack` waits on their attach, or the attach is gone.
    #[cfg(test)]
    fn release_admits(&mut self) {
        let (due, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.held_admits)
            .into_iter()
            .partition(|(attach, _)| {
                self.attaches
                    .get(attach)
                    .is_none_or(|state| state.sync.acknowledgement_due())
            });
        self.held_admits = kept;
        for (_, message) in due {
            let _ = self.incoming.send(Incoming::Control(Ok(Some(message))));
        }
    }

    /// [`hooks::NOTICE_BEFORE_REMOVAL`]: whether `notice` places events of
    /// an unhosted space the connection carries that ended the other
    /// side's membership, or this device's.
    #[cfg(test)]
    async fn notice_before_removal(&self, notice: &Notice) -> bool {
        if notice.placed.is_empty()
            || !hooks::has(&hooks::NOTICE_BEFORE_REMOVAL, &self.device.device_id())
            || !self.carries(&notice.space)
            || !self.device.is_unhosted(&notice.space).await
        {
            return false;
        }
        let Some(remote) = self.session.remote_device().copied() else {
            return false;
        };
        let me = self.device.device_id();
        matches!(
            self.device.standing(&notice.space, &remote).await,
            Standing::Ended(_)
        ) || matches!(
            self.device.standing(&notice.space, &me).await,
            Standing::Ended(_)
        )
    }

    /// [`hooks::ADMIT_AFTER_REMOVAL`]: holds back the other side's `Admit`
    /// of an attach while this device does not hold the other side's
    /// removal from its space.
    #[cfg(test)]
    async fn holds_admit_for_removal(&mut self, message: &Message) -> bool {
        if message.kind != MessageType::Admit
            || !hooks::has(&hooks::ADMIT_AFTER_REMOVAL, &self.device.device_id())
        {
            return false;
        }
        let Some(attach) = frasil_transport::messages::Admit::read(message)
            .ok()
            .and_then(|admit| u32::try_from(admit.attach).ok())
        else {
            return false;
        };
        if self.removed_other(attach).await != Some(false) {
            return false;
        }
        self.removal_admits.push((attach, message.clone()));
        true
    }

    /// [`hooks::ADMIT_AFTER_REMOVAL`]: the `Admit`s held back are read
    /// again once this device holds the other side's removal, or the
    /// attach is gone, after a notice was taken.
    #[cfg(test)]
    async fn release_admits_for_removal(&mut self) {
        let mut kept = Vec::new();
        for (attach, message) in std::mem::take(&mut self.removal_admits) {
            if self.removed_other(attach).await == Some(false) {
                kept.push((attach, message));
            } else {
                let _ = self.incoming.send(Incoming::Control(Ok(Some(message))));
            }
        }
        self.removal_admits = kept;
    }

    /// Whether this device holds the other side's removal from the space
    /// of `attach`; `None` once the attach is gone.
    #[cfg(test)]
    async fn removed_other(&self, attach: u32) -> Option<bool> {
        let space = self.attaches.get(&attach)?.space;
        let remote = self.session.remote_device().copied()?;
        Some(matches!(
            self.device.standing(&space, &remote).await,
            Standing::Ended(_)
        ))
    }

    /// [`hooks::EVENTS_AFTER_DETACH`]: the `Events` held back on `attach`
    /// are read again, after the other side's `Detach` of it.
    #[cfg(test)]
    fn release_events(&mut self, attach: u32) {
        let (held, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.held_events)
            .into_iter()
            .partition(|(of, _)| *of == attach);
        self.held_events = kept;
        for (_, message) in held {
            let _ = self
                .incoming
                .send(Incoming::Sync(attach, Ok(Some(message))));
        }
    }

    /// [`hooks::STREAM_AT_CLOSE`]: the end the other side's `Detach`
    /// detached opens a stream as its close begins, sends on it twice, a
    /// while apart, and notes whether the second send went.
    #[cfg(test)]
    async fn stream_at_close(&mut self) {
        let me = self.device.device_id();
        if !hooks::has(&hooks::STREAM_AT_CLOSE, &me) {
            return;
        }
        // The space the other side's `Detach` detached.
        let Some(space) = self.declined.iter().next().copied() else {
            return;
        };
        let mut sync = member_sync(space);
        let Ok(messages) = self.device.sync_start(&mut sync).await else {
            return;
        };
        let Some(message) = messages.into_iter().next() else {
            return;
        };
        let frame = Sync {
            scope: Scope::Attach(0),
            message: message.encode(),
        }
        .encode();
        let Ok(mut sender) = self.connection.open_object(Scope::Attach(0)).await else {
            return;
        };
        let first = sender.send(&frame).await.is_ok();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let second = sender.send(&frame).await.is_ok();
        let _ = sender.finish();
        hooks::add(&hooks::STREAM_AT_CLOSE_SENT, (me, first && second));
    }

    /// Whether this side detached another device from an unhosted space
    /// for a membership that ended less than [`LEAVING_LINGER`] ago, so
    /// that a close waits for the other side.
    fn lingers(&self) -> bool {
        self.linger.is_some_and(|at| at.elapsed() < LEAVING_LINGER)
    }

    /// After a lagged notice stream: offer each attach everything.
    async fn resync(&mut self) -> Result<()> {
        let attaches: Vec<u32> = self.attaches.keys().copied().collect();
        for attach in attaches {
            let Some(state) = self.attaches.get_mut(&attach) else {
                continue;
            };
            if !state.started {
                continue;
            }
            let space = state.space;
            #[cfg(test)]
            self.forget_at(attach, "resync").await;
            let Some(state) = self.attaches.get_mut(&attach) else {
                continue;
            };
            match self.device.sync_start(&mut state.sync).await {
                Ok(messages) => self.queue(attach, messages).await?,
                Err(error) => {
                    self.attach_failed(attach, &space, error).await?;
                    continue;
                }
            }
            // Heads the other side sent that the device placed unnoticed.
            self.acknowledge(attach).await?;
        }
        Ok(())
    }

    /// Whether the device no longer follows `space`, which `attach`
    /// carries, as one the application forgot, or a welcome's check ended,
    /// while the attach started or ran: nothing more of the space is taken
    /// or sent on that attach, and it ends with `done` once the step under
    /// way is over ([`Self::end_failed`]), whatever the device does with
    /// the space meanwhile. Each attach is detached on its own
    /// (transport.md, 3.6 Further attaches): the connection carries its
    /// other attaches on.
    async fn unfollowed(&mut self, attach: u32, space: &EventId) -> bool {
        if self.takes(space).await {
            return false;
        }
        self.failed.insert(attach);
        true
    }

    /// Of work on `attach`, of `space`, that failed with `error`: when it
    /// found the space unknown and the device no longer follows the space
    /// ([`Self::unfollowed`]), as when the application forgot it while the
    /// work ran, the failure is that attach's alone, and the attach ends.
    /// Any other failure ends the connection.
    ///
    /// # Errors
    ///
    /// `error`, unless it is [`Error::UnknownSpace`] and the device no
    /// longer follows the space.
    async fn attach_failed(&mut self, attach: u32, space: &EventId, error: Error) -> Result<()> {
        #[cfg(test)]
        let error = match error {
            Error::UnknownSpace
                if hooks::has(&hooks::FAILS_OTHERWISE, &self.device.device_id()) =>
            {
                Error::Store("the store failed".into())
            }
            error => error,
        };
        if matches!(error, Error::UnknownSpace) && self.unfollowed(attach, space).await {
            return Ok(());
        }
        Err(error)
    }

    /// Ends with `done` each attach whose work found that the device no
    /// longer follows its space ([`Self::unfollowed`]): the connection
    /// carries it no more, and its other attaches on.
    async fn end_failed(&mut self) -> Result<()> {
        for attach in std::mem::take(&mut self.failed) {
            self.remove_attach(attach);
            if let Ok(events) = self.session.detach(attach, Code::Done) {
                Box::pin(self.handle(events)).await?;
            }
        }
        Ok(())
    }

    /// [`hooks::FORGET_AT`]: the device forgets the space of `attach` at
    /// `step`, once; a device of [`hooks::ERASES`] drops it for its own
    /// erasure instead, and keeps its residue.
    #[cfg(test)]
    async fn forget_at(&mut self, attach: u32, step: &'static str) {
        let Some(space) = self.attaches.get(&attach).map(|state| state.space) else {
            return;
        };
        let me = self.device.device_id();
        let due = hooks::FORGET_AT
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(me, space, step));
        if !due {
            return;
        }
        if hooks::has(&hooks::ERASES, &me) {
            let _ = self.device.request_erasure(space).await;
            let _ = self.device.drop_for_erasure(&space).await;
        } else {
            let _ = self.device.forget_space(&space).await;
        }
    }

    /// Ends (`done`) every proved attach of a space the device no longer
    /// follows, as one the application forgot meanwhile, or holds for its
    /// application once the attach took what was offered on it
    /// (admission.md, 3.10 Welcomes, "A welcome held for the
    /// application"): the connection carries it no more, and nothing more
    /// of it reaches the device.
    async fn end_unfollowed(&mut self) -> Result<()> {
        let mut gone = Vec::new();
        for (attach, state) in &self.attaches {
            if self.session.state(*attach).is_some()
                && !self.takes(&state.space).await
                && !self.device.residue_only(&state.space).await
            {
                gone.push(*attach);
            }
        }
        for attach in gone {
            self.remove_attach(attach);
            if let Ok(events) = self.session.detach(attach, Code::Done) {
                Box::pin(self.handle(events)).await?;
            }
        }
        Ok(())
    }

    /// `handshake_deadline`, and probation's bound. `false` once the
    /// connection is over.
    async fn on_tick(&mut self) -> Result<bool> {
        if let Some(closed) = self.session.deadline(self.started.elapsed().as_secs()) {
            self.fail(closed.code);
            return Ok(false);
        }
        let draining: Vec<EventId> = self.draining.keys().copied().collect();
        for space in draining {
            self.end_drained(space).await?;
        }
        self.end_unfollowed().await?;
        let probations: Vec<u32> = self
            .attaches
            .iter()
            .filter(|(_, a)| matches!(a.local, Local::Probation(_)))
            .map(|(n, _)| *n)
            .collect();
        for attach in probations {
            self.recheck(attach).await?;
        }
        // An attach kept for this device's own removal ends once a member
        // holds it, or once the hold passes.
        let leaving: Vec<u32> = self
            .attaches
            .iter()
            .filter(|(_, a)| a.leaving.is_some())
            .map(|(n, _)| *n)
            .collect();
        for attach in leaving {
            let Some(state) = self.attaches.get(&attach) else {
                continue;
            };
            if state.remote_detached {
                let (space, since) = (state.space, state.leaving);
                if self.remote_detach_ends(&space, since).await {
                    self.remove_attach(attach);
                }
                continue;
            }
            self.recheck(attach).await?;
        }
        if let Some(code) = self.close_after {
            if self.attaches.values().any(|a| a.remote_detached) || self.lingers() {
                // The session closed: nothing more is offered.
                return Ok(true);
            }
            self.close_after = None;
            // An attach made meanwhile, as one offered while this side
            // lingered, keeps the connection.
            if self.attaches.is_empty() && self.close_done(code).await {
                return Ok(false);
            }
        }
        let admitted: Vec<u32> = self.attaches.keys().copied().collect();
        for attach in admitted {
            self.state_heads(attach).await?;
            self.share(attach).await?;
            // A base that came into use, a welcome's check that ended, or
            // a stub judged.
            if self
                .attaches
                .get(&attach)
                .is_some_and(|state| state.sync.acknowledgement_waits())
            {
                self.acknowledge(attach).await?;
            }
        }
        self.announce_all().await?;
        self.announce_whole().await?;
        self.hand_welcomes().await?;
        self.hand_leaves().await?;
        if self.shared_due {
            self.offer_shared().await?;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::taken_before_admission;
    use super::{CHECKING, ITEM_PUTS, PutWindow, SendWindow, WAITING, WAITING_BYTES, Welcomes};
    use std::time::{Duration, Instant};

    /// transport.md, "Over a member connection": at most 64 item puts in
    /// any minute of a connection, counted from the first; the others of
    /// that minute are dropped, and the next minute takes 64 again.
    #[test]
    fn a_connection_takes_at_most_64_item_puts_a_minute() {
        let mut window = PutWindow::new(super::TAKE_SPAN);
        let start = Instant::now();
        let taken = (0..100)
            .filter(|i| window.admit(start + Duration::from_millis(*i)))
            .count();
        assert_eq!(taken, ITEM_PUTS as usize);
        assert!(!window.admit(start + Duration::from_secs(59)));
        assert!(window.admit(start + Duration::from_secs(60)));
        let more = (1..100)
            .filter(|i| window.admit(start + Duration::from_secs(60) + Duration::from_millis(*i)))
            .count();
        assert_eq!(more, ITEM_PUTS as usize - 1);
    }

    /// transport.md, "Over a member connection": a sender hands over an
    /// item only while fewer than 64 went in the 70 seconds before it, so
    /// that each falls in a minute the other side takes it in, however late
    /// within 10 seconds each arrives and wherever the other side's minute
    /// starts.
    #[test]
    fn a_sender_stays_within_the_window_the_other_side_counts() {
        /// Hands items over as `wants` asks, at each instant the number it
        /// names, as far as the window lets; each arrives `delay(n)` after
        /// it goes, in order, and the other side counts them as it does.
        /// Returns how many went and how many the other side dropped.
        fn run(wants: &[(u64, usize)], delay: impl Fn(usize) -> u64) -> (usize, usize) {
            let mut sent = SendWindow::default();
            let mut taken = PutWindow::new(super::TAKE_SPAN);
            let start = Instant::now();
            let mut arrived = start;
            let (mut handed, mut dropped) = (0, 0);
            for &(millis, want) in wants {
                let now = start + Duration::from_millis(millis);
                for _ in 0..want {
                    if !sent.admit(now) {
                        break;
                    }
                    let late = Duration::from_millis(delay(handed));
                    arrived = arrived.max(now + late);
                    if !taken.admit(arrived) {
                        dropped += 1;
                    }
                    handed += 1;
                }
            }
            (handed, dropped)
        }

        // One item, then 63 just before the sender's 70 seconds from the
        // first end, then 64 as they end: the other side's minute that
        // starts with the 63 takes only one more, and the sender's window
        // lets only one more go.
        let burst = [(0, 1), (69_000, 63), (70_000, 64)];
        assert_eq!(run(&burst, |_| 0), (65, 0));
        // The first item arrives 10 seconds late, so the other side's first
        // minute starts at the same instant as the burst arrives.
        assert_eq!(run(&burst, |n| if n == 0 { 10_000 } else { 0 }), (65, 0));

        // A sender with items to hand over every half second for 10
        // minutes, under delays from 0 to 10 seconds that vary item by item.
        let steady: Vec<(u64, usize)> = (0..1_200).map(|i| (i * 500, 300)).collect();
        for pattern in 0..16u64 {
            let delay = |n: usize| {
                let n = n as u64;
                (n.wrapping_mul(2_654_435_761).wrapping_add(pattern * 97) >> 3) % 10_001
            };
            let (handed, dropped) = run(&steady, delay);
            assert!(handed >= 64 * 8, "{handed}");
            assert_eq!(dropped, 0, "pattern {pattern}");
        }
        // Bursts at every second just short of and at a 70-second mark.
        let marks: Vec<(u64, usize)> = (0..20u64)
            .flat_map(|k| [(k * 70_000 + 69_000, 64), (k * 70_000 + 70_000, 64)])
            .collect();
        for late in [0, 1_000, 5_000, 10_000] {
            let (_, dropped) = run(&marks, |n| if n % 64 == 0 { late } else { 0 });
            assert_eq!(dropped, 0);
        }
    }
    use frasil_admission::welcome::Welcome;
    use frasil_crypto::device::DeviceId;
    use frasil_events::EventId;
    use frasil_units::messages::{Message, SyncMessage};

    fn taken(message: Message) -> Option<Message> {
        taken_before_admission(SyncMessage {
            space: EventId([1; 32]),
            message,
        })
        .map(|taken| taken.message)
    }

    /// transport.md, "The roster check": before it admits the other side,
    /// a side takes what it fetches, and nothing that rests on trust in
    /// the sender.
    #[test]
    fn a_side_not_admitted_is_heard_only_for_what_it_fetches() {
        let id = EventId([2; 32]);
        for message in [
            Message::Heads {
                heads: vec![id],
                vector: None,
                streams: Vec::new(),
            },
            Message::Want {
                ids: vec![id],
                ranges: Vec::new(),
                kinds: Vec::new(),
                streams: Vec::new(),
            },
            Message::Events {
                events: vec![vec![0]],
            },
        ] {
            assert_eq!(taken(message.clone()), Some(message));
        }
        // An acknowledgement does not count toward durability, and no
        // object or snapshot is kept.
        for message in [
            Message::Ack { heads: vec![id] },
            Message::ObjectChunks {
                locator: [3; 64],
                header: Some(vec![1]),
                index: 0,
                chunk: vec![0; 40],
            },
            Message::ObjectHave {
                locators: vec![[3; 64]],
                counts: None,
            },
            Message::SnapshotOffer {
                snapshot: vec![1, 2, 3],
            },
            Message::Missing {
                ids: Vec::new(),
                carried: vec![(id, EventId([4; 32]))],
            },
        ] {
            assert_eq!(taken(message), None);
        }
        // A `Missing` keeps its IDs, without the carriers it names.
        assert_eq!(
            taken(Message::Missing {
                ids: vec![id],
                carried: vec![(id, EventId([4; 32]))],
            }),
            Some(Message::Missing {
                ids: vec![id],
                carried: Vec::new(),
            })
        );
    }

    /// However often a connection falls behind on the objects that become
    /// whole, it announces every object again at most once per
    /// `reannounce_interval`, and not at all while it has not fallen
    /// behind (units.md, "Sync", sources between members).
    #[test]
    fn falling_behind_announces_everything_at_most_once_per_interval() {
        use super::{Reannounce, reannounce_interval};
        let interval = reannounce_interval();
        assert_eq!(interval, std::time::Duration::from_secs(30));
        let start = std::time::Instant::now();
        let mut reannounce = Reannounce::default();
        assert!(!reannounce.take(start));
        reannounce.lagged();
        assert!(reannounce.take(start));
        assert!(!reannounce.take(start));
        // Falling behind again and again within the interval: nothing.
        let mut at = start;
        for _ in 0..100 {
            reannounce.lagged();
            at += std::time::Duration::from_millis(250);
            assert!(!reannounce.take(at));
        }
        // Once the interval passed, once.
        assert!(reannounce.take(start + interval));
        assert!(!reannounce.take(start + interval));
        // Not at all without falling behind.
        assert!(!reannounce.take(start + 3 * interval));
    }

    /// An object that becomes whole tells blob feeds and member
    /// connections; dropping it tells blob feeds alone, since member
    /// connections announce only what becomes whole.
    #[cfg(feature = "adapter-blobs")]
    #[tokio::test]
    async fn a_drop_is_not_announced() {
        use crate::adapters::AdapterRegistry;
        use crate::device::Engine;
        use tokio::sync::broadcast::error::TryRecvError;
        let device = Engine::create(
            crate::platform::Platform::memory(),
            &[7; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap()
        .0;
        let space = device.create_space().await.unwrap();
        let files = device
            .new_stream(<frasil_adapter_blobs::Blobs as frasil_adapter::Adapter>::TYPE)
            .unwrap();
        let mut wholes = device.subscribe_wholes();
        let mut arrivals = device.subscribe_arrivals();
        let (_, locator) = device
            .put_blob(space, &files, None, &[1; 100])
            .await
            .unwrap();
        device.arrived(space, locator);
        assert_eq!(wholes.try_recv(), Ok((space, locator)));
        assert_eq!(arrivals.try_recv(), Ok((space, locator)));
        device.drop_local_object(space, &locator).await.unwrap();
        assert_eq!(arrivals.try_recv(), Ok((space, locator)));
        assert_eq!(wholes.try_recv(), Err(TryRecvError::Empty));
    }

    fn welcome(n: u32) -> Welcome {
        let mut space = [0u8; 32];
        space[..4].copy_from_slice(&n.to_be_bytes());
        Welcome {
            space,
            event: EventId([1; 32]),
            key_name: vec![1],
            grant_name: Vec::new(),
            wrap: Vec::new(),
            approver: DeviceId([2; 32]),
            peers: Vec::new(),
            snapshot: None,
            unhosted: false,
        }
    }

    /// admission.md, 3.10 Welcomes, "Taking a welcome": at most 8 of one
    /// connection's welcomes are checked at once, the others wait their
    /// turn in the order they arrived, and the next begins as one ends.
    #[test]
    fn eight_welcomes_are_checked_at_once_and_the_rest_wait_in_order() {
        let mut welcomes = Welcomes::default();
        for n in 0..10 {
            assert!(welcomes.put(welcome(n), 2_000));
        }
        let begun: Vec<_> = std::iter::from_fn(|| welcomes.next()).collect();
        assert_eq!(begun.len(), CHECKING);
        assert_eq!(begun, (0..8).map(welcome).collect::<Vec<_>>());
        assert_eq!(welcomes.next(), None, "the ninth waits");
        welcomes.done(&EventId(welcome(3).space));
        assert_eq!(welcomes.next(), Some(welcome(8)));
        assert_eq!(welcomes.next(), None);
    }

    /// A welcome's check settles its space by itself, though the
    /// connection it came over never reads that it did, as one that ended
    /// first: a welcome of a space that does not grant the device, whose
    /// event is the space's genesis, fails check 1 and the device forgets
    /// the space.
    #[tokio::test]
    async fn a_check_settles_its_space_though_the_connection_reads_nothing() {
        use crate::{Device, Options, Storage};
        let options = || Options::new().never_restored();
        let granter = Device::open_with(Storage::Memory, &[31; 32], options())
            .await
            .unwrap();
        let victim = Device::open_with(Storage::Memory, &[32; 32], options())
            .await
            .unwrap();
        let (engine, theirs) = (granter.engine(), victim.engine());
        let space = engine.create_space().await.unwrap();
        theirs.follow(space).await;
        theirs
            .ingest(space, engine.events(&space).await)
            .await
            .unwrap();
        let taken = theirs.check_followed(space).await;
        let welcome = Welcome {
            space: space.0,
            event: space,
            key_name: vec![1],
            grant_name: Vec::new(),
            wrap: Vec::new(),
            approver: engine.device_id(),
            peers: Vec::new(),
            snapshot: None,
            unhosted: false,
        };
        theirs
            .welcome_counts()
            .checking
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // A connection that reads nothing more, and is not gone.
        let (incoming, unread) = tokio::sync::mpsc::unbounded_channel();
        super::spawn_check(theirs.clone(), welcome, taken, incoming);
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            while theirs.read(&space, |_| ()).await.is_ok() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the space forgotten");
        assert!(!theirs.is_checking(&space).await);
        drop(unread);
        for device in [granter, victim] {
            device.close().await.unwrap();
        }
    }

    /// A connection with no attach number left for a welcome's space beyond
    /// the spaces it has yet to offer takes no welcome, and drops those
    /// waiting; the checks under way go on.
    #[test]
    fn a_connection_with_no_attach_number_left_drops_its_welcomes() {
        let mut welcomes = Welcomes::default();
        for n in 0..3 {
            assert!(welcomes.put(welcome(n), 2_000));
        }
        assert_eq!(welcomes.next_within(2, 1), Some(welcome(0)));
        assert_eq!(
            welcomes.next_within(2, 2),
            None,
            "none left beyond the offers"
        );
        assert!(
            welcomes.waiting.is_empty() && welcomes.bytes == 0,
            "dropped"
        );
        assert!(welcomes.checking.contains(&EventId(welcome(0).space)));
        // The spaces dropped may come again; the one being checked may not.
        assert!(welcomes.put(welcome(1), 2_000));
        assert!(!welcomes.put(welcome(0), 2_000));
        assert_eq!(welcomes.next_within(1, 0), Some(welcome(1)));
    }

    /// A welcome of a space whose welcome waits or is being checked on the
    /// connection is dropped, and so is one past 4,096 waiting or 16 MiB.
    #[test]
    fn the_line_is_bounded_by_count_bytes_and_space() {
        let mut welcomes = Welcomes::default();
        assert!(welcomes.put(welcome(0), 2_000));
        assert!(!welcomes.put(welcome(0), 2_000), "waiting");
        assert_eq!(welcomes.next(), Some(welcome(0)));
        assert!(!welcomes.put(welcome(0), 2_000), "being checked");

        let mut welcomes = Welcomes::default();
        for n in 0..WAITING as u32 {
            assert!(welcomes.put(welcome(n), 1));
        }
        assert!(!welcomes.put(welcome(WAITING as u32), 1), "past the count");
        assert!(welcomes.next().is_some());
        assert!(welcomes.put(welcome(WAITING as u32), 1), "room again");

        let mut welcomes = Welcomes::default();
        assert!(welcomes.put(welcome(0), WAITING_BYTES - 10));
        assert!(!welcomes.put(welcome(1), 11), "past the bytes");
        assert!(welcomes.put(welcome(1), 10));
    }
}
