//! Device-to-peer connections (transport.md, sections 3.10 to 3.12, 3.15
//! and 3.16; peers.md, "Presenting a credential").
//!
//! A device reaches an always-on peer over the server binding's WebSocket
//! ([`connect_server`]), over a WebSocket the application supplies, such
//! as a browser's ([`socket::connect_socket`]), or over the iroh binding's
//! `frasil/p1/peer` ([`connect_iroh`]). Either way the connection runs, for
//! space traffic:
//!
//! 1. **The handshake.** The peer sends `PeerHello`; the device checks its
//!    protocol and revision and answers `Hello` with a fresh nonce and
//!    purpose 1. The connection's `binding` follows from the channel, both
//!    nonces and the purpose. The device never sends its keys or its
//!    device ID.
//! 2. **Presents.** For each space, the read credential of its current
//!    state, and the upload key when it writes, each proved over the
//!    binding. A merged state the peer has no entry for is first told to
//!    it by a merge statement, signed with every input's upload seed; a
//!    device that cannot sign one presents its inputs' credentials. A space
//!    the peer does not host is created by storing its genesis first.
//!    Whenever the device's current state changes, it presents again.
//! 3. **Sync**, once granted: units.md's sync in `Sync` messages scoped by
//!    the space, on one sync stream per space over iroh, on the WebSocket
//!    otherwise; `Subscribe` for live delivery under the live right; the
//!    device's new events as they are placed. The peer's `Ack` makes the
//!    device's events durable.
//! 4. **Refused events.** An `EventRefused` names one event the peer did
//!    not acknowledge: it stays in the outbox, not durable at this peer.
//!    `busy` and `rate_limited` are sent again on the connection after a
//!    random wait whose bound doubles at each further refusal of the event
//!    (peers.md, "An event refused for now"). The first `Ack` that names
//!    such an event sends again, once, the outbox's events that name it as
//!    a parent, since the peer answered nothing for one it held pending on
//!    it; and so on down from each of those. `conflict` is a fork,
//!    reported.
//! 5. **Presents refused for now.** A present, or a `LibraryAttach`, the
//!    peer refuses `rate_limited` or `busy` judged nothing, and goes again
//!    with the same proof after a random wait whose bound doubles from
//!    `present_retry` to 30 seconds; [`PeerStatus::waiting`] shows the
//!    spaces that wait. After `rate_limited`, about the connection, the
//!    space joins one queue of the connection, whose spaces take turns
//!    after one wait, those with changes not yet durable taking every
//!    other turn. After `busy`, about the space, it waits on its own and
//!    holds back no other (transport.md, "A present refused for now").

use crate::device::Engine;
use crate::error::{Error, Result};
use crate::outbox::Acknowledger;
use crate::replica::Replica;
use crate::sync::SyncSession;
use frasil_adapter::Locator;
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_keys::RotationSet;
use frasil_keys::derive::{read_credential, upload_key};
use frasil_peers::merge::MergeStatement;
use frasil_store::BoxFuture;
use frasil_store::store::MaybeSend;
use frasil_transport::Channel;
use frasil_transport::codes::Right;
use frasil_transport::frame::{ConnectionKind, Message, MessageType};
use frasil_transport::messages::{Accepted, EventRefused, Granted, Merge, Refused, Scope, Sync};
use frasil_transport::peer::{Credential, DeviceSide, Purpose};
use frasil_units::messages::{Message as UnitMessage, Received, StreamWriter, SyncMessage};
use frasil_units::stream::StreamId;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, watch};

/// How long a device waits for the peer's `PeerHello`.
const HELLO_DEADLINE: Duration = Duration::from_secs(10);

/// The first bound of the random wait before a device sends again an
/// event refused `busy` or `rate_limited`: `refused_wait` (peers.md, "An
/// event refused for now").
fn refused_wait() -> Duration {
    Duration::from_secs(
        frasil_base::time::Timer::RefusedWait
            .spec()
            .default
            .unwrap_or(1),
    )
}

/// The largest bound of that wait, which doubles at each further refusal
/// of the event: `refused_wait_cap`.
fn refused_wait_cap() -> Duration {
    Duration::from_secs(
        frasil_base::time::Timer::RefusedWaitCap
            .spec()
            .default
            .unwrap_or(30),
    )
}

/// The events of a space that the peer refused `busy` or `rate_limited`
/// on the connection, and when each is sent again (peers.md, "An event
/// refused for now"). It lives with the connection's attachment to the
/// space, so nothing of it carries across connections.
#[derive(Debug, Default)]
struct RefusedForNow {
    events: BTreeMap<EventId, RefusedEvent>,
    /// Events sent again because an `Ack` named a parent of theirs that
    /// the peer had refused for now, or that was sent again so: the peer
    /// may have held each pending on that parent, so their own children go
    /// again at the first `Ack` that names it. An event leaves the set at
    /// that `Ack`, or once it leaves the outbox by any other route.
    released: BTreeSet<EventId>,
}

/// One event refused for now.
#[derive(Debug)]
struct RefusedEvent {
    /// The bound of the wait drawn at its next refusal.
    bound: Duration,
    /// Whether its last refusal was `busy`, not `rate_limited`.
    busy: bool,
    /// Whether its sending again is scheduled.
    scheduled: bool,
}

impl RefusedForNow {
    /// Notes a refusal of `event` for now, `busy` or not, and returns the
    /// wait before it is sent again: uniform from 0 to its bound, from
    /// `random`, the bound doubling for the next refusal to at most
    /// `refused_wait_cap`. `None` when a sending again is already
    /// scheduled: the refusal neither schedules another nor doubles the
    /// bound.
    fn refused_with(&mut self, event: EventId, busy: bool, random: [u8; 8]) -> Option<Duration> {
        let entry = self.events.entry(event).or_insert(RefusedEvent {
            bound: refused_wait(),
            busy,
            scheduled: false,
        });
        entry.busy = busy;
        if entry.scheduled {
            return None;
        }
        entry.scheduled = true;
        let wait = random_wait_with(entry.bound, random);
        entry.bound = entry.bound.saturating_mul(2).min(refused_wait_cap());
        Some(wait)
    }

    /// The wait for `event` is over: whether its sending again is still
    /// due, that is scheduled and neither acknowledged nor refused for
    /// good since.
    fn due(&mut self, event: EventId) -> bool {
        self.events
            .get_mut(&event)
            .is_some_and(|entry| std::mem::replace(&mut entry.scheduled, false))
    }

    /// The peer acknowledged `heads` in the space, so it stores there
    /// again: those events are done, and every event refused `busy`
    /// starts again from the first bound. An event refused `rate_limited`
    /// keeps its bound until the peer acknowledges that event, so that the
    /// events a peer still takes from a device over a rate do not bring
    /// the others back to the first bound.
    ///
    /// Returns those of `heads` the peer had refused for now, or that went
    /// again as the child of one: a peer answers nothing for an event it
    /// holds pending on a parent it has not stored (peers.md, 3.2 Storing
    /// an event, "Pending"), so the children of each go again.
    fn acknowledged(&mut self, heads: &[EventId]) -> Vec<EventId> {
        let stored: Vec<EventId> = heads
            .iter()
            .filter(|head| {
                let released = self.released.remove(head);
                self.events.contains_key(head) || released
            })
            .copied()
            .collect();
        self.events.retain(|event, _| !heads.contains(event));
        for entry in self.events.values_mut() {
            if entry.busy {
                entry.bound = refused_wait();
            }
        }
        stored
    }

    /// Of `children`, those that go again now that an `Ack` named a parent
    /// of theirs: all but those whose own sending again is scheduled, which
    /// go on their own wait. Each is noted, so that its children follow it.
    fn release(&mut self, children: Vec<EventId>) -> Vec<EventId> {
        let children: Vec<EventId> = children
            .into_iter()
            .filter(|child| !self.events.get(child).is_some_and(|entry| entry.scheduled))
            .collect();
        self.released.extend(children.iter().copied());
        children
    }

    /// Whether an event sent again as a child is still noted.
    fn releases(&self) -> bool {
        !self.released.is_empty()
    }

    /// Keeps noted only the events sent again as a child that are still in
    /// `outbox`: one that left it is durable, through its own `Ack`, a
    /// descendant's or another peer's, and no `Ack` sends its children
    /// again.
    fn still_held(&mut self, outbox: &[EventId]) {
        self.released.retain(|event| outbox.contains(event));
    }

    /// The peer refused `event` with a code that is final for it: it is
    /// not sent again on this connection.
    fn ended(&mut self, event: EventId) {
        self.events.remove(&event);
        self.released.remove(&event);
    }
}

/// How long a connection the device closes stays open for a
/// `LibraryAttach` it sent: its answer, and the acknowledgement of the
/// genesis that follows a create.
#[cfg(feature = "ext-libraries")]
const ATTACH_DRAIN: Duration = Duration::from_secs(5);

/// The longest wait before a refused read credential is presented again
/// (transport.md, "Presenting credentials").
const PRESENT_RETRY_MAX: Duration = Duration::from_secs(30);

/// The first wait before a refused read credential is presented again:
/// `present_retry`.
fn present_retry() -> Duration {
    Duration::from_secs(
        frasil_base::time::Timer::PresentRetry
            .spec()
            .default
            .unwrap_or(1),
    )
}

/// A request the peer refused for now, or one held back behind those: it
/// goes at its space's turn, renumbered. A present's proof binds to the
/// connection, not to its request number, so the same proof goes again
/// and no seed is kept (transport.md, "Presenting credentials").
#[derive(Debug)]
struct Held {
    request: Request,
    /// Whether it went to the peer before: one refused for now goes before
    /// those of its space never sent, so that a space's presents go in the
    /// order they were made.
    sent: bool,
}

/// A wait under way: its number, so that only its own end is taken, and
/// the signal that cancels it.
#[derive(Debug)]
struct Wait {
    generation: u64,
    cancel: crate::fetch::Cancel,
}

impl Wait {
    fn cancel(self) {
        self.cancel.cancel();
    }
}

/// A random wait from 0 to `bound` (transport.md, "A present refused for
/// now"), and the bound after it: doubled, to at most
/// [`PRESENT_RETRY_MAX`].
fn present_wait(bound: Duration, random: [u8; 8]) -> (Duration, Duration) {
    (
        random_wait_with(bound, random),
        bound.saturating_mul(2).min(PRESENT_RETRY_MAX),
    )
}

/// The connection's presents refused for now (transport.md, "A present
/// refused for now").
///
/// `rate_limited` is about the connection: the spaces refused so wait in
/// one queue, and take turns after one wait. At a space's turn its
/// presents go, and the next turn comes once the peer has answered them
/// all, none `rate_limited`, or once the wait after such a refusal is
/// over. So however many spaces wait, a peer still at its rate refuses at
/// most one space's presents per wait. While the queue holds anything, a
/// new present of another space joins it.
///
/// `busy` is about one space: a space refused so waits on its own, and
/// holds back no other. When its wait is over it joins the queue.
///
/// The queue belongs to the transport: [`Driver::drop_transport`] drops
/// it, and its waits with it.
#[derive(Debug, Default)]
struct Presents {
    /// The queued spaces in which the device has events not yet durable,
    /// or about which the application asked something since they joined.
    first: VecDeque<EventId>,
    /// The other queued spaces, in the order they joined.
    rest: VecDeque<EventId>,
    /// Whether the next turn is `rest`'s: the two take turns, so that
    /// neither shuts the other out.
    rest_next: bool,
    /// What each waiting space sends at its turn, queued or waiting on its
    /// own.
    held: BTreeMap<EventId, Vec<Held>>,
    /// The spaces refused `busy`, each with the bound of its next wait,
    /// and that wait while it runs.
    busy: BTreeMap<EventId, (Duration, Option<Wait>)>,
    /// The space whose turn it is, while the peer answers its presents.
    turn: Option<EventId>,
    /// The connection's wait after a refusal `rate_limited`, while it
    /// runs: cancelled once no space is queued, and when the queue is
    /// dropped.
    wait: Option<Wait>,
    /// The bound of the connection's next wait: `present_retry` at first,
    /// back to it once a turn is answered with no refusal for now.
    bound: Option<Duration>,
    /// Numbers the waits.
    generation: u64,
}

impl Drop for Presents {
    fn drop(&mut self) {
        if let Some(wait) = self.wait.take() {
            wait.cancel();
        }
        for (_, wait) in std::mem::take(&mut self.busy).into_values() {
            if let Some(wait) = wait {
                wait.cancel();
            }
        }
    }
}

impl Presents {
    /// Whether `space` waits on its own after a refusal `busy`.
    fn busy_waits(&self, space: &EventId) -> bool {
        self.busy.get(space).is_some_and(|(_, wait)| wait.is_some())
    }

    /// Whether a request of `space` waits instead of going now: the space
    /// waits on its own, or, unless it is `space`'s turn, the queue holds
    /// a space, a turn is under way or the connection's wait runs.
    fn holds(&self, space: &EventId) -> bool {
        self.busy_waits(space)
            || (self.turn.as_ref() != Some(space)
                && (self.turn.is_some()
                    || self.wait.is_some()
                    || !self.first.is_empty()
                    || !self.rest.is_empty()))
    }

    /// Whether `space` waits, or its turn is under way.
    fn waits(&self, space: &EventId) -> bool {
        self.turn.as_ref() == Some(space) || self.held.contains_key(space)
    }

    /// The spaces that wait, their turn's among them.
    fn waiting(&self) -> BTreeSet<EventId> {
        self.held.keys().copied().chain(self.turn).collect()
    }

    /// Holds a request of `space`: `sent` when the peer refused it
    /// `rate_limited`, which ends the space's turn. The space joins the
    /// queue at its back, among those that go first when `first`, unless
    /// it waits on its own.
    fn hold(&mut self, space: EventId, request: Request, sent: bool, first: bool) {
        self.keep(space, request, sent);
        if self.turn == Some(space) {
            self.turn = None;
        }
        self.enqueue(space, first);
    }

    /// Keeps a request of `space` to go at its turn.
    fn keep(&mut self, space: EventId, request: Request, sent: bool) {
        let held = self.held.entry(space).or_default();
        let at = if sent {
            held.iter().take_while(|held| held.sent).count()
        } else {
            held.len()
        };
        held.insert(at, Held { request, sent });
    }

    /// Puts `space` in the queue, unless it waits on its own.
    fn enqueue(&mut self, space: EventId, first: bool) {
        if self.busy_waits(&space) {
            return;
        }
        if self.first.contains(&space) || self.rest.contains(&space) {
            if first {
                self.promote(space);
            }
        } else if first {
            self.first.push_back(space);
        } else {
            self.rest.push_back(space);
        }
    }

    /// Moves a queued space among those that go first.
    fn promote(&mut self, space: EventId) {
        if let Some(at) = self.rest.iter().position(|of| *of == space) {
            self.rest.remove(at);
            self.first.push_back(space);
        }
    }

    /// Holds a request of `space` the peer refused `busy`: the space
    /// leaves the queue and waits on its own. Returns the wait to start,
    /// unless one runs: its number, its signal and its length, from
    /// `random`.
    fn hold_busy(
        &mut self,
        space: EventId,
        request: Request,
        random: [u8; 8],
    ) -> Option<(u64, crate::fetch::Cancel, Duration)> {
        self.keep(space, request, true);
        self.first.retain(|of| *of != space);
        self.rest.retain(|of| *of != space);
        let (bound, wait) = self
            .busy
            .entry(space)
            .or_insert_with(|| (present_retry(), None));
        if wait.is_some() {
            return None;
        }
        let (length, next) = present_wait(*bound, random);
        *bound = next;
        self.generation += 1;
        let cancel = crate::fetch::Cancel::new();
        *wait = Some(Wait {
            generation: self.generation,
            cancel: cancel.clone(),
        });
        Some((self.generation, cancel, length))
    }

    /// Whether the end of `space`'s wait `generation` ends the wait it
    /// runs: the space then joins the queue, among those that go first
    /// when `first`.
    fn busy_over(&mut self, space: EventId, generation: u64, first: bool) -> bool {
        let Some((_, wait)) = self.busy.get_mut(&space) else {
            return false;
        };
        if wait
            .as_ref()
            .is_none_or(|wait| wait.generation != generation)
        {
            return false;
        }
        *wait = None;
        if self.held.contains_key(&space) {
            self.enqueue(space, first);
        }
        true
    }

    /// The peer granted a present of `space`: it checks them there again,
    /// so its next wait after a refusal `busy` starts from `present_retry`.
    fn granted(&mut self, space: &EventId) {
        match self.busy.get_mut(space) {
            Some((bound, Some(_))) => *bound = present_retry(),
            Some((_, None)) => {
                self.busy.remove(space);
            }
            None => {}
        }
    }

    /// The peer granted `credential` of `space` at the device's current
    /// state: the presents of that credential at other states that wait
    /// are dropped, so that none goes after the newer one. Returns their
    /// states.
    fn supersede(
        &mut self,
        space: &EventId,
        credential: Credential,
        current: &RotationSet,
    ) -> Vec<RotationSet> {
        let Some(held) = self.held.get_mut(space) else {
            return Vec::new();
        };
        let mut dropped = Vec::new();
        held.retain(|held| match &held.request {
            Request::Present {
                credential: of,
                state,
                ..
            } if *of == credential && state != current => {
                dropped.push(state.clone());
                false
            }
            _ => true,
        });
        if held.is_empty() {
            self.held.remove(space);
            self.first.retain(|of| of != space);
            self.rest.retain(|of| of != space);
            self.settle();
        }
        dropped
    }

    /// Starts the connection's wait after a refusal `rate_limited`, unless
    /// one runs or no space is queued: its number, its signal, and its
    /// length, from `random`.
    fn start_wait(&mut self, random: [u8; 8]) -> Option<(u64, crate::fetch::Cancel, Duration)> {
        if self.wait.is_some() || (self.first.is_empty() && self.rest.is_empty()) {
            return None;
        }
        let (length, next) = present_wait(self.bound.unwrap_or_else(present_retry), random);
        self.bound = Some(next);
        self.generation += 1;
        let cancel = crate::fetch::Cancel::new();
        self.wait = Some(Wait {
            generation: self.generation,
            cancel: cancel.clone(),
        });
        Some((self.generation, cancel, length))
    }

    /// Whether the end of wait `generation` ends the connection's wait.
    fn wait_over(&mut self, generation: u64) -> bool {
        if self
            .wait
            .as_ref()
            .is_none_or(|wait| wait.generation != generation)
        {
            return false;
        }
        self.wait = None;
        true
    }

    /// The next space whose turn it is, with what it sends, unless a turn
    /// is under way or the connection's wait runs. The two lists take
    /// turns, so that a space waits for at most twice as many turns as
    /// spaces are queued.
    fn next(&mut self) -> Option<(EventId, Vec<Held>)> {
        if self.turn.is_some() || self.wait.is_some() {
            return None;
        }
        let from_rest = self.first.is_empty() || (self.rest_next && !self.rest.is_empty());
        let space = if from_rest {
            self.rest.pop_front()
        } else {
            self.first.pop_front()
        }?;
        self.rest_next = !from_rest;
        let held = self.held.remove(&space).unwrap_or_default();
        self.turn = Some(space);
        Some((space, held))
    }

    /// The peer answered every request of the turn's space, none
    /// `rate_limited`: it takes presents again, and the bound starts over.
    fn turn_answered(&mut self) {
        self.turn = None;
        self.bound = None;
    }

    /// Takes `space` out, as one the device no longer follows here: what
    /// it held, to be dropped.
    fn remove(&mut self, space: &EventId) -> Vec<Held> {
        self.first.retain(|of| of != space);
        self.rest.retain(|of| of != space);
        if self.turn.as_ref() == Some(space) {
            self.turn = None;
        }
        if let Some((_, Some(wait))) = self.busy.remove(space) {
            wait.cancel();
        }
        let held = self.held.remove(space).unwrap_or_default();
        self.settle();
        held
    }

    /// With no space queued and no turn under way, the connection's wait
    /// is cancelled and its bound starts over: no wait outlives the
    /// queue's last space.
    fn settle(&mut self) {
        if self.turn.is_none() && self.first.is_empty() && self.rest.is_empty() {
            if let Some(wait) = self.wait.take() {
                wait.cancel();
            }
            self.bound = None;
        }
    }
}

/// What a peer connection has done, for the application to show.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerStatus {
    /// The rights granted, by space.
    pub granted: BTreeMap<EventId, BTreeSet<Right>>,
    /// The spaces the peer granted on this connection at any time: kept
    /// while it connects again, and dropped for one it answered `moved`
    /// for and for one the device stops following there.
    pub served: BTreeSet<EventId>,
    /// The spaces of which the peer has refused, since the connection
    /// last opened, every state the device holds a read credential of:
    /// the device presents them again later.
    pub answered: BTreeSet<EventId>,
    /// The spaces with a present, or a `LibraryAttach`, that the peer
    /// refused for now, `rate_limited` or `busy`, or that waits behind
    /// such a refusal: the device presents again after a wait
    /// (transport.md, "A present refused for now").
    pub waiting: BTreeSet<EventId>,
    /// Requests refused: the space and the reason code.
    pub refused: Vec<(EventId, String)>,
    /// Events refused: the space, the event and the reason code. The event
    /// stays in the outbox.
    pub refused_events: Vec<(EventId, EventId, String)>,
    /// Forks the peer reported (`conflict`): the space and the event, each
    /// once, however often the peer refused the event.
    pub forks: Vec<(EventId, EventId)>,
    /// Fetch keys the peer registered as recovery entries, by space
    /// (peers.md, "Presenting a credential", recovery entries).
    pub registered: BTreeSet<(EventId, [u8; 32])>,
    /// Spaces in which the device has held every head the peer sent under
    /// the fetch right: it fetched all the peer served, at least once on
    /// this connection. A space stays here across a lost transport and the
    /// transport that follows; [`Space::sync_status`](crate::Space::sync_status)
    /// says where a space stands now.
    pub caught_up: BTreeSet<EventId>,
    /// Spaces this connection created at the peer.
    pub created: Vec<EventId>,
    /// Merged states the peer accepted a merge statement of.
    pub merges: Vec<(EventId, RotationSet)>,
    /// The peer's index of each stream asked for by `StreamWant`: its
    /// latest snapshot unit and each writer's latest unit.
    pub stream_heads: BTreeMap<(EventId, StreamId), (Option<EventId>, Vec<StreamWriter>)>,
    /// Streams whose `StreamHeads` named less than this device holds
    /// (`Withheld`, units.md, "Sync", by stream).
    pub withheld: BTreeSet<(EventId, StreamId)>,
    /// Loss detected against this peer, by space and class (units.md,
    /// 3.13 "Detected loss"): `Withheld` or `RolledBack`.
    pub lost: BTreeSet<(EventId, crate::outbox::LossClass)>,
    /// Objects being fetched on this connection: the stored bytes the
    /// device holds of each so far, whichever chunks came first, and the
    /// stored length once known. An object is here from the first of its
    /// bytes the device holds, while a fetch of it runs by slices or
    /// chunks of it are awaited on a stream, and no longer.
    pub fetching: BTreeMap<Locator, (u64, Option<u64>)>,
    /// Holds the peer accepted (ext-libraries.md, 3.7 Registering a
    /// hold): the holding space and the object's locator.
    pub held: BTreeSet<(EventId, Locator)>,
    /// Why the connection ended, once it has: closed by the device, a
    /// close code of the peer's other than `reconnect`, or a `PeerHello`
    /// the device refused. A lost transport does not end it.
    pub closed: Option<String>,
    /// The code the peer closed the connection with, as the wire writes
    /// it, when such a close ended it: `done` for a normal close.
    pub closed_code: Option<String>,
    /// Whether the connection is waiting to connect again, or connecting
    /// again, after the peer closed it with `reconnect` or after its
    /// transport was lost (transport.md, "Reconnecting elsewhere",
    /// "Connecting again after a loss"), or waiting or dialing for its
    /// first transport ([`opening`](Self::opening)).
    pub reconnecting: bool,
    /// Whether the connection has had no transport yet and dials for its
    /// first, under the waits of a connection that was lost, for as long
    /// as the peer cannot be reached: one opened with
    /// [`connect_server_when_reachable`] or
    /// [`socket::connect_socket_when_reachable`]. `false` once a transport
    /// runs, and once the connection ends.
    pub opening: bool,
    /// How many times the connection has connected again, after a
    /// `reconnect` close or a loss.
    pub reconnects: u64,
    /// Why the last transport was lost, while the connection connects
    /// again after it; `None` once a transport opens or the connection
    /// ends, and after a `reconnect` close.
    pub transport_lost: Option<String>,
    /// How many transports of the connection were lost.
    pub losses: u64,
    /// How many attempts to connect again it has made, those that failed
    /// among them.
    pub reconnect_attempts: u64,
    /// The latest attempt's bound of the random wait, and the wait drawn
    /// under it.
    pub reconnect_wait: Option<(Duration, Duration)>,
}

impl PeerStatus {
    /// Notes that the connection ended, and why.
    fn end(&mut self, why: &Why) {
        self.closed = Some(why.text.clone());
        self.closed_code.clone_from(&why.code);
    }

    /// Notes a fork the peer reported. The same event offered again, on
    /// the grant and again in answer to the peer's `Heads` (units.md,
    /// "Sync", the exchange), is refused again; it is one fork.
    fn note_fork(&mut self, space: EventId, event: EventId) {
        if !self.forks.contains(&(space, event)) {
            self.forks.push((space, event));
        }
    }
}

/// Where a connection stands, as [`PeerHandle::phase`] tells it: set
/// where its status's `reconnecting` and `closed` are, just after them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Phase {
    /// A transport runs.
    Carrying,
    /// No transport runs, and the connection connects again: after a
    /// transport lost for the reason it holds, or with none after the
    /// peer's `reconnect` (transport.md, "Reconnecting elsewhere",
    /// "Connecting again after a loss").
    Retrying(Option<String>),
    /// The connection ended, for the reason it holds.
    Ended(String),
}

/// Where a connection stands, from now on ([`PeerHandle::phase`]).
pub(crate) struct PhaseWatch {
    /// The connection's phase.
    pub(crate) phases: watch::Receiver<Phase>,
    closing: Arc<AtomicBool>,
}

impl PhaseWatch {
    /// Whether [`PeerHandle::close`] was called.
    pub(crate) fn closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }
}

/// A running device-to-peer connection.
#[derive(Debug)]
pub struct PeerHandle {
    status: Arc<Mutex<PeerStatus>>,
    commands: mpsc::UnboundedSender<Command>,
    by: Acknowledger,
    /// Set once the connection is to close, so that an upload in progress
    /// stops before its next slice rather than when it ends.
    closing: Arc<AtomicBool>,
    /// Where the connection stands.
    phase: watch::Sender<Phase>,
    /// The connection's number among the sources of its spaces
    /// ([`crate::sync_state`]), the same across its transports.
    link: u64,
}

impl PeerHandle {
    /// The connection's number among the sources of its spaces.
    pub(crate) fn source_link(&self) -> u64 {
        self.link
    }

    /// What the connection has done so far.
    pub fn status(&self) -> PeerStatus {
        self.status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The acknowledger this peer's acknowledgements are kept under.
    pub fn acknowledger(&self) -> Acknowledger {
        self.by
    }

    /// Where the connection stands, from now on: it keeps the latest
    /// phase only, so phases that follow one another faster than its
    /// holder looks are seen as the last of them. It holds nothing that
    /// keeps the connection running.
    pub(crate) fn phase(&self) -> PhaseWatch {
        PhaseWatch {
            phases: self.phase.subscribe(),
            closing: self.closing.clone(),
        }
    }

    /// Presents a further space on this connection; the peer then links
    /// the spaces of the connection (transport.md, section 3.11).
    pub fn attach(&self, space: EventId) {
        let _ = self.commands.send(Command::Attach(space));
    }

    /// The connection carries a space the device forgot no more: nothing
    /// the peer sends of it is taken, and attaching it again, once the
    /// device follows it again, presents it afresh.
    pub fn forget(&self, space: EventId) {
        let _ = self.commands.send(Command::Forget(space));
    }

    /// Offers the space's events not yet durable at this peer again: after
    /// an administration connection stored the twins they cite.
    pub fn reoffer(&self, space: EventId) {
        let _ = self.commands.send(Command::Reoffer(space));
    }

    /// Syncs a space again once its pause ended: offers its heads, as at
    /// the start, and fetches what it lacks.
    pub(crate) fn resume(&self, space: EventId) {
        let _ = self.commands.send(Command::Resume(space));
    }

    /// Presents a further space on this connection only to find out
    /// whether the peer hosts it: a peer that does not is never asked to
    /// create it, and its `no_library` is reported as other refusals are
    /// (peers.md, "Refusal codes": `moved`, the device finds the space's
    /// new peer).
    pub fn seek(&self, space: EventId) {
        let _ = self.commands.send(Command::Seek(space));
    }

    /// Uploads an object before any unit names it. The answer is whether
    /// the peer holds it whole, by its own acknowledgement.
    pub fn upload(&self, space: EventId, locator: Locator) -> tokio::sync::oneshot::Receiver<bool> {
        let (reply, answer) = tokio::sync::oneshot::channel();
        let _ = self.commands.send(Command::Upload(space, locator, reply));
        answer
    }

    /// Fetches again the objects the space needs that the device lacks:
    /// the newcomer's snapshot it awaits, above all, which may reach the
    /// peer after the welcome or the drop that names it.
    pub fn fetch(&self, space: EventId) {
        let _ = self.commands.send(Command::Fetch(space));
    }

    /// Asks the peer again whether it holds the objects this device put in
    /// a space that no peer is known to hold and no unit waiting to be
    /// sent names, those that are due (at-rest.md, "Retention", an object
    /// the device put). A device calls it at its upkeep.
    pub fn offer_puts(&self, space: EventId) {
        let _ = self.commands.send(Command::OfferPuts(space));
    }

    /// Asks the peer for a stream's units from its latest snapshot
    /// (units.md, "Sync", by stream): the peer answers `StreamHeads`, then
    /// the snapshot unit and the units after its cover.
    pub fn want_stream(&self, space: EventId, stream: StreamId) {
        let _ = self.commands.send(Command::WantStream(space, stream));
    }

    /// Closes the connection. An object upload in progress stops before
    /// its next slice; the next connection goes on from what the peer
    /// holds.
    pub fn close(&self) {
        self.closing.store(true, Ordering::Release);
        let _ = self.commands.send(Command::Close);
    }

    /// Whether the connection has ended or is closing: [`close`](Self::close)
    /// was called, even if one attaching a space to a library stays open a
    /// few seconds more for it.
    pub(crate) fn is_ending(&self) -> bool {
        self.closing.load(Ordering::Acquire) || self.is_closed()
    }

    /// Waits until the connection is connected, and dials now if it waits
    /// to connect again after a loss: `Ok` at once while a transport runs;
    /// while the connection waits after a loss, or between attempts at its
    /// first transport ([`PeerStatus::opening`]), the wait ends and an
    /// attempt starts now, under the bound it had; while it waits after a
    /// `reconnect` close, which the peer asked for, the wait runs out as
    /// it would; while an attempt is under way, that attempt. `Err` with
    /// why when that attempt failed, after which the connection goes on as
    /// after any failed attempt, under a doubled bound, or when the
    /// connection ended. Asks made together are answered by one attempt.
    pub(crate) async fn dial_now(&self) -> std::result::Result<(), Why> {
        let (reply, answer) = tokio::sync::oneshot::channel();
        if self.commands.send(Command::Redial(Some(reply))).is_err() {
            return Err(CONNECTION_ENDED.into());
        }
        answer
            .await
            .unwrap_or_else(|_| Err(CONNECTION_ENDED.into()))
    }

    /// Dials now as [`dial_now`](Self::dial_now) does, with no answer
    /// awaited: while the connection waits after a loss, or between
    /// attempts at its first transport, the wait ends and an attempt
    /// starts now, under the bound it had; a transport that runs, an
    /// attempt under way and the wait after a `reconnect` close are left
    /// as they are. A device in a browser calls it when its page is shown
    /// again, whose timers may have run late while it was hidden.
    #[cfg_attr(
        not(all(feature = "browser", target_arch = "wasm32", target_os = "unknown")),
        allow(dead_code)
    )]
    pub(crate) fn redial_soon(&self) {
        let _ = self.commands.send(Command::Redial(None));
    }

    /// The device's network went offline: the transport that runs now, if
    /// one does, is ended as lost should the network come back while it
    /// still runs ([`online`](Self::online)). Nothing else changes: the
    /// transport may well survive, and a device may be told it is offline
    /// when it is not.
    #[cfg_attr(
        not(all(feature = "browser", target_arch = "wasm32", target_os = "unknown")),
        allow(dead_code)
    )]
    pub(crate) fn offline(&self) {
        let _ = self.commands.send(Command::Offline);
    }

    /// The device's network is back: a transport that has run since before
    /// [`offline`](Self::offline) told it gone is ended as lost, for
    /// [`NETWORK_LOST`], and the connection dials again at once, under the
    /// bound the loss gives; one that waits to connect again after a loss,
    /// or between attempts at its first transport, dials at once, as
    /// [`redial_soon`](Self::redial_soon) has it, whether or not it was
    /// told of the network going. A transport opened since the network
    /// went offline, or told of no such thing, runs on, and the wait after
    /// a `reconnect` close runs out as the peer asked.
    #[cfg_attr(
        not(all(feature = "browser", target_arch = "wasm32", target_os = "unknown")),
        allow(dead_code)
    )]
    pub(crate) fn online(&self) {
        let _ = self.commands.send(Command::Online);
    }

    /// Attaches a space to a library with the ticket the device holds for
    /// it (ext-libraries.md, 3.3 Attaching): a create or an import before
    /// the genesis is stored, a move of a space the peer hosts.
    #[cfg(feature = "ext-libraries")]
    pub fn library(&self, space: EventId) {
        let _ = self.commands.send(Command::Library(space));
    }

    /// Registers a hold of an object for a space (ext-libraries.md, 3.7
    /// Registering a hold), once the connection holds the space's store
    /// right; the answer goes to [`holds`]' waiters.
    #[cfg(feature = "ext-libraries")]
    pub(crate) fn hold(&self, ask: holds::HoldAsk) {
        let _ = self.commands.send(Command::Hold(ask));
    }

    /// Sends a mailbox message and waits for its answer: the items of a
    /// `MailboxGet`, none for a put or a delete the peer accepted, or
    /// [`Error::PeerRefused`] with the code of the peer's refusal. An
    /// invite drop's placement or delete waits until the connection holds
    /// the space's store right.
    pub(crate) async fn mailbox(&self, ask: MailboxAsk) -> MailboxAnswer {
        let (reply, answer) = tokio::sync::oneshot::channel();
        if self.commands.send(Command::Mailbox(ask, reply)).is_err() {
            return Err(connection_ended());
        }
        answer.await.unwrap_or_else(|_| Err(connection_ended()))
    }
}

/// A mailbox message to a peer (transport.md, "Mailboxes").
#[derive(Debug, Clone)]
pub(crate) enum MailboxAsk {
    /// `MailboxPut` of an exchange mailbox, kind 1 (admission.md,
    /// "Exchange mailboxes").
    Exchange {
        /// The mailbox's address.
        address: [u8; 32],
        /// The admission message.
        item: Vec<u8>,
    },
    /// `MailboxGet` of an exchange mailbox, after an item ID. This
    /// device's own device mailbox is never collected on a connection that
    /// presents its spaces: only on a [`Bare`] one ([`Bare::collect_own`];
    /// transport.md, 3.12 What a peer learns of a device).
    Collect {
        /// The mailbox's address.
        address: [u8; 32],
        /// The last item ID collected.
        after: Option<[u8; 16]>,
    },
    /// `MailboxPut` of kind 4, an invite drop, under the space's store
    /// right (ext-invite-links.md, "The drop and its messages").
    #[cfg(feature = "ext-invite-links")]
    DropPut {
        /// The space.
        space: EventId,
        /// The drop's address.
        address: [u8; 32],
        /// The drop.
        drop: Vec<u8>,
        /// Its lifetime, in seconds.
        lifetime: u64,
    },
    /// `MailboxDelete`, under the entry the drop was placed under.
    #[cfg(feature = "ext-invite-links")]
    DropDelete {
        /// The space.
        space: EventId,
        /// The drop's address.
        address: [u8; 32],
        /// The state whose upload key the connection presents first, when
        /// the device holds it: the drop's, which a rotation since may
        /// have left behind.
        under: Option<RotationSet>,
    },
    /// `MailboxGet` of kind 4: anyone may fetch a drop; it never sends
    /// `after`.
    #[cfg(feature = "ext-invite-links")]
    DropGet {
        /// The drop's address.
        address: [u8; 32],
    },
}

/// A mailbox message's answer when the connection ended before it came:
/// the peer may have closed it over the message.
pub(crate) const CONNECTION_ENDED: &str = "the connection ended";

/// [`CONNECTION_ENDED`] as an error.
pub(crate) fn connection_ended() -> Error {
    Error::Connection(CONNECTION_ENDED.into())
}

/// A mailbox's items, each with its 16-byte ID, or why there are none:
/// [`Error::PeerRefused`] with the code of the peer's refusal,
/// [`Error::Connection`] when the connection ended before the answer
/// came, or with `unhosted` when the device sends nothing of the space to
/// a peer.
pub(crate) type MailboxAnswer = std::result::Result<Vec<([u8; 16], Vec<u8>)>, Error>;

/// Where a mailbox message's answer goes.
type MailboxReply = tokio::sync::oneshot::Sender<MailboxAnswer>;

impl MailboxAsk {
    /// The space whose store right it needs, if any.
    fn needs_store(&self) -> Option<EventId> {
        match self {
            #[cfg(feature = "ext-invite-links")]
            Self::DropPut { space, .. } | Self::DropDelete { space, .. } => Some(*space),
            _ => None,
        }
    }

    /// The message, under request number `request`. None of these carries
    /// the device's keys or is signed with them.
    fn encode(&self, request: u64) -> Vec<u8> {
        use frasil_transport::mailbox::{Kind, MailboxGet, MailboxPut};
        match self {
            Self::Exchange { address, item } => MailboxPut {
                request,
                address: *address,
                item: item.clone(),
                kind: Kind::Exchange,
            }
            .encode(),
            Self::Collect { address, after } => MailboxGet {
                request,
                address: *address,
                after: *after,
                collector: None,
                kind: Kind::Exchange,
            }
            .encode(),
            #[cfg(feature = "ext-invite-links")]
            Self::DropPut {
                space,
                address,
                drop,
                lifetime,
            } => frasil_transport::ext_invite_links::DropPut {
                request,
                address: *address,
                drop: drop.clone(),
                space: space.0,
                lifetime: *lifetime,
            }
            .encode(),
            #[cfg(feature = "ext-invite-links")]
            Self::DropDelete { space, address, .. } => {
                frasil_transport::ext_invite_links::MailboxDelete {
                    request,
                    address: *address,
                    space: space.0,
                }
                .encode()
            }
            #[cfg(feature = "ext-invite-links")]
            Self::DropGet { address } => MailboxGet {
                request,
                address: *address,
                after: None,
                collector: None,
                kind: Kind::Drop,
            }
            .encode(),
        }
    }
}

impl PeerHandle {
    /// Whether the connection has ended.
    pub fn is_closed(&self) -> bool {
        self.status().closed.is_some()
    }

    /// Whether the connection can take a request now or in a moment: it
    /// has not ended, it is not connecting again after a loss, and it is
    /// not still dialing for its first transport. One connecting again
    /// after a `reconnect` close is back in a moment, while one connecting
    /// again after a loss, or one whose peer has never been reached, may
    /// stay away for long (transport.md, "Connecting again after a loss").
    #[cfg_attr(not(feature = "adapter-blobs"), allow(dead_code))]
    pub(crate) fn is_reachable(&self) -> bool {
        let status = self.status();
        status.closed.is_none() && status.transport_lost.is_none() && !status.opening
    }
}

enum Command {
    Attach(EventId),
    Forget(EventId),
    Reoffer(EventId),
    Resume(EventId),
    Seek(EventId),
    Fetch(EventId),
    /// Asks the peer again for the objects this device put that no peer
    /// is known to hold.
    OfferPuts(EventId),
    Upload(EventId, Locator, tokio::sync::oneshot::Sender<bool>),
    WantStream(EventId, StreamId),
    Mailbox(MailboxAsk, MailboxReply),
    #[cfg(feature = "ext-libraries")]
    Library(EventId),
    #[cfg(feature = "ext-libraries")]
    Hold(holds::HoldAsk),
    /// [`PeerHandle::dial_now`], with where its answer goes, or
    /// [`PeerHandle::redial_soon`], with none.
    Redial(Option<DialReply>),
    /// [`PeerHandle::offline`].
    Offline,
    /// [`PeerHandle::online`].
    Online,
    Close,
}

/// Why a transport that ran since before the device's network went
/// offline was lost, once the network came back ([`PeerHandle::online`]).
pub(crate) const NETWORK_LOST: &str = "the device's network went offline";

/// Where the answer to [`PeerHandle::dial_now`] goes: `Ok` once a transport
/// runs, or why the attempt it waited for failed or the connection ended.
type DialReply = tokio::sync::oneshot::Sender<std::result::Result<(), Why>>;

/// Answers every ask of [`PeerHandle::dial_now`] in `dialing` with
/// `answer`; the asks that await no answer go too.
fn answer_dialing(dialing: &mut Vec<Option<DialReply>>, answer: &std::result::Result<(), Why>) {
    for reply in dialing.drain(..).flatten() {
        let _ = reply.send(answer.clone());
    }
}

/// Something a reader received, or a timer fired.
enum Incoming {
    Control(Message),
    Sync(EventId, Vec<u8>),
    Retry(EventId, EventId),
    /// The wait before presenting a refused state again is over.
    Present(EventId),
    /// The connection's wait after a present refused `rate_limited` is
    /// over: the next space of the queue takes its turn. It names the
    /// wait.
    PresentNext(u64),
    /// A space's own wait after a present refused `busy` is over: it joins
    /// the queue. It names the space and the wait.
    PresentAgain(EventId, u64),
    /// `withholding_grace` has passed since the peer first answered
    /// `Missing` for a head statement's heads: ask it again.
    Restated(EventId),
    /// The transport was lost, with no close code of section 2.5.
    Closed(String),
    /// The peer closed the transport with a close code of section 2.5
    /// other than `reconnect`: the connection ends with it.
    Refused(Why),
    /// The peer closed the connection with `reconnect` (transport.md,
    /// "Reconnecting elsewhere").
    Reconnect,
    /// A fetch by slices that ran beside the connection ended.
    #[cfg(any(feature = "server", feature = "server-socket"))]
    Fetched(Fetched),
    /// The wait of a request whose fetch stopped is over: it is tried
    /// again.
    #[cfg(any(feature = "server", feature = "server-socket"))]
    Again(crate::fetch::Request),
}

/// Why a connection ended, or why an attempt at a transport failed: the
/// words its status shows, and how the peer refused, when it answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Why {
    /// The words, as [`PeerStatus::closed`] shows them.
    pub(crate) text: String,
    /// The HTTP status, 400 to 499, a peer answered a handshake with.
    pub(crate) status: Option<u16>,
    /// The code a peer closed the transport with, other than `reconnect`,
    /// as the wire writes it (transport.md, "Close codes").
    pub(crate) code: Option<String>,
}

/// Whether a close of the peer's with the code named `code` refuses: every
/// code but `done`, a normal close, which names no error class
/// (transport.md, "Close codes").
pub(crate) fn refuses(code: &str) -> bool {
    code != frasil_transport::Code::Done.name()
}

impl From<String> for Why {
    fn from(text: String) -> Self {
        Self {
            text,
            status: None,
            code: None,
        }
    }
}

impl From<&str> for Why {
    fn from(text: &str) -> Self {
        text.to_owned().into()
    }
}

impl Why {
    /// A close of the peer's with the code named `code`.
    fn closed_by(code: &str) -> Self {
        Self {
            text: format!("closed by the peer: {code}"),
            status: None,
            code: Some(code.to_owned()),
        }
    }

    /// Why a call failed with `error`: a refusal's own words and fields,
    /// or the error's message.
    fn of(error: &Error) -> Self {
        match error {
            Error::PeerRefused(refusal) => Self {
                text: refusal.detail.clone(),
                status: refusal.status,
                code: refusal.code.clone(),
            },
            // The words alone: the call's error says again that a
            // connection failed.
            Error::Connection(why) => why.clone().into(),
            error => error.to_string().into(),
        }
    }

    /// As a call's error: [`Error::PeerRefused`] when the peer refused,
    /// [`Error::Connection`] otherwise, a normal close of the peer's
    /// among them.
    fn refused(&self) -> Error {
        if self.status.is_some() || self.code.as_deref().is_some_and(refuses) {
            Error::peer_refused(self.status, self.code.clone(), self.text.clone())
        } else {
            Error::Connection(self.text.clone())
        }
    }

    /// As a call's error, as [`refused`](Self::refused) gives it, and
    /// [`Error::OtherRevision`] when the other end runs another revision.
    pub(crate) fn error(&self) -> Error {
        if is_other_revision(&self.text) {
            Error::OtherRevision
        } else {
            self.refused()
        }
    }
}

/// How a transport ended.
enum Ended {
    /// The device ended it, or failed itself.
    Stopped(String),
    /// It was lost, with no close code.
    Closed(String),
    /// The peer closed it with a close code other than `reconnect`.
    Refused(Why),
    /// The peer closed it with `reconnect`.
    Reconnect,
}

/// Why a fresh transport's handshake did not complete.
enum Unopened {
    /// The transport was lost or never opened: an attempt that failed
    /// (transport.md, "Reconnecting elsewhere").
    Lost(Error),
    /// The peer closed it with a close code other than `reconnect`, or
    /// its `PeerHello` was refused: the connection ends.
    Refused(Why),
}

impl From<Unopened> for Error {
    fn from(unopened: Unopened) -> Self {
        match unopened {
            Unopened::Lost(error) => error,
            Unopened::Refused(why) => why.error(),
        }
    }
}

/// Whether a refusal's reason is the other end's revision: a
/// `PeerHello` this device refused as `RevisionMismatch`, or a close with
/// `revision_mismatch` (transport.md, "Close codes").
pub(crate) fn is_other_revision(why: &str) -> bool {
    why.contains("RevisionMismatch") || why.contains("revision_mismatch")
}

/// What a fresh transport gives: its wire, its channel, and the channel its
/// readers fill.
struct Opened {
    wire: Wire,
    channel: Channel,
    tx: mpsc::UnboundedSender<Incoming>,
    rx: mpsc::UnboundedReceiver<Incoming>,
    /// Set once the transport's readers end.
    ended: Arc<AtomicBool>,
}

/// Opens the transport again, to the same peer, after a `reconnect` close or
/// a loss: on the server binding through the same origin, on the iroh
/// binding by the same endpoint key (transport.md, "Reconnecting
/// elsewhere", "Connecting again after a loss"). [`Error::Unsupported`]
/// when it cannot.
#[cfg(not(target_arch = "wasm32"))]
type Redial = Arc<dyn Fn() -> BoxFuture<'static, Result<Opened>> + Send + std::marker::Sync>;
/// [`Redial`] on `wasm32`, whose futures and sockets stay on one thread.
#[cfg(target_arch = "wasm32")]
type Redial = Arc<dyn Fn() -> BoxFuture<'static, Result<Opened>>>;

/// The first bound of the random wait before connecting again:
/// `reconnect_wait`.
fn reconnect_wait() -> Duration {
    Duration::from_secs(
        frasil_base::time::Timer::ReconnectWait
            .spec()
            .default
            .unwrap_or(5),
    )
}

/// The cap on the bound of the random wait before connecting again, and
/// how long a transport serves before a loss of it starts the waits over:
/// `reconnect_wait_cap`.
pub(crate) fn reconnect_wait_cap() -> Duration {
    Duration::from_secs(
        frasil_base::time::Timer::ReconnectWaitCap
            .spec()
            .default
            .unwrap_or(60),
    )
}

/// The bound after an attempt that failed: doubled, to at most
/// `reconnect_wait_cap`.
fn reconnect_bound_after(bound: Duration) -> Duration {
    bound.saturating_mul(2).min(reconnect_wait_cap())
}

/// The bound of the first wait after a transport ended with `reconnect`, or
/// was lost: `last` is the bound of the wait before that transport, if any,
/// `progressed` whether the peer sent a `Granted` or an acknowledgement on
/// it, and `held` whether it had served for `reconnect_wait_cap` too.
///
/// After `reconnect` the bound is `reconnect_wait` for a transport that
/// progressed, and the last bound doubled for one that did not
/// (transport.md, "Reconnecting elsewhere"). After a loss it is
/// `reconnect_wait` only for a transport that progressed and held, and
/// otherwise the last bound doubled, or `reconnect_wait` when there was
/// none (transport.md, "Connecting again after a loss").
fn first_bound(lost: bool, progressed: bool, held: bool, last: Option<Duration>) -> Duration {
    match (lost, last) {
        (false, Some(last)) if !progressed => reconnect_bound_after(last),
        (false, _) => reconnect_wait(),
        (true, _) if progressed && held => reconnect_wait(),
        (true, Some(last)) => reconnect_bound_after(last),
        (true, None) => reconnect_wait(),
    }
}

/// A wait uniform from 0 to `bound`, to the millisecond, from 8 random
/// bytes (transport.md, "Reconnecting elsewhere"; peers.md, "An event
/// refused for now").
pub(crate) fn random_wait_with(bound: Duration, random: [u8; 8]) -> Duration {
    let most = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);
    Duration::from_millis(u64::from_be_bytes(random) % most.saturating_add(1))
}

/// A `Present` sent before, with another request number: its proof is
/// over the connection's `presented`, which the number is not part of
/// (transport.md, "Presenting credentials").
fn renumbered(message: &[u8], request: u64) -> Option<Vec<u8>> {
    use frasil_transport::frame::{Extensions, StreamClass, read_message};
    let message = read_message(
        message,
        StreamClass::Control,
        ConnectionKind::DeviceToPeer,
        Extensions::NONE,
    )
    .ok()
    .flatten()?;
    let mut present = frasil_transport::messages::Present::read(&message).ok()?;
    present.request = request;
    Some(present.encode())
}

/// How long a connection whose write failed waits for its reader to say
/// why the transport ended; also the reader's last turn before a silent
/// transport is lost ([`Silence`]).
const READER_SETTLE: Duration = Duration::from_secs(1);

/// When a transport last received anything, and when it last took
/// anything of a write: milliseconds from the transport's opening, which
/// counts as both. Every byte counts, of a WebSocket Ping or Pong and of
/// part of a message alike, so a message that takes long to arrive whole
/// is no silence.
#[derive(Clone)]
#[cfg_attr(not(feature = "server"), allow(dead_code))]
struct Heard {
    since: tokio::time::Instant,
    at: Arc<std::sync::atomic::AtomicU64>,
    took: Arc<std::sync::atomic::AtomicU64>,
}

#[cfg_attr(not(feature = "server"), allow(dead_code))]
impl Heard {
    fn new() -> Self {
        Self {
            since: tokio::time::Instant::now(),
            at: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            took: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    /// Milliseconds from the transport's opening to now.
    fn now(&self) -> u64 {
        u64::try_from(self.since.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Bytes arrived.
    fn record(&self) {
        self.at.fetch_max(self.now(), Ordering::AcqRel);
    }

    /// The transport took bytes of a write.
    fn wrote(&self) {
        self.took.fetch_max(self.now(), Ordering::AcqRel);
    }

    /// When the latest bytes arrived, as [`now`](Self::now) read then.
    fn last(&self) -> u64 {
        self.at.load(Ordering::Acquire)
    }

    /// When the transport last moved bytes either way.
    fn moved(&self) -> u64 {
        self.last().max(self.took.load(Ordering::Acquire))
    }
}

/// How long nothing arrives on the server binding's WebSocket before the
/// device sends a Ping (transport.md, 3.15, "Keep-alive and silent loss").
const SILENCE_PROBE: Duration = Duration::from_secs(45);

/// How long nothing arrives after that Ping before the transport is lost.
const PROBE_WAIT: Duration = Duration::from_secs(15);

/// The two waits of the silence check: [`SILENCE_PROBE`] and
/// [`PROBE_WAIT`].
pub(crate) fn probe_waits() -> (Duration, Duration) {
    (SILENCE_PROBE, PROBE_WAIT)
}

/// The silence check of a transport that can send a WebSocket Ping, the
/// server binding's (transport.md, 3.15, "Keep-alive and silent loss"): a
/// Ping once nothing has arrived for [`SILENCE_PROBE`], and the transport
/// lost once nothing arrives for [`PROBE_WAIT`] after it. Only a Ping starts
/// that wait, so time that passed while the device was suspended ends
/// nothing by itself: a timer that fires late sends a Ping, and one whose
/// wait after a Ping was mostly spent suspended sends another. When the
/// wait ends with nothing heard, the reader gets [`READER_SETTLE`] more,
/// for a Pong already in the socket, before the verdict.
#[cfg_attr(not(feature = "server"), allow(dead_code))]
struct Silence {
    heard: Heard,
    /// [`SILENCE_PROBE`], in milliseconds.
    probe: u64,
    /// [`PROBE_WAIT`], in milliseconds.
    wait: u64,
    /// When the Ping not yet answered was sent, on `heard`'s clock.
    sent: Option<u64>,
    /// Whether the reader is having its last turn after that Ping's wait.
    settling: bool,
}

/// What the silence check does next.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "server"), allow(dead_code))]
enum Quiet {
    /// Look again after this many milliseconds.
    Again(u64),
    /// Send a Ping, then look again once its wait ends.
    Ping,
    /// The transport is lost.
    Lost,
}

#[cfg_attr(not(feature = "server"), allow(dead_code))]
impl Silence {
    fn new(heard: Heard, (probe, wait): (Duration, Duration)) -> Self {
        let millis = |duration: Duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        Self {
            heard,
            probe: millis(probe).max(1),
            wait: millis(wait).max(1),
            sent: None,
            settling: false,
        }
    }

    /// The step at `now`, with the latest bytes heard at `last`, both on
    /// `heard`'s clock.
    fn step(&mut self, now: u64, last: u64) -> Quiet {
        if let Some(sent) = self.sent {
            if last < sent {
                let waited = now.saturating_sub(sent);
                if waited < self.wait {
                    return Quiet::Again(self.wait - waited);
                }
                let settle = u64::try_from(READER_SETTLE.as_millis()).unwrap_or(1000);
                // When this step was due: at the end of the wait, or of the
                // reader's last turn after it.
                let due = if self.settling {
                    self.wait.saturating_add(settle)
                } else {
                    self.wait
                };
                // A step later than that by a whole wait, as after a
                // suspend: the wait was not watched awake, so it is no
                // verdict.
                if waited >= due.saturating_add(self.wait) {
                    return Quiet::Ping;
                }
                if !self.settling {
                    self.settling = true;
                    return Quiet::Again(settle);
                }
                return Quiet::Lost;
            }
            // Something arrived after the Ping: the transport carries.
            self.sent = None;
            self.settling = false;
        }
        let quiet = now.saturating_sub(last);
        if quiet >= self.probe {
            Quiet::Ping
        } else {
            Quiet::Again(self.probe - quiet)
        }
    }

    /// A Ping goes now.
    fn pinged(&mut self, now: u64) {
        self.sent = Some(now);
        self.settling = false;
    }

    /// Why the transport is lost.
    fn why(&self) -> String {
        format!(
            "nothing arrived for {} s, nor for {} s after a Ping",
            self.probe / 1000,
            self.wait / 1000
        )
    }
}

/// How long an attempt to open a transport again may take, up to the
/// peer's `PeerHello`, which has a deadline of its own: one that has not
/// opened by then is an attempt that failed, so that a dial nothing
/// answers does not keep the connection from trying again.
const REDIAL_DEADLINE: Duration = Duration::from_secs(30);

/// The reason code of a space the peer handed over (peers.md, "Refusal
/// codes").
fn moved_code() -> &'static str {
    frasil_peers::Code::Moved.name()
}

/// A request of the connection, by its number.
#[derive(Debug, Clone)]
enum Request {
    /// A present of a state's credential.
    Present {
        space: EventId,
        credential: Credential,
        state: RotationSet,
        /// The `Present` sent, which goes again renumbered after a
        /// refusal for now.
        message: Vec<u8>,
    },
    /// A merge statement of a state.
    Merge { space: EventId, state: RotationSet },
    /// A present of a fetch key, by a device that holds no state of the
    /// space (identity.md, "Recovery"), and the `Present` sent.
    Fetch { space: EventId, message: Vec<u8> },
    /// A `RegisterRecoveryEntry` of a fetch key.
    Register { space: EventId, key: [u8; 32] },
    /// A `LibraryAttach` (ext-libraries.md, 2.3 LibraryAttach).
    #[cfg(feature = "ext-libraries")]
    Library {
        space: EventId,
        purpose: frasil_libraries::Purpose,
        /// The signed ticket, sent again on the next transport if this one
        /// ends before the answer.
        signed: Vec<u8>,
    },
    /// A `HoldObject` (ext-libraries.md, 2.8 HoldObject).
    #[cfg(feature = "ext-libraries")]
    Hold(holds::HoldAsk),
}

/// One space on the connection.
struct Attached {
    session: SyncSession,
    rights: BTreeSet<Right>,
    /// The newest state whose read credential the peer granted.
    granted_state: Option<RotationSet>,
    /// States whose read credential is presented and not yet answered.
    pending: BTreeSet<RotationSet>,
    /// States the peer refused since it last acknowledged an event: it
    /// may hold no entry for them yet.
    tried: BTreeSet<RotationSet>,
    /// Whether sync has started.
    started: bool,
    /// Whether `Subscribe` was sent.
    subscribed: bool,
    /// At a partial replica, the streams the last `Subscribe` named
    /// (units.md, "Sync messages", `Subscribe` key 2).
    streams: Option<BTreeSet<StreamId>>,
    /// Whether the outbox was offered under the store right.
    offered_outbox: bool,
    /// Whether the objects this device put that no peer is known to hold
    /// were offered on this transport (at-rest.md, "Retention").
    offered_puts: bool,
    /// Whether this connection is creating the space at the peer.
    creating: bool,
    /// Merged states a merge statement was sent for.
    merged: BTreeSet<RotationSet>,
    /// States whose inputs' credentials were presented instead.
    inputs: BTreeSet<RotationSet>,
    /// Transfer tokens of the server binding: for fetching, for storing.
    fetch_token: Option<[u8; 32]>,
    store_token: Option<[u8; 32]>,
    /// Objects the peer holds whole, by its answer.
    uploaded: BTreeSet<Locator>,
    /// Objects being uploaded.
    uploading: BTreeSet<Locator>,
    /// The uploads whose answer is awaited, each with whether it was
    /// started after the peer acknowledged a unit that names the object:
    /// only the answer to such a question releases an object this device
    /// put (at-rest.md, "Retention", an object the device put).
    asked: BTreeMap<Locator, bool>,
    /// On a stream, the objects a chunk of which was sent on this
    /// connection before the peer acknowledged a unit that names them.
    /// `ObjectHave` names no upload, so one that answers such a chunk
    /// cannot be told from a later one: none releases the object here.
    #[cfg(feature = "iroh")]
    early: BTreeSet<Locator>,
    /// On a stream, the objects this device put of which it asked the
    /// peer for one chunk, to learn whether it holds them, each with the
    /// chunk asked for.
    #[cfg(feature = "iroh")]
    probing: BTreeMap<Locator, u64>,
    /// On a stream, the objects uploaded again because the peer sent no
    /// chunk of them when asked: the peer is asked for a chunk once more
    /// when it holds the upload whole.
    #[cfg(feature = "iroh")]
    sent_again: BTreeSet<Locator>,
    /// Who waits to learn that the peer holds an object.
    upload_answers: BTreeMap<Locator, Vec<tokio::sync::oneshot::Sender<bool>>>,
    /// Units held back until the objects they name are uploaded (units.md,
    /// "What a writer does", item 7).
    deferred: Vec<(Vec<u8>, BTreeSet<Locator>)>,
    /// Objects the space's units name that are being fetched by slices,
    /// or wait to be.
    #[cfg(any(feature = "server", feature = "server-socket"))]
    fetching: BTreeSet<Locator>,
    /// Objects whose slices from this peer failed their checks: not asked
    /// of it again on this connection (units.md, "Sync", objects). On a
    /// stream, the space's session keeps them.
    #[cfg(any(feature = "server", feature = "server-socket"))]
    refused: BTreeSet<Locator>,
    /// States whose upload key was presented.
    uploads: BTreeSet<RotationSet>,
    /// Whether a fetch key was presented, for a space whose state the
    /// device does not hold yet.
    fetch_key: bool,
    /// Fetch keys sent in `RegisterRecoveryEntry`.
    registering: BTreeSet<[u8; 32]>,
    /// Whether the peer sent `Heads` since the connection held the fetch
    /// right: until then the heads it last sent may be catch-up's.
    heads_under_fetch: bool,
    /// The wait before the next present again of a refused state, once one
    /// was refused; doubled at each refusal.
    present_wait: Option<Duration>,
    /// Whether a present again is scheduled.
    present_scheduled: bool,
    /// Events the peer refused `busy` or `rate_limited`, and when each is
    /// sent again (peers.md, "An event refused for now").
    refused_for_now: RefusedForNow,
    /// The connection as a source of the space: connected once the peer
    /// granted fetch and live delivery, listed by each `Heads` under them,
    /// and gone with this attachment, as when its transport ends.
    source: crate::sync_state::Source,
}

/// Where the connection's messages go.
enum Wire {
    #[cfg(feature = "server")]
    Server(server::Sink, server::Http),
    #[cfg(feature = "iroh")]
    Iroh(iroh::Wire),
    /// A socket the application supplies, and the peer's origin.
    #[cfg(feature = "server-socket")]
    Socket(Arc<dyn socket::ServerSocket>, String),
}

impl Wire {
    async fn control(&mut self, message: &[u8]) -> Result<()> {
        match self {
            #[cfg(feature = "server")]
            Self::Server(sink, _) => sink.send(message).await,
            #[cfg(feature = "iroh")]
            Self::Iroh(wire) => wire.control(message).await,
            #[cfg(feature = "server-socket")]
            Self::Socket(socket, _) => socket.send(message).await.map_err(Error::Connection),
        }
    }

    /// An `Ephemeral`: lossy, as a datagram on the iroh binding.
    #[cfg_attr(not(feature = "ephemeral"), allow(dead_code))]
    async fn ephemeral(&mut self, message: &[u8]) -> Result<()> {
        match self {
            #[cfg(feature = "server")]
            Self::Server(sink, _) => sink.send(message).await,
            #[cfg(feature = "iroh")]
            Self::Iroh(wire) => wire.ephemeral(message).await,
            #[cfg(feature = "server-socket")]
            Self::Socket(socket, _) => socket.send(message).await.map_err(Error::Connection),
        }
    }

    // The server binding scopes each message itself; only iroh opens a
    // stream per space.
    #[cfg_attr(not(feature = "iroh"), allow(unused_variables))]
    async fn sync(
        &mut self,
        space: EventId,
        message: &[u8],
        incoming: &mpsc::UnboundedSender<Incoming>,
    ) -> Result<()> {
        match self {
            #[cfg(feature = "server")]
            Self::Server(sink, _) => sink.send(message).await,
            #[cfg(feature = "iroh")]
            Self::Iroh(wire) => wire.sync(space, message, incoming).await,
            #[cfg(feature = "server-socket")]
            Self::Socket(socket, _) => socket.send(message).await.map_err(Error::Connection),
        }
    }

    /// Whether objects are fetched by slices over the HTTP chunk routes
    /// (transport.md, "Objects over HTTP"), and not by `ObjectWant`.
    fn by_slices(&self) -> bool {
        match self {
            #[cfg(feature = "server")]
            Self::Server(..) => true,
            #[cfg(feature = "iroh")]
            Self::Iroh(_) => false,
            #[cfg(feature = "server-socket")]
            Self::Socket(..) => true,
        }
    }

    /// The HTTP chunk routes of the binding, for a fetch that runs beside
    /// the connection.
    #[cfg(any(feature = "server", feature = "server-socket"))]
    fn slice_routes(&self) -> Option<SliceRoutes> {
        match self {
            #[cfg(feature = "server")]
            Self::Server(_, http) => Some(SliceRoutes::Server(http.clone())),
            #[cfg(feature = "server-socket")]
            Self::Socket(socket, origin) => {
                Some(SliceRoutes::Socket(socket.clone(), origin.clone()))
            }
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// A WebSocket Ping, on the server binding (transport.md, 3.15,
    /// "Keep-alive and silent loss"). Nothing on the iroh binding, whose
    /// QUIC notices a lost path by itself, nor on a socket the application
    /// supplies, such as a browser's, which cannot send one.
    #[cfg_attr(not(feature = "server"), allow(dead_code))]
    async fn ping(&mut self) -> Result<()> {
        match self {
            #[cfg(feature = "server")]
            Self::Server(sink, _) => sink.ping().await,
            #[allow(unreachable_patterns)]
            _ => Ok(()),
        }
    }

    /// When the transport last received anything, where a silence of it
    /// is checked: the server binding's WebSocket alone, which sends
    /// [`ping`](Self::ping)s.
    fn heard(&self) -> Option<Heard> {
        match self {
            #[cfg(feature = "server")]
            Self::Server(sink, _) => Some(sink.heard()),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    fn close(&mut self) {
        match self {
            #[cfg(feature = "server")]
            Self::Server(sink, _) => sink.close(),
            #[cfg(feature = "iroh")]
            Self::Iroh(wire) => wire.close(),
            #[cfg(feature = "server-socket")]
            Self::Socket(socket, _) => socket.close(),
        }
    }
}

/// Where a connection's tasks and timers run: tokio's runtime for the
/// bindings this crate opens itself; the application's for a socket it
/// supplies, or the device's own tasks for a connection that has no socket
/// yet ([`socket::connect_socket_when_reachable`]).
#[derive(Clone)]
enum Runtime {
    #[cfg(any(feature = "server", feature = "iroh"))]
    Tokio,
    #[cfg(feature = "server-socket")]
    Supplied(Arc<dyn socket::ServerSocket>),
    #[cfg(feature = "server-socket")]
    Tasks(Arc<dyn crate::tasks::Tasks>),
}

impl Runtime {
    fn spawn(&self, task: impl std::future::Future<Output = ()> + MaybeSend + 'static) {
        match self {
            #[cfg(any(feature = "server", feature = "iroh"))]
            Self::Tokio => {
                tokio::spawn(task);
            }
            #[cfg(feature = "server-socket")]
            Self::Supplied(socket) => socket.spawn(Box::pin(task)),
            #[cfg(feature = "server-socket")]
            Self::Tasks(tasks) => tasks.spawn(Box::pin(task)),
        }
    }

    fn sleep(&self, duration: Duration) -> BoxFuture<'static, ()> {
        match self {
            #[cfg(any(feature = "server", feature = "iroh"))]
            Self::Tokio => Box::pin(tokio::time::sleep(duration)),
            #[cfg(feature = "server-socket")]
            Self::Supplied(socket) => socket.sleep(duration),
            #[cfg(feature = "server-socket")]
            Self::Tasks(tasks) => tasks.sleep(duration),
        }
    }
}

/// The connect route's URL for a peer's origin (transport.md, section
/// 3.15): `wss://` for HTTPS, `ws://` for HTTP to a loopback host only.
///
/// An origin is a scheme, a host and an optional port, and nothing else:
/// no user information, no path but an empty one or `/`, no query and no
/// fragment. The loopback exception compares the host the origin parses
/// to, not its text.
///
/// # Errors
///
/// [`Error::NotAllowed`] for any other origin.
#[cfg(any(feature = "server", feature = "server-socket"))]
pub fn connect_url(origin: &str) -> Result<String> {
    let path = frasil_transport::peer::CONNECT_PATH;
    let (secure, rest) = if let Some(rest) = origin.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = origin.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(Error::NotAllowed("a peer's origin must be HTTPS"));
    };
    let (host, port) = parse_authority(rest.strip_suffix('/').unwrap_or(rest)).ok_or(
        Error::NotAllowed("a peer's origin is a scheme, a host and a port"),
    )?;
    let authority = match port {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    if secure {
        return Ok(format!("wss://{authority}{path}"));
    }
    if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]" {
        return Ok(format!("ws://{authority}{path}"));
    }
    Err(Error::NotAllowed("a peer's origin must be HTTPS"))
}

/// An origin's authority, `host[:port]`, as its host and port: `None` for
/// user information, a path, a query or a fragment, an empty host, a host
/// of other characters than a DNS name's or an IPv4 address's, a bracketed
/// host that is not an IPv6 address, or a port that is not 1 to 5 digits
/// of at most 65,535.
#[cfg(any(feature = "server", feature = "server-socket"))]
fn parse_authority(authority: &str) -> Option<(&str, Option<u16>)> {
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let (host, rest) = authority.split_at(end + 1);
        let inner = &host[1..host.len() - 1];
        inner.parse::<core::net::Ipv6Addr>().ok()?;
        match rest {
            "" => (host, None),
            _ => (host, Some(rest.strip_prefix(':')?)),
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let name_ok = host.starts_with('[')
        || (!host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')));
    if !name_ok {
        return None;
    }
    let port = match port {
        None => None,
        Some(digits) => {
            if digits.is_empty() || digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            Some(digits.parse::<u16>().ok()?)
        }
    };
    Some((host, port))
}

/// The acknowledger a server binding's peer is kept under: the
/// connection's `channel` (transport.md, "Whose acknowledgement"), which
/// only the origin's holder can answer to.
#[cfg(any(feature = "server", feature = "server-socket", feature = "iroh"))]
fn origin_acknowledger(origin: &str) -> Acknowledger {
    Acknowledger::Peer(frasil_transport::peer::server_channel(origin))
}

/// Reads one message of a device-to-peer connection, of the class its type
/// travels in: the server binding carries every class on one WebSocket.
#[cfg(any(feature = "server", feature = "server-socket"))]
fn read(bytes: &[u8]) -> std::result::Result<Option<Message>, String> {
    use frasil_transport::frame::{Extensions, StreamClass};
    let class = match frasil_base::cbor::decode(bytes)
        .ok()
        .and_then(|value| value.as_map().ok().and_then(|map| map.get(&0).cloned()))
        .and_then(|code| code.as_unsigned().ok())
        .and_then(MessageType::from_code)
    {
        Some(MessageType::Sync | MessageType::Open | MessageType::AdapterSync) => StreamClass::Sync,
        Some(MessageType::Ephemeral) => StreamClass::Ephemeral,
        _ => StreamClass::Control,
    };
    // A device reads deposit tokens' answers only on the connections of
    // its own it opens for them ([`Bare`]); it sends their requests nowhere
    // else, so a peer sends them nowhere else.
    let extensions = Extensions {
        deposit_tokens: cfg!(feature = "ext-deposit-tokens"),
        ..Extensions::NONE
    };
    frasil_transport::frame::read_message(bytes, class, ConnectionKind::DeviceToPeer, extensions)
        .map_err(|class| format!("{class:?}"))
}

/// What a WebSocket close code of section 2.5 means for the connection:
/// 4017, `reconnect`, opens it again; any other ends it (transport.md,
/// "Reconnecting elsewhere"). `None` for a close code of no section 2.5
/// code, which is a lost transport.
#[cfg(any(feature = "server", feature = "server-socket"))]
fn coded_close(code: u16) -> Option<Incoming> {
    match frasil_transport::Code::from_websocket(code)? {
        frasil_transport::Code::Reconnect => Some(Incoming::Reconnect),
        other => Some(Incoming::Refused(Why::closed_by(other.name()))),
    }
}

/// Sorts a received message into what the driver takes.
fn sort(message: Message) -> Option<Incoming> {
    if message.kind == MessageType::Sync {
        let sync = Sync::read(&message, ConnectionKind::DeviceToPeer).ok()?;
        let Scope::Space(space) = sync.scope else {
            return None;
        };
        return Some(Incoming::Sync(EventId(space), sync.message));
    }
    Some(Incoming::Control(message))
}

/// How long an administration connection runs at most.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
pub(crate) const ADMINISTRATION_DEADLINE: Duration = Duration::from_secs(20);

/// Stores this device's own skeleton events of a space at a peer over a
/// fresh administration connection on the server binding (transport.md,
/// section 3.10; peers.md, "Administration connections"): one present, of
/// the device's newest administrator pseudonym for the space, then only
/// that pseudonym's skeleton events and acknowledgements, and closed once
/// the peer has acknowledged them and its awaiting report is answered, or
/// once it can acknowledge none of those that still wait, having refused
/// them, or what they descend from, with a code that is not for now. A
/// skeleton cut goes only once the device has seen this peer take the
/// cut's record object, on a connection that presents the space
/// ([`PeerHandle::upload`]); until then it waits, with the events after it,
/// unless an erasure of the device's own is among them, which goes with
/// the cut. That connection must know the peer by the same name: here
/// `origin`, as `connect_server`, `connect_iroh_origin` and
/// `socket::connect_socket` know it. `connect_server`,
/// `connect_iroh_origin` and this function take `origin` as given, while
/// the `socket` functions trim a trailing `/` from it first, so a
/// connector that mixes them passes the origin in the same form, without
/// a trailing `/`. Returns whether anything was stored.
///
/// # Errors
///
/// [`Error::Connection`] when the connection or the present fails.
#[cfg(feature = "server")]
pub async fn administer_server(device: &Engine, origin: &str, space: EventId) -> Result<bool> {
    // An administration connection of a space shown to no peer is never
    // opened (ext-unhosted-spaces.md, "The client's rule").
    if !device.shown_to_peers(&space).await {
        return Ok(false);
    }
    let (sink, http, incoming_tx, incoming_rx, _) = server::open(origin).await?;
    let channel = frasil_transport::peer::server_channel(origin);
    let by = origin_acknowledger(origin);
    let mut wire = Wire::Server(sink, http);
    let done = administer(
        device,
        &mut wire,
        &Runtime::Tokio,
        &channel,
        by,
        incoming_tx,
        incoming_rx,
        space,
    )
    .await;
    wire.close();
    done
}

/// [`administer_server`] over the iroh binding, from a fresh endpoint key.
/// A skeleton cut goes once a connection that knows the peer by `peer`
/// saw it take the cut's record object: `connect_iroh` to that key, or
/// `connect_iroh_origin` with that key among its endpoints; or with an
/// erasure of the device's own that waits after it.
///
/// # Errors
///
/// [`Error::Connection`] when the dial, the handshake or the present fails.
#[cfg(feature = "iroh")]
pub async fn administer_iroh(
    device: &Engine,
    peer: [u8; 32],
    addresses: &[std::net::SocketAddr],
    relays: &[String],
    config: impl FnOnce(frasil_iroh::Config) -> frasil_iroh::Config,
    space: EventId,
) -> Result<bool> {
    if !device.shown_to_peers(&space).await {
        return Ok(false);
    }
    let (iroh_wire, channel, incoming_tx, incoming_rx, _) =
        iroh::open(peer, addresses, relays, config).await?;
    let mut wire = Wire::Iroh(iroh_wire);
    let done = administer(
        device,
        &mut wire,
        &Runtime::Tokio,
        &channel,
        Acknowledger::Peer(peer),
        incoming_tx,
        incoming_rx,
        space,
    )
    .await;
    wire.close();
    done
}

/// The next message of an administration connection, within its deadline,
/// on the connection's timers.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
async fn receive(
    incoming: &mut mpsc::UnboundedReceiver<Incoming>,
    runtime: &Runtime,
) -> Result<Incoming> {
    let deadline = runtime.sleep(ADMINISTRATION_DEADLINE);
    tokio::select! {
        message = incoming.recv() => match message {
            Some(Incoming::Closed(why)) => Err(Error::Connection(why)),
            Some(Incoming::Refused(why)) => Err(why.error()),
            // An administration connection is opened again whenever the
            // device has skeleton events to store; this one ends.
            Some(Incoming::Reconnect) => Err(Error::Connection("closed by the peer: reconnect".into())),
            Some(message) => Ok(message),
            None => Err(Error::Connection("ended".into())),
        },
        () = deadline => Err(Error::Timeout),
    }
}

/// How often an administration connection looks again at what it waits
/// for when no message arrives.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
const ADMINISTRATION_RECHECK: Duration = Duration::from_millis(100);

/// The device's own skeleton events of a space not yet acknowledged by a
/// peer.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
pub(crate) async fn pending_ids(device: &Engine, space: &EventId) -> Vec<EventId> {
    device.skeleton_waiting(space, None).await
}

/// What a mailbox ask of a space this device shows no peer is answered,
/// before anything reaches the peer (ext-unhosted-spaces.md, "The client's
/// rule").
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
const UNHOSTED_CODE: &str = "unhosted";

/// The start of the error of an administration connection whose present
/// the peer refused; the peer's reason code follows it.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
const ADMINISTRATOR_REFUSED: &str = "the peer refused the administrator pseudonym";

/// Whether an administration connection ended because the peer refused
/// its present `erased`: the peer holds the space's tombstone, so it
/// executed an erasure of the space and keeps nothing of it (peers.md,
/// "Erasure").
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
pub(crate) fn refused_as_erased(error: &Error) -> bool {
    error.peer_code() == Some(crate::refusal::ERASED)
}

/// One administration connection's flow, after the transport opened. A
/// connection that leaves the device's skeleton events as they were
/// passes the turn to the next of its pseudonyms with events that wait
/// ([`Engine::administration_at`]).
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
#[allow(clippy::too_many_arguments)]
async fn administer(
    device: &Engine,
    wire: &mut Wire,
    runtime: &Runtime,
    channel: &Channel,
    by: Acknowledger,
    incoming_tx: mpsc::UnboundedSender<Incoming>,
    incoming: mpsc::UnboundedReceiver<Incoming>,
    space: EventId,
) -> Result<bool> {
    let waiting = pending_ids(device, &space).await;
    let done = administer_as(
        device,
        wire,
        runtime,
        channel,
        by,
        incoming_tx,
        incoming,
        space,
    )
    .await;
    let changed = pending_ids(device, &space).await != waiting;
    device.administration_ended(space, by, changed);
    done
}

/// [`administer`], for the pseudonym whose turn it is.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
#[allow(clippy::too_many_arguments)]
async fn administer_as(
    device: &Engine,
    wire: &mut Wire,
    runtime: &Runtime,
    channel: &Channel,
    by: Acknowledger,
    incoming_tx: mpsc::UnboundedSender<Incoming>,
    mut incoming: mpsc::UnboundedReceiver<Incoming>,
    space: EventId,
) -> Result<bool> {
    // The handshake, with the administration purpose.
    let hello = match receive(&mut incoming, runtime).await? {
        Incoming::Control(message) => message,
        _ => return Err(Error::Connection("no PeerHello".into())),
    };
    let nonce = device.platform().nonce::<32>()?;
    let side = DeviceSide::answer_with(channel, &hello, nonce, Purpose::Administration)
        .map_err(|closed| Error::Connection(format!("{:?}", closed.class)))?;
    wire.control(&side.hello).await?;
    // One present: the pseudonym whose turn it is, proved over the binding.
    let credential = Credential::Pseudonym.code();
    let Some((public, proof, pending)) = device
        .administration_at(&space, &by, |public| {
            frasil_peers::proof::presented(&side.binding, &space.0, credential, public)
        })
        .await
    else {
        return Ok(false);
    };
    // A pseudonym from before the device enrolled again: the connection
    // stores what it signed and answers no awaiting report, which only
    // the newest acknowledges, so it is done once nothing of its own
    // waits.
    let former = !device.is_newest_pseudonym(&space, &public).await;
    wire.control(
        &frasil_transport::messages::Present {
            request: 1,
            space: space.0,
            credential: credential.into(),
            public: public.to_vec(),
            proof: proof.to_vec(),
        }
        .encode(),
    )
    .await?;
    let send_events = |events: Vec<Vec<u8>>| {
        events
            .into_iter()
            .map(|signed| {
                Sync {
                    scope: Scope::Space(space.0),
                    message: SyncMessage {
                        space,
                        message: UnitMessage::Events {
                            events: vec![signed],
                        },
                    }
                    .encode(),
                }
                .encode()
            })
            .collect::<Vec<_>>()
    };
    let ids = |events: &[Vec<u8>]| -> BTreeSet<EventId> {
        events
            .iter()
            .filter_map(|signed| frasil_events::decode(signed).ok())
            .map(|event| event.id())
            .collect()
    };
    // A skeleton cut goes once this peer holds its record object, which
    // reaches it on the space's own connection (roster.md, "The record
    // object"): until the device has seen the peer take it, the cut waits
    // for a later connection, with the events after it. An erasure of the
    // device's own among them lifts this: the cut goes with it, so that
    // a record the peer refuses does not keep the erasure from it.
    let without = device.cuts_without_record(&space, &by).await;
    let mut pending = pending;
    if let Some(at) = pending.iter().position(|signed| {
        frasil_events::decode(signed).is_ok_and(|event| without.contains(&event.id()))
    }) {
        pending.truncate(at);
    }
    let sent = ids(&pending);
    // Each event sent, with its parents, in the order sent.
    let lineage: Vec<(EventId, Vec<EventId>)> = pending
        .iter()
        .filter_map(|signed| frasil_events::decode(signed).ok())
        .map(|event| (event.id(), event.parents().to_vec()))
        .collect();
    // The events sent that the peer refused here with a code that is not
    // for now, and did not store; and those it refused and stores all the
    // same.
    let mut refused: BTreeSet<EventId> = BTreeSet::new();
    let mut kept: BTreeSet<EventId> = BTreeSet::new();
    let mut granted = false;
    let mut answered = former;
    let mut stored = false;
    // The whole connection ends within its deadline, whatever the peer
    // sends meanwhile: while a skeleton cut awaits votes, the peer's
    // awaiting reports would keep it open, and the device opens another
    // when it has skeleton events to store.
    let deadline = runtime.sleep(ADMINISTRATION_DEADLINE);
    tokio::pin!(deadline);
    loop {
        // The device may hold another administration connection for the
        // space (a flush beside its own), and the peer acknowledges an event
        // on the connection that stored it: what this one waits for can be
        // settled without a message here, so it looks again now and then.
        let next = tokio::select! {
            next = receive(&mut incoming, runtime) => Some(next?),
            () = &mut deadline => return Ok(stored),
            () = runtime.sleep(ADMINISTRATION_RECHECK) => None,
        };
        let Some(next) = next else {
            let left = device.skeleton_waiting(&space, Some(&public)).await;
            if administered(
                granted,
                answered,
                &left,
                &sent,
                &settled(&lineage, &refused, &kept),
            ) {
                return Ok(stored);
            }
            continue;
        };
        match next {
            Incoming::Control(message) => match message.kind {
                MessageType::EventRefused
                    if EventRefused::read(&message)
                        .is_ok_and(|refused| refused.code == "extension_required") =>
                {
                    return Err(Error::Class("extension_required"));
                }
                MessageType::EventRefused if device.erasing().await.contains(&space) => {
                    let refused = EventRefused::read(&message).map_err(Error::class)?;
                    // Not a refusal of the present: `refused_as_erased`
                    // does not take it. Administration errors stay inside
                    // the device.
                    return Err(Error::Connection(format!(
                        "erasure store refused: {}",
                        refused.code
                    )));
                }
                // Refused for now: the peer judged nothing, and the event
                // waits as if unanswered. Refused with any other code: the
                // peer answers it no more here.
                MessageType::EventRefused => {
                    if let Ok(answer) = EventRefused::read(&message)
                        && answer.space == space.0
                        && !for_now(&answer.code)
                        && sent.contains(&EventId(answer.event))
                    {
                        if stored_all_the_same(&answer.code) {
                            kept.insert(EventId(answer.event));
                        } else {
                            refused.insert(EventId(answer.event));
                        }
                    }
                }
                MessageType::ErasureLate => {
                    let answer = frasil_transport::messages::ErasureLate::read(&message)
                        .map_err(Error::class)?;
                    if device.erasing().await.contains(&space) {
                        device.receive_erasure_late(space, answer).await?;
                        return Ok(stored);
                    }
                }
                MessageType::Granted => {
                    granted = true;
                    stored = !pending.is_empty();
                    for message in send_events(pending.clone()) {
                        wire.sync(space, &message, &incoming_tx).await?;
                    }
                }
                MessageType::Refused => {
                    let Ok(refused) = Refused::read(&message) else {
                        return Err(Error::Connection(format!(
                            "{ADMINISTRATOR_REFUSED}: unreadable"
                        )));
                    };
                    let detail = format!("{ADMINISTRATOR_REFUSED}: {}", refused.code);
                    return Err(Error::peer_refused(None, Some(refused.code), detail));
                }
                // The awaiting report: the requests and snapshots not yet
                // stable at the peer that this slot has not acknowledged.
                MessageType::Awaiting => {
                    // A residue has no checkpoint record or space keys and
                    // cannot vote. Its only store is its retained erasure.
                    // A former pseudonym acknowledges nothing.
                    if former || device.erasing().await.contains(&space) {
                        answered = true;
                        continue;
                    }
                    let Ok(awaiting) = frasil_transport::messages::Awaiting::read(&message) else {
                        continue;
                    };
                    let ids: Vec<EventId> = awaiting.ids.into_iter().map(EventId).collect();
                    if let Some(ack) = device.acknowledge_awaited(space, &ids).await? {
                        for message in send_events(vec![ack]) {
                            wire.sync(space, &message, &incoming_tx).await?;
                        }
                    } else {
                        answered = true;
                    }
                }
                _ => {}
            },
            Incoming::Sync(scope, bytes) if scope == space => {
                if let Ok(frasil_units::messages::Received::Message(SyncMessage {
                    message: UnitMessage::Ack { heads },
                    ..
                })) = SyncMessage::read(&bytes)
                {
                    device.acknowledge(space, by, &heads).await?;
                }
            }
            _ => {}
        }
        let left = device.skeleton_waiting(&space, Some(&public)).await;
        if administered(
            granted,
            answered,
            &left,
            &sent,
            &settled(&lineage, &refused, &kept),
        ) {
            return Ok(stored);
        }
    }
}

/// Whether a refusal code says only that the peer did not store an event
/// now, judging nothing of it (peers.md, "An event refused for now").
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
fn for_now(code: &str) -> bool {
    code == frasil_peers::Code::Busy.name() || code == frasil_peers::Code::RateLimited.name()
}

/// Whether a refusal code says that the peer stores the event all the
/// same: a second event at one author and `seq`, kept as fork evidence
/// (peers.md, 3.2 Storing an event). The events that name it as a parent
/// are stored and acknowledged like any other, and their acknowledgement
/// covers it.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
fn stored_all_the_same(code: &str) -> bool {
    code == frasil_peers::Code::Conflict.name()
}

/// Of the events an administration connection sent (`lineage`, each with
/// its parents), those the peer will not acknowledge on it: those it
/// refused with a code that is not for now, whether it did not store them
/// (`refused`) or stores them all the same (`kept`), and those that name
/// one it did not store as a parent, directly or through another, which
/// the peer holds pending and answers nothing for (peers.md, 3.2 Storing
/// an event, "Pending"). The peer answers an event once on a connection,
/// and this connection sends none again. The descent is followed to its
/// end, whatever order the events were sent in.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
fn settled(
    lineage: &[(EventId, Vec<EventId>)],
    refused: &BTreeSet<EventId>,
    kept: &BTreeSet<EventId>,
) -> BTreeSet<EventId> {
    let mut settled = refused.clone();
    loop {
        let before = settled.len();
        for (id, parents) in lineage {
            if parents.iter().any(|parent| settled.contains(parent)) {
                settled.insert(*id);
            }
        }
        if settled.len() == before {
            break;
        }
    }
    settled.extend(kept);
    settled
}

/// Whether an administration connection is done, from the skeleton events
/// of the pseudonym it presented that are still unacknowledged (`left`),
/// those it sent, and those of them the peer will not acknowledge on it
/// (`settled`). `answered` holds from the start for a pseudonym from
/// before the device enrolled again, which answers no report. Once the
/// pseudonym is granted, it ends once the peer acknowledged what it sent
/// and its awaiting report is answered; as soon as a skeleton event waits
/// that it did not send, whether or not the peer sends anything more on
/// it: one signed since it opened, such as a checkpoint's cut, or a cut it
/// held back, goes on the next connection, after what it needs (the cut's
/// record object) reached the peer; and as soon as every event that still
/// waits is settled, since nothing more comes for them here: they go on
/// the next connection, as once the space's own connection stored what
/// the peer lacked (peers.md, "Administration connections").
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
fn administered(
    granted: bool,
    answered: bool,
    left: &[EventId],
    sent: &BTreeSet<EventId>,
    settled: &BTreeSet<EventId>,
) -> bool {
    granted
        && ((answered && left.is_empty())
            || left.iter().any(|id| !sent.contains(id))
            || (!left.is_empty() && left.iter().all(|id| settled.contains(id))))
}

/// A connection of the device's own to a peer that presents nothing: a
/// fresh transport, as an administration connection is opened (transport.md,
/// 3.10 Connection purposes: a new transport session, no TLS session
/// resumption, no cookie, and on the iroh binding a fresh endpoint key),
/// with purpose 1 and no `Present`, bearer token or grant. A device asks a
/// peer's deposit keys, and deposits in device mailboxes, on such
/// connections, each a fresh one, and nothing on them carries the
/// device's Ed25519 key, `kc` or device ID (ext-deposit-tokens.md, 3.2 and
/// 3.6; transport.md, "A sender keeps what was refused"). It collects its
/// own device mailbox on one too, which then carries collections alone
/// ([`Bare::collect_own`]; transport.md, 3.12 What a peer learns of a
/// device). It carries one request at a time and is closed when dropped.
pub struct Bare {
    wire: Wire,
    side: DeviceSide,
    rx: mpsc::UnboundedReceiver<Incoming>,
    runtime: Runtime,
    request: u64,
    /// Set once the transport's readers end.
    ended: Arc<AtomicBool>,
}

impl core::fmt::Debug for Bare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bare")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

impl Drop for Bare {
    fn drop(&mut self) {
        self.wire.close();
    }
}

/// How long a [`Bare`] connection waits for one answer.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
pub(crate) const BARE_ANSWER: Duration = Duration::from_secs(20);

impl Bare {
    /// The handshake on a fresh transport, with purpose 1.
    async fn open(device: &Engine, opened: Opened, runtime: Runtime) -> Result<Self> {
        match handshake(device, opened, &runtime).await {
            Ok(Some(dialed)) => Ok(Self {
                wire: dialed.wire,
                side: dialed.side,
                rx: dialed.rx,
                runtime,
                request: 0,
                ended: dialed.ended,
            }),
            Ok(None) => Err(Error::Connection("closed by the peer: reconnect".into())),
            Err(unopened) => Err(unopened.into()),
        }
    }

    /// The services the peer's `PeerHello` lists.
    #[cfg_attr(not(feature = "ext-deposit-tokens"), allow(dead_code))]
    pub(crate) fn services(&self) -> Vec<frasil_transport::codes::Service> {
        self.side.peer_hello.services()
    }

    /// The next request number.
    pub(crate) fn next_request(&mut self) -> u64 {
        self.request += 1;
        self.request
    }

    /// Sends a control message and waits, within [`BARE_ANSWER`], for the
    /// control message that answers `request`: the message whose key 1 it
    /// is.
    ///
    /// # Errors
    ///
    /// [`Error::Connection`] when the transport ends; [`Error::Timeout`].
    pub(crate) async fn ask(&mut self, message: &[u8], request: u64) -> Result<Message> {
        self.wire.control(message).await?;
        let deadline = self.runtime.sleep(BARE_ANSWER);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                incoming = self.rx.recv() => match incoming {
                    Some(Incoming::Control(answer))
                        if answer.get(1).and_then(|v| v.as_unsigned().ok()) == Some(request) =>
                    {
                        return Ok(answer);
                    }
                    Some(Incoming::Closed(why)) => return Err(Error::Connection(why)),
                    Some(Incoming::Refused(why)) => return Err(why.error()),
                    Some(Incoming::Reconnect) => {
                        return Err(Error::Connection("closed by the peer: reconnect".into()));
                    }
                    Some(_) => {}
                    None => return Err(Error::Connection(CONNECTION_ENDED.into())),
                },
                () = &mut deadline => return Err(Error::Timeout),
            }
        }
    }

    /// Presents the upload key of the space's current state, and nothing
    /// else, proved over the connection's binding (transport.md, 3.11
    /// Presenting credentials), for a space draw (ext-deposit-tokens.md,
    /// 3.1.2 Drawing as a writer of a space). True once the peer grants
    /// the store right; false when the device holds no upload key of the
    /// space or the peer refuses it.
    ///
    /// # Errors
    ///
    /// As [`ask`](Self::ask).
    #[cfg(feature = "ext-deposit-tokens")]
    pub(crate) async fn present_upload(&mut self, device: &Engine, space: EventId) -> Result<bool> {
        // A space this device shows no peer draws nothing from one
        // (ext-unhosted-spaces.md, "The client's rule").
        if !device.shown_to_peers(&space).await {
            return Ok(false);
        }
        let me = device.device_id();
        let upload = device
            .read(&space, |replica| {
                let state = replica.current()?.clone();
                credentials(replica, &me, &state, false).and_then(|(_, upload)| upload)
            })
            .await
            .ok()
            .flatten();
        let Some(upload) = upload else {
            return Ok(false);
        };
        let request = self.next_request();
        let message = self
            .side
            .present(request, &space.0, Credential::Upload, &upload);
        let answer = self.ask(&message, request).await?;
        Ok(answer.kind == MessageType::Granted
            && Granted::read(&answer).is_ok_and(|granted| granted.rights.contains(&Right::Store)))
    }

    /// Sends a mailbox message and reads its answer: `Ok` for `Accepted`,
    /// the reason code of a `Refused`.
    ///
    /// # Errors
    ///
    /// As [`ask`](Self::ask); [`Error::Connection`] for an answer of
    /// another type.
    pub(crate) async fn put(
        &mut self,
        message: &[u8],
        request: u64,
    ) -> Result<std::result::Result<(), String>> {
        let answer = self.ask(message, request).await?;
        match answer.kind {
            MessageType::Accepted => Ok(Ok(())),
            MessageType::Refused => Refused::read(&answer)
                .map(|refused| Err(refused.code))
                .map_err(|class| Error::Connection(format!("{class:?}"))),
            other => Err(Error::Connection(format!("an answer of type {other:?}"))),
        }
    }

    /// Whether the transport still runs: false once the peer closed it or
    /// it was lost.
    pub(crate) fn is_open(&self) -> bool {
        !self.ended.load(Ordering::Acquire)
    }

    /// Collects this device's own device mailbox after the item `after`,
    /// signed with its identity key over this connection's binding
    /// (transport.md, "Collecting a device mailbox"): the items, or the
    /// reason code of a `Refused`. A connection that collects carries
    /// nothing else (transport.md, 3.12 What a peer learns of a device):
    /// the caller keeps it for collections alone.
    ///
    /// # Errors
    ///
    /// As [`ask`](Self::ask); [`Error::Connection`] for an answer of
    /// another type.
    pub(crate) async fn collect_own(
        &mut self,
        device: &Engine,
        after: Option<[u8; 16]>,
    ) -> Result<MailboxAnswer> {
        let request = self.next_request();
        let message = {
            let seed = zeroize::Zeroizing::new(device.keys().identity_seed_bytes());
            frasil_transport::mailbox::collect(
                request,
                &seed,
                device.signer().kc(),
                &self.side.binding,
                after,
            )
        };
        let answer = self.ask(&message, request).await?;
        match answer.kind {
            MessageType::MailboxItems => frasil_transport::mailbox::MailboxItems::read(&answer)
                .map(|items| Ok(items.items))
                .map_err(|class| Error::Connection(format!("{class:?}"))),
            MessageType::Refused => Refused::read(&answer)
                .map(|refused| Err(Error::refused_with(refused.code)))
                .map_err(|class| Error::Connection(format!("{class:?}"))),
            other => Err(Error::Connection(format!("an answer of type {other:?}"))),
        }
    }
}

/// A [`Bare`] connection over the server binding's WebSocket: a new
/// WebSocket of its own, with no cookie.
///
/// # Errors
///
/// [`Error::Connection`] when the WebSocket does not open or the handshake
/// fails.
#[cfg(feature = "server")]
pub async fn bare_server(device: &Engine, origin: &str) -> Result<Bare> {
    let (sink, http, tx, rx, ended) = server::open(origin).await?;
    let opened = Opened {
        wire: Wire::Server(sink, http),
        channel: frasil_transport::peer::server_channel(origin),
        tx,
        rx,
        ended,
    };
    Bare::open(device, opened, Runtime::Tokio).await
}

/// A [`Bare`] connection over the iroh binding, from a fresh endpoint key.
/// Its receivers read ext-deposit-tokens.md's answers, types 41 and 43,
/// in a build with that feature, whatever `config` sets.
///
/// # Errors
///
/// [`Error::Connection`] when the dial or the handshake fails.
#[cfg(feature = "iroh")]
pub async fn bare_iroh(
    device: &Engine,
    peer: [u8; 32],
    addresses: &[std::net::SocketAddr],
    relays: &[String],
    config: impl FnOnce(frasil_iroh::Config) -> frasil_iroh::Config,
) -> Result<Bare> {
    let config = |base| {
        config(base).extensions(frasil_transport::frame::Extensions {
            deposit_tokens: cfg!(feature = "ext-deposit-tokens"),
            ..frasil_transport::frame::Extensions::NONE
        })
    };
    let (wire, channel, tx, rx, ended) = iroh::open(peer, addresses, relays, config).await?;
    let opened = Opened {
        wire: Wire::Iroh(wire),
        channel,
        tx,
        rx,
        ended,
    };
    Bare::open(device, opened, Runtime::Tokio).await
}

/// Connects to a peer over the server binding (transport.md, section
/// 3.15): `origin` is the peer's origin, such as
/// `https://peer.example.org`; plain `http` only to a loopback host. The
/// connection presents `spaces` and runs until it closes. When the peer
/// closes it with `reconnect`, or the WebSocket is lost, it connects again
/// through the same origin (transport.md, "Reconnecting elsewhere",
/// "Connecting again after a loss"). A WebSocket on which nothing at all
/// arrives for 45 seconds is sent a Ping, and is lost once nothing arrives
/// for 15 seconds after it; so is one that, for a minute, takes nothing of
/// a message being sent and delivers nothing (transport.md, 3.15,
/// "Keep-alive and silent loss"). The record object of a
/// skeleton cut uploaded on it ([`PeerHandle::upload`]) lets the cut go
/// on an administration connection by the same origin
/// ([`administer_server`], `socket::administer_socket`). It takes
/// `origin` as given, while the `socket` functions trim a trailing `/`
/// from it first, so a connector that mixes them passes the origin in the
/// same form, without a trailing `/`.
///
/// # Errors
///
/// [`Error::Connection`] when the WebSocket does not open, the peer does
/// not echo the subprotocol, or the handshake fails.
#[cfg(feature = "server")]
pub async fn connect_server(
    device: &Engine,
    origin: &str,
    spaces: Vec<EventId>,
) -> Result<PeerHandle> {
    let by = origin_acknowledger(origin);
    let redial = server_redial(origin);
    let opened = redial().await?;
    start(
        device.clone(),
        opened,
        Runtime::Tokio,
        by,
        Vec::new(),
        Some(redial),
        spaces,
    )
    .await
}

/// Connects to a peer over the server binding, as [`connect_server`] does,
/// but returns at once, before any WebSocket opens: the connection has no
/// transport yet ([`PeerStatus::opening`], `reconnecting`). It dials at
/// once, and after each attempt that fails, whose WebSocket does not open
/// or whose handshake does not complete, it dials again under the waits of
/// a connection that was lost: a random wait whose bound starts at
/// `reconnect_wait` and doubles to `reconnect_wait_cap`, for as long as it
/// takes (transport.md, "Connecting again after a loss"). Once a transport
/// runs, the connection goes on as [`connect_server`]'s. A close code
/// other than `reconnect`, or a `PeerHello` the device refuses, as of
/// another version or revision, ends it, with the reason in
/// [`PeerStatus::closed`], as it ends a connection that had been open.
/// Commands given meanwhile wait for the first transport, as they wait
/// while a connection connects again after a loss. It spawns on tokio's
/// runtime, so it is called from within one.
///
/// # Errors
///
/// [`Error::NotAllowed`] for an origin [`connect_url`] refuses.
#[cfg(feature = "server")]
pub fn connect_server_when_reachable(
    device: &Engine,
    origin: &str,
    spaces: Vec<EventId>,
) -> Result<PeerHandle> {
    connect_url(origin)?;
    Ok(start_unopened(
        device.clone(),
        Runtime::Tokio,
        origin_acknowledger(origin),
        server_redial(origin),
        spaces,
    ))
}

/// Opens a WebSocket of the server binding to `origin`, each time it is
/// called.
#[cfg(feature = "server")]
fn server_redial(origin: &str) -> Redial {
    let origin = origin.to_owned();
    Arc::new(move || {
        let origin = origin.clone();
        Box::pin(async move {
            let (sink, http, tx, rx, ended) = server::open(&origin).await?;
            Ok(Opened {
                wire: Wire::Server(sink, http),
                channel: frasil_transport::peer::server_channel(&origin),
                tx,
                rx,
                ended,
            })
        })
    })
}

/// Connects to a peer over the iroh binding's `frasil/p1/peer`
/// (transport.md, section 3.16), from a fresh endpoint key: the peer's
/// stable endpoint key, its addresses and relays. `config` shapes the
/// fresh endpoint, such as [`frasil_iroh::Config::loopback`]. When the
/// peer closes the connection with `reconnect`, or the connection is lost,
/// it dials the same endpoint key again, from a fresh endpoint key
/// (transport.md, "Reconnecting elsewhere", "Connecting again after a
/// loss"). Acknowledgements are kept under that key: one taken from
/// no discovery, such as a peer ticket's (section 3.12). The record object
/// of a skeleton cut uploaded on it ([`PeerHandle::upload`]) lets the cut
/// go on an administration connection to that key ([`administer_iroh`]).
///
/// # Errors
///
/// [`Error::Connection`] when the dial or the handshake fails.
#[cfg(feature = "iroh")]
pub async fn connect_iroh(
    device: &Engine,
    peer: [u8; 32],
    addresses: &[std::net::SocketAddr],
    relays: &[String],
    config: impl Fn(frasil_iroh::Config) -> frasil_iroh::Config + Send + std::marker::Sync + 'static,
    spaces: Vec<EventId>,
) -> Result<PeerHandle> {
    let endpoints = vec![(peer, addresses.to_vec())];
    connect_iroh_keys(
        device,
        endpoints,
        relays,
        config,
        Acknowledger::Peer(peer),
        spaces,
    )
    .await
}

/// Connects to the peer at `origin` over the iroh binding, by the endpoint
/// keys its discovery lists, `endpoint` and `endpoints` of its `iroh`
/// ([`discovery_endpoints`]), each with the addresses to dial it at, if
/// any (transport.md, "The server binding"). Every key is the origin's
/// peer, so acknowledgements are kept under the origin, whichever of its
/// machines answers (section 3.12). The device dials the keys in turn: the
/// first that connects; after a `reconnect` close, a lost transport, or an
/// attempt that fails, the next one (transport.md, "Reconnecting
/// elsewhere", "Connecting again after a loss"). The
/// record object of a skeleton cut uploaded on it ([`PeerHandle::upload`])
/// lets the cut go on an administration connection by the origin or by
/// any of these keys ([`administer_iroh`]).
///
/// # Errors
///
/// [`Error::Invalid`] for no key; [`Error::Connection`] when no key's dial
/// and handshake succeed.
#[cfg(feature = "iroh")]
pub async fn connect_iroh_origin(
    device: &Engine,
    origin: &str,
    endpoints: &[([u8; 32], Vec<std::net::SocketAddr>)],
    relays: &[String],
    config: impl Fn(frasil_iroh::Config) -> frasil_iroh::Config + Send + std::marker::Sync + 'static,
    spaces: Vec<EventId>,
) -> Result<PeerHandle> {
    if endpoints.is_empty() {
        return Err(Error::Invalid("no endpoint key"));
    }
    connect_iroh_keys(
        device,
        endpoints.to_vec(),
        relays,
        config,
        origin_acknowledger(origin),
        spaces,
    )
    .await
}

/// The endpoint keys of a peer's discovery document, the body of
/// `GET /.well-known/frasil`: `iroh.endpoint` first, then each other key
/// of `iroh.endpoints`, at most 256 (transport.md, "The server binding").
/// None for a document without `iroh`, or one that does not read.
#[cfg(feature = "server")]
pub fn discovery_endpoints(document: &[u8]) -> Vec<[u8; 32]> {
    fn key(value: &serde_json::Value) -> Option<[u8; 32]> {
        let text = value.as_str()?;
        if text.len() != 64 {
            return None;
        }
        let mut key = [0; 32];
        for (byte, pair) in key.iter_mut().zip(text.as_bytes().chunks(2)) {
            *byte = u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        Some(key)
    }
    let Ok(document) = serde_json::from_slice::<serde_json::Value>(document) else {
        return Vec::new();
    };
    let Some(iroh) = document.get("iroh") else {
        return Vec::new();
    };
    let mut keys: Vec<[u8; 32]> = iroh.get("endpoint").and_then(key).into_iter().collect();
    let listed = iroh
        .get("endpoints")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    for listed in listed.iter().filter_map(key) {
        if keys.len() < 256 && !keys.contains(&listed) {
            keys.push(listed);
        }
    }
    keys
}

/// Connects over the iroh binding by any of `endpoints`, in turn, keeping
/// acknowledgements under `by`.
#[cfg(feature = "iroh")]
async fn connect_iroh_keys(
    device: &Engine,
    endpoints: Vec<([u8; 32], Vec<std::net::SocketAddr>)>,
    relays: &[String],
    config: impl Fn(frasil_iroh::Config) -> frasil_iroh::Config + Send + std::marker::Sync + 'static,
    by: Acknowledger,
    spaces: Vec<EventId>,
) -> Result<PeerHandle> {
    let count = endpoints.len();
    // Every key is the peer's, so an administration connection by any of
    // them reaches the peer this connection uploads to.
    let also = endpoints
        .iter()
        .map(|(key, _)| Acknowledger::Peer(*key))
        .filter(|key| *key != by)
        .collect();
    let (endpoints, relays, config) = (Arc::new(endpoints), relays.to_vec(), Arc::new(config));
    // Each dial takes the next key: after a `reconnect` close, or a key
    // that failed, another of the peer's machines.
    let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let redial: Redial = Arc::new(move || {
        let (endpoints, relays, config) = (endpoints.clone(), relays.clone(), config.clone());
        let at = next.fetch_add(1, Ordering::Relaxed) % endpoints.len();
        Box::pin(async move {
            let (peer, addresses) = &endpoints[at];
            let (wire, channel, tx, rx, ended) =
                iroh::open(*peer, addresses, &relays, |fresh| config(fresh)).await?;
            Ok(Opened {
                wire: Wire::Iroh(wire),
                channel,
                tx,
                rx,
                ended,
            })
        })
    });
    let mut opened = redial().await;
    for _ in 1..count {
        if opened.is_ok() {
            break;
        }
        opened = redial().await;
    }
    start(
        device.clone(),
        opened?,
        Runtime::Tokio,
        by,
        also,
        Some(redial),
        spaces,
    )
    .await
}

/// A transport whose handshake completed.
struct Dialed {
    wire: Wire,
    side: DeviceSide,
    tx: mpsc::UnboundedSender<Incoming>,
    rx: mpsc::UnboundedReceiver<Incoming>,
    ended: Arc<AtomicBool>,
}

/// The device's side of the handshake on a fresh transport: the peer's
/// `PeerHello`, answered by `Hello` with purpose 1. `None` when the peer
/// closes the transport with `reconnect` first.
async fn handshake(
    device: &Engine,
    opened: Opened,
    runtime: &Runtime,
) -> std::result::Result<Option<Dialed>, Unopened> {
    let Opened {
        mut wire,
        channel,
        tx,
        mut rx,
        ended,
    } = opened;
    let deadline = runtime.sleep(HELLO_DEADLINE);
    let hello = tokio::select! {
        message = rx.recv() => match message {
            Some(Incoming::Control(message)) => message,
            Some(Incoming::Closed(why)) => return Err(Unopened::Lost(Error::Connection(why))),
            Some(Incoming::Refused(why)) => return Err(Unopened::Refused(why)),
            Some(Incoming::Reconnect) => return Ok(None),
            _ => return Err(Unopened::Refused("no PeerHello".into())),
        },
        () = deadline => {
            return Err(Unopened::Lost(Error::Connection(
                "the PeerHello did not come".into(),
            )));
        }
    };
    let nonce = device
        .platform()
        .nonce::<32>()
        .map_err(|error| Unopened::Refused(error.to_string().into()))?;
    // A `PeerHello` of another version or revision ends the connection:
    // connecting again would only meet it again.
    let side = DeviceSide::answer_with(&channel, &hello, nonce, Purpose::SpaceTraffic)
        .map_err(|closed| Unopened::Refused(format!("{:?}", closed.class).into()))?;
    if let Err(error) = wire.control(&side.hello).await {
        return match reader_end(&mut rx, runtime).await {
            Some(Ended::Reconnect) => Ok(None),
            Some(Ended::Refused(why)) => Err(Unopened::Refused(why)),
            _ => Err(Unopened::Lost(error)),
        };
    }
    Ok(Some(Dialed {
        wire,
        side,
        tx,
        rx,
        ended,
    }))
}

/// Once a write failed: how the transport's reader says it ended, the
/// peer's `reconnect` among the reasons; `None` when it does not say so
/// within [`READER_SETTLE`].
async fn reader_end(
    incoming: &mut mpsc::UnboundedReceiver<Incoming>,
    runtime: &Runtime,
) -> Option<Ended> {
    let mut settle = runtime.sleep(READER_SETTLE);
    loop {
        tokio::select! {
            message = incoming.recv() => match message {
                Some(Incoming::Reconnect) => return Some(Ended::Reconnect),
                Some(Incoming::Closed(why)) => return Some(Ended::Closed(why)),
                Some(Incoming::Refused(why)) => return Some(Ended::Refused(why)),
                Some(_) => {}
                None => return None,
            },
            () = &mut settle => return None,
        }
    }
}

fn lock(status: &Mutex<PeerStatus>) -> std::sync::MutexGuard<'_, PeerStatus> {
    status.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why a connection has no transport while it dials ([`dial_again`]).
#[derive(Clone, Copy)]
enum Away<'a> {
    /// The peer closed the last transport with `reconnect`.
    Reconnect,
    /// The last transport was lost, for this reason.
    Lost(&'a str),
    /// No transport of the connection has run yet (`start_unopened`).
    #[cfg_attr(
        not(any(feature = "server", feature = "server-socket")),
        allow(dead_code)
    )]
    Unopened,
}

impl Away<'_> {
    /// Whether the connection may stay away for long: after a loss, or
    /// before its first transport, whose peer may be unreachable for
    /// hours. A wait then ends for an ask to dial now, and a mailbox
    /// message is answered at once.
    fn long(self) -> bool {
        !matches!(self, Self::Reconnect)
    }
}

/// Connects again after a `reconnect` close, or after the transport was
/// lost (transport.md, "Reconnecting elsewhere", "Connecting again after a
/// loss"), or connects for the first time (`Away::Unopened`): waits a
/// random time from 0 to `bound`, then opens a fresh transport to the same
/// peer and runs its handshake, doubling the bound after each attempt that
/// fails, to at most `reconnect_wait_cap`, for as long as it takes. A first
/// connection's first attempt starts at once, with no wait, and the bound
/// of the wait after it is `bound`. Returns the transport and the bound of
/// the wait before it, `None` when it opened with none, or why the
/// connection ends instead: the device closed it, the peer closed it with
/// another code or sent a `PeerHello` the device refuses, or it cannot open
/// another transport, when the reason is the loss. Commands taken
/// meanwhile are held.
///
/// An ask of [`PeerHandle::dial_now`] goes into `dialing`, and is answered
/// by the next attempt: at its failure here, and once its transport runs by
/// the caller. During a wait after a loss, or between a first connection's
/// attempts, it ends the wait, so that the attempt starts at once, under
/// the same bound, and one that fails doubles it as any does; the wait
/// after a `reconnect` close, which the peer asked for, runs out as it
/// would. One already in `dialing` when a wait after a loss would start,
/// as when the transport was found lost as the network came back
/// ([`PeerHandle::online`]), skips that wait. Asks taken before an
/// attempt's end are noticed go with it: each ask starts at most one
/// attempt. [`PeerHandle::redial_soon`] and [`PeerHandle::online`] ask as
/// [`PeerHandle::dial_now`] does, with no answer awaited.
#[allow(clippy::too_many_arguments)]
async fn dial_again(
    device: &Engine,
    runtime: &Runtime,
    redial: &Redial,
    status: &Mutex<PeerStatus>,
    commands: &mut mpsc::UnboundedReceiver<Command>,
    held: &mut VecDeque<Command>,
    dialing: &mut Vec<Option<DialReply>>,
    mut bound: Duration,
    after: Away<'_>,
) -> std::result::Result<(Dialed, Option<Duration>), Why> {
    let ended = |dialing: &mut Vec<Option<DialReply>>, why: Why| {
        answer_dialing(dialing, &Err(why.clone()));
        Err(why)
    };
    let long = after.long();
    // A first connection dials at once; every other attempt waits.
    let mut waits = !matches!(after, Away::Unopened);
    loop {
        if waits {
            let random = match device.platform().nonce::<8>() {
                Ok(random) => random,
                Err(error) => return ended(dialing, error.to_string().into()),
            };
            let wait = random_wait_with(bound, random);
            lock(status).reconnect_wait = Some((bound, wait));
            // Only a wait that may last long ends for an ask to dial now,
            // and one taken before it starts, as when the network came
            // back, skips it.
            if !long || dialing.is_empty() {
                let now = long.then_some(());
                let waited = away(runtime.sleep(wait), commands, held, dialing, long, now);
                if waited.await.is_none() {
                    return ended(dialing, "closed by the device".into());
                }
            }
        }
        lock(status).reconnect_attempts += 1;
        let attempt = async {
            let opened = tokio::select! {
                opened = redial() => opened,
                () = runtime.sleep(REDIAL_DEADLINE) => {
                    Err(Error::Connection("the transport did not open".into()))
                }
            };
            match opened {
                Ok(opened) => handshake(device, opened, runtime).await,
                Err(Error::Unsupported(why)) => Err(Unopened::Refused(
                    match after {
                        Away::Reconnect => format!("closed by the peer: reconnect ({why})"),
                        Away::Lost(lost) => lost.to_owned(),
                        Away::Unopened => why.to_owned(),
                    }
                    .into(),
                )),
                Err(error) => Err(Unopened::Lost(error)),
            }
        };
        let failed = match away(attempt, commands, held, dialing, long, None).await {
            None => return ended(dialing, "closed by the device".into()),
            Some(Ok(Some(dialed))) => return Ok((dialed, waits.then_some(bound))),
            // Only a `reconnect` close, or a transport lost or never
            // opened, is an attempt that failed; any other close code, or
            // a refused `PeerHello`, ends the connection.
            Some(Err(Unopened::Refused(why))) => return ended(dialing, why),
            Some(Ok(None)) => "closed by the peer: reconnect".into(),
            // A handshake the peer answered 400 to 499 is an attempt that
            // failed too, and an ask to dial now hears the refusal.
            Some(Err(Unopened::Lost(error))) => Why::of(&error),
        };
        // The asks taken before the failure was noticed went with this
        // attempt: none of them starts another.
        if !take_ready(commands, held, dialing, long) {
            return ended(dialing, "closed by the device".into());
        }
        answer_dialing(dialing, &Err(failed));
        if waits {
            bound = reconnect_bound_after(bound);
        }
        waits = true;
    }
}

/// Runs the handshake, then spawns the connection's driver. A first
/// transport the peer closes with `reconnect` is followed as any other
/// (transport.md, "Reconnecting elsewhere"): the connection starts
/// reconnecting.
async fn start(
    device: Engine,
    opened: Opened,
    runtime: Runtime,
    by: Acknowledger,
    also: Vec<Acknowledger>,
    redial: Option<Redial>,
    spaces: Vec<EventId>,
) -> Result<PeerHandle> {
    let status = Arc::new(Mutex::new(PeerStatus::default()));
    let (commands, commands_rx) = mpsc::unbounded_channel();
    // Each space is presented first, on whichever transport the connection
    // opens.
    let held: VecDeque<Command> = spaces.into_iter().map(Command::Attach).collect();
    let first = handshake(&device, opened, &runtime).await?;
    let closing = Arc::new(AtomicBool::new(false));
    let phase = watch::Sender::new(Phase::Carrying);
    let link = device.next_source_link();
    let handle = PeerHandle {
        status: status.clone(),
        commands,
        by,
        closing: closing.clone(),
        phase: phase.clone(),
        link,
    };
    let spawner = runtime.clone();
    match first {
        Some(dialed) => {
            let (mut driver, rx) =
                Driver::new(device, dialed, runtime, (by, link), redial, status, held);
            driver.closing = closing;
            driver.phase = phase;
            driver.also = also;
            spawner.spawn(driver.serve_to_end(rx, commands_rx));
        }
        None => {
            let Some(redial) = redial else {
                return Err(Error::Connection("closed by the peer: reconnect".into()));
            };
            lock(&status).reconnecting = true;
            phase.send_replace(Phase::Retrying(None));
            spawner.spawn(serve_from_dial(
                First {
                    device,
                    runtime,
                    by,
                    link,
                    also,
                    redial,
                    status,
                    closing,
                    phase,
                },
                commands_rx,
                held,
                Away::Reconnect,
            ));
        }
    }
    Ok(handle)
}

/// A connection with no transport yet: it presents `spaces` on its first,
/// which its driver dials at once and, after each attempt that fails,
/// again under the waits of a connection that was lost, for as long as it
/// takes ([`dial_again`]). Until one runs, its status is `reconnecting`
/// and `opening`, its phase `Retrying` with no loss, and the commands it
/// takes wait as they do while a connection connects again after a loss.
#[cfg(any(feature = "server", feature = "server-socket"))]
fn start_unopened(
    device: Engine,
    runtime: Runtime,
    by: Acknowledger,
    redial: Redial,
    spaces: Vec<EventId>,
) -> PeerHandle {
    let status = Arc::new(Mutex::new(PeerStatus {
        reconnecting: true,
        opening: true,
        ..PeerStatus::default()
    }));
    let (commands, commands_rx) = mpsc::unbounded_channel();
    let held: VecDeque<Command> = spaces.into_iter().map(Command::Attach).collect();
    let closing = Arc::new(AtomicBool::new(false));
    let phase = watch::Sender::new(Phase::Retrying(None));
    let link = device.next_source_link();
    let handle = PeerHandle {
        status: status.clone(),
        commands,
        by,
        closing: closing.clone(),
        phase: phase.clone(),
        link,
    };
    let spawner = runtime.clone();
    spawner.spawn(serve_from_dial(
        First {
            device,
            runtime,
            by,
            link,
            also: Vec::new(),
            redial,
            status,
            closing,
            phase,
        },
        commands_rx,
        held,
        Away::Unopened,
    ));
    handle
}

/// What a connection that has no transport running starts from.
struct First {
    device: Engine,
    runtime: Runtime,
    by: Acknowledger,
    /// The connection's number among the sources of its spaces.
    link: u64,
    also: Vec<Acknowledger>,
    redial: Redial,
    status: Arc<Mutex<PeerStatus>>,
    closing: Arc<AtomicBool>,
    phase: watch::Sender<Phase>,
}

/// Dials a connection's transport, when its first was closed with
/// `reconnect` (`Away::Reconnect`) or it has had none (`Away::Unopened`),
/// then runs the connection over it to its end; or records why the
/// connection ended before one ran.
async fn serve_from_dial(
    first: First,
    mut commands: mpsc::UnboundedReceiver<Command>,
    mut held: VecDeque<Command>,
    after: Away<'static>,
) {
    let First {
        device,
        runtime,
        by,
        link,
        also,
        redial,
        status,
        closing,
        phase,
    } = first;
    let mut dialing = Vec::new();
    let dialed = dial_again(
        &device,
        &runtime,
        &redial,
        &status,
        &mut commands,
        &mut held,
        &mut dialing,
        reconnect_wait(),
        after,
    )
    .await;
    match dialed {
        Ok((dialed, bound)) => {
            {
                let mut status = lock(&status);
                status.reconnecting = false;
                status.opening = false;
                // A first transport is no connecting again.
                if !matches!(after, Away::Unopened) {
                    status.reconnects += 1;
                }
            }
            phase.send_replace(Phase::Carrying);
            answer_dialing(&mut dialing, &Ok(()));
            let (mut driver, rx) = Driver::new(
                device,
                dialed,
                runtime,
                (by, link),
                Some(redial),
                status,
                held,
            );
            driver.last_bound = bound;
            driver.closing = closing;
            driver.phase = phase;
            driver.also = also;
            driver.serve_to_end(rx, commands).await;
        }
        Err(why) => {
            device.source_link_ended(link);
            {
                let mut status = lock(&status);
                status.reconnecting = false;
                status.opening = false;
                status.end(&why);
            }
            phase.send_replace(Phase::Ended(why.text));
        }
    }
}

/// Runs `future` while taking the device's commands: `None` when the
/// device closes the connection meanwhile. Every other command is held, to
/// be carried out on the next transport, once: one that repeats a command
/// already held is dropped ([`repeats`]). While the connection connects
/// again after a loss, or dials for its first transport (`lost`, as
/// [`Away::long`] says), which may take long, a mailbox message is
/// answered at once that the connection ended, as one in flight is when
/// its transport ends. An ask to dial now ([`PeerHandle::dial_now`],
/// [`PeerHandle::redial_soon`], [`PeerHandle::online`]) goes into
/// `dialing`; given `now`, the first ends the step with it, once every
/// command already sent is taken too. [`PeerHandle::offline`] is dropped:
/// no transport runs that it would concern.
async fn away<T>(
    future: impl std::future::Future<Output = T>,
    commands: &mut mpsc::UnboundedReceiver<Command>,
    held: &mut VecDeque<Command>,
    dialing: &mut Vec<Option<DialReply>>,
    lost: bool,
    mut now: Option<T>,
) -> Option<T> {
    let mut future = std::pin::pin!(future);
    loop {
        tokio::select! {
            out = &mut future => return Some(out),
            command = commands.recv() => match command {
                Some(Command::Close) | None => return None,
                Some(command) => {
                    let asked = matches!(command, Command::Redial(_) | Command::Online);
                    take_away(command, held, dialing, lost);
                    if asked && let Some(out) = now.take() {
                        return take_ready(commands, held, dialing, lost).then_some(out);
                    }
                }
            },
        }
    }
}

/// Takes every command already sent, as [`away`] does; `false` when the
/// device closed the connection among them.
fn take_ready(
    commands: &mut mpsc::UnboundedReceiver<Command>,
    held: &mut VecDeque<Command>,
    dialing: &mut Vec<Option<DialReply>>,
    lost: bool,
) -> bool {
    loop {
        match commands.try_recv() {
            Ok(Command::Close) | Err(mpsc::error::TryRecvError::Disconnected) => return false,
            Ok(command) => take_away(command, held, dialing, lost),
            Err(mpsc::error::TryRecvError::Empty) => return true,
        }
    }
}

/// Takes a command other than a close while the connection is away, as
/// [`away`] does.
fn take_away(
    command: Command,
    held: &mut VecDeque<Command>,
    dialing: &mut Vec<Option<DialReply>>,
    lost: bool,
) {
    match command {
        Command::Redial(reply) => dialing.push(reply),
        // The network came back: an ask to dial now. No transport runs
        // that it could have left dead.
        Command::Online => dialing.push(None),
        // No transport runs that the network could leave dead, and the
        // next one opens after this.
        Command::Offline => {}
        Command::Mailbox(_, reply) if lost => {
            let _ = reply.send(Err(connection_ended()));
        }
        command => {
            if !repeats(held, &command) {
                held.push_back(command);
            }
        }
    }
}

/// Whether `command` asks again what a command held already asks, with no
/// `Forget` of its space held after that one: an attach, a reoffer, a
/// resume, a seek, a fetch, an offer of puts, a stream asked for, or a
/// library ticket sent, of the same space. Carried out once on the next
/// transport, it does all the second would.
fn repeats(held: &VecDeque<Command>, command: &Command) -> bool {
    fn asks(command: &Command) -> Option<(u8, EventId, Option<StreamId>)> {
        Some(match command {
            Command::Attach(space) => (0, *space, None),
            Command::Reoffer(space) => (1, *space, None),
            Command::Resume(space) => (2, *space, None),
            Command::Seek(space) => (3, *space, None),
            Command::Fetch(space) => (4, *space, None),
            Command::OfferPuts(space) => (5, *space, None),
            Command::WantStream(space, stream) => (6, *space, Some(*stream)),
            #[cfg(feature = "ext-libraries")]
            Command::Library(space) => (7, *space, None),
            _ => return None,
        })
    }
    let Some(asked) = asks(command) else {
        return false;
    };
    for earlier in held.iter().rev() {
        if matches!(earlier, Command::Forget(space) if *space == asked.1) {
            return false;
        }
        if asks(earlier) == Some(asked) {
            return true;
        }
    }
    false
}

struct Driver {
    device: Engine,
    wire: Wire,
    runtime: Runtime,
    side: DeviceSide,
    by: Acknowledger,
    /// The connection's number among the sources of its spaces
    /// ([`PeerHandle::source_link`]).
    link: u64,
    /// The peer's other names an administration connection to it may be
    /// opened by: each endpoint key of an origin reached over iroh.
    also: Vec<Acknowledger>,
    incoming: mpsc::UnboundedSender<Incoming>,
    /// Whether the transport's readers have ended.
    ended: Arc<AtomicBool>,
    /// Whether the connection is to close: [`PeerHandle::close`].
    closing: Arc<AtomicBool>,
    /// Where the connection stands ([`PeerHandle::phase`]).
    phase: watch::Sender<Phase>,
    next_request: u64,
    requests: BTreeMap<u64, Request>,
    spaces: BTreeMap<EventId, Attached>,
    /// The presents the peer refused for now, and those waiting behind
    /// them.
    presents: Presents,
    status: Arc<Mutex<PeerStatus>>,
    mailboxes: Mailboxes,
    /// Holds waiting to be sent (ext-libraries.md, 3.7 Registering a hold).
    #[cfg(feature = "ext-libraries")]
    holds: Vec<holds::HoldAsk>,
    /// Spaces whose `LibraryAttach` was in flight when a transport ended:
    /// sent again once the next one holds the store right.
    #[cfg(feature = "ext-libraries")]
    library_again: BTreeSet<EventId>,
    /// Spaces whose create or import the peer accepted on this transport,
    /// until it acknowledges their genesis: the pending create lapses,
    /// with its ticket used, when the connection closes before
    /// (ext-libraries.md, 3.3 Attaching).
    #[cfg(feature = "ext-libraries")]
    library_creating: BTreeSet<EventId>,
    /// How the transport opens again after a `reconnect` close or a loss,
    /// where it can.
    redial: Option<Redial>,
    /// Whether the peer sent a `Granted` or an acknowledgement on this
    /// transport.
    progressed: bool,
    /// Whether this transport has been open for `reconnect_wait_cap` since
    /// its handshake: with `progressed`, a loss of it starts the waits over
    /// (transport.md, "Connecting again after a loss").
    lasted: bool,
    /// The bound of the wait before the latest attempt to connect again.
    last_bound: Option<Duration>,
    /// Whether the device's network went offline while this transport ran
    /// ([`PeerHandle::offline`]): it is lost once the network comes back.
    offline: bool,
    /// Whether the transport that ended was found lost as the network came
    /// back: the connection dials again with no wait.
    at_once: bool,
    /// Spaces the peer refused `moved`: never presented on this connection
    /// again.
    moved: BTreeSet<EventId>,
    /// Spaces presented only to find out whether the peer hosts them
    /// ([`PeerHandle::seek`]).
    seeking: BTreeSet<EventId>,
    /// Commands to carry out first on the transport: each space's present,
    /// then what the device asked while the connection opened.
    held: VecDeque<Command>,
    /// The fetches by slices of this transport: those that wait, and how
    /// many run.
    #[cfg(any(feature = "server", feature = "server-socket"))]
    fetches: SliceFetches,
    /// The device's requests for chunks taken on this transport, by their
    /// numbers ([`Engine::fetch_chunks`]).
    ///
    /// [`Engine::fetch_chunks`]: crate::device::Engine::fetch_chunks
    requested: BTreeSet<u64>,
    /// How many times in a row a request's fetch stopped on this
    /// transport with nothing kept, by the request's number: the wait
    /// before it is tried again grows with it.
    #[cfg(any(feature = "server", feature = "server-socket"))]
    stopped: BTreeMap<u64, u32>,
    /// The device's number for the current transport, which names what it
    /// delivered on the ephemeral channel (ext-ephemeral.md, "Relaying").
    #[cfg(feature = "ephemeral")]
    ephemeral_connection: u64,
}

/// Mailbox messages in flight, and those waiting for a space's store
/// right.
#[derive(Default)]
struct Mailboxes {
    answers: BTreeMap<u64, MailboxReply>,
    waiting: Vec<(EventId, MailboxAsk, MailboxReply)>,
}

impl Driver {
    fn new(
        device: Engine,
        dialed: Dialed,
        runtime: Runtime,
        (by, link): (Acknowledger, u64),
        redial: Option<Redial>,
        status: Arc<Mutex<PeerStatus>>,
        held: VecDeque<Command>,
    ) -> (Self, mpsc::UnboundedReceiver<Incoming>) {
        let Dialed {
            wire,
            side,
            tx,
            rx,
            ended,
        } = dialed;
        let driver = Self {
            device,
            wire,
            runtime,
            side,
            by,
            link,
            also: Vec::new(),
            incoming: tx,
            ended,
            closing: Arc::new(AtomicBool::new(false)),
            phase: watch::Sender::new(Phase::Carrying),
            next_request: 1,
            requests: BTreeMap::new(),
            spaces: BTreeMap::new(),
            presents: Presents::default(),
            status,
            mailboxes: Mailboxes::default(),
            #[cfg(feature = "ext-libraries")]
            holds: Vec::new(),
            #[cfg(feature = "ext-libraries")]
            library_again: BTreeSet::new(),
            #[cfg(feature = "ext-libraries")]
            library_creating: BTreeSet::new(),
            redial,
            progressed: false,
            lasted: false,
            last_bound: None,
            offline: false,
            at_once: false,
            moved: BTreeSet::new(),
            seeking: BTreeSet::new(),
            held,
            #[cfg(any(feature = "server", feature = "server-socket"))]
            fetches: SliceFetches::default(),
            requested: BTreeSet::new(),
            #[cfg(any(feature = "server", feature = "server-socket"))]
            stopped: BTreeMap::new(),
            #[cfg(feature = "ephemeral")]
            ephemeral_connection: crate::ephemeral::ephemeral_connection(),
        };
        (driver, rx)
    }

    fn status(&self) -> std::sync::MutexGuard<'_, PeerStatus> {
        lock(&self.status)
    }

    /// Whether the transport has ended, so that nothing more goes over it.
    fn transport_ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    /// Runs the connection to its end, and records why it ended.
    async fn serve_to_end(
        mut self,
        incoming: mpsc::UnboundedReceiver<Incoming>,
        commands: mpsc::UnboundedReceiver<Command>,
    ) {
        let why = self.serve(incoming, commands).await;
        self.device.source_link_ended(self.link);
        // The fetches that run beside the connection end with it.
        #[cfg(any(feature = "server", feature = "server-socket"))]
        self.fetches.stop.cancel();
        self.wire.close();
        if let Acknowledger::Peer(by) = self.by {
            self.device.peer_gone(by);
        }
        // A `LibraryAttach` this connection never saw answered: its ticket
        // stays with the device, for another connection to send.
        #[cfg(feature = "ext-libraries")]
        {
            let mut requests: Vec<Request> =
                std::mem::take(&mut self.requests).into_values().collect();
            requests.extend(self.drop_presents());
            for request in requests {
                if let Request::Library { space, signed, .. } = request {
                    library::hand_back(self.device.device_id(), space, signed);
                }
            }
            // A ticket kept for this connection's next transport, after
            // one ended before the peer answered it, goes to another
            // connection too.
            for space in std::mem::take(&mut self.library_again) {
                library::hand_back_kept(self.device.device_id(), space);
            }
        }
        // The queue's wait ends with the connection.
        #[cfg(not(feature = "ext-libraries"))]
        drop(self.drop_presents());
        {
            let mut status = self.status();
            status.reconnecting = false;
            status.transport_lost = None;
            status.end(&why);
        }
        self.phase.send_replace(Phase::Ended(why.text));
    }

    /// Runs the connection over each transport it opens, until it ends for
    /// good; returns why.
    async fn serve(
        &mut self,
        mut incoming: mpsc::UnboundedReceiver<Incoming>,
        mut commands: mpsc::UnboundedReceiver<Command>,
    ) -> Why {
        let mut notices = self.device.subscribe();
        loop {
            let ended = self.run(&mut incoming, &mut commands, &mut notices).await;
            // The ephemeral slot values this transport delivered go with it
            // (ext-ephemeral.md, "Relaying"); the next one has a new number.
            #[cfg(feature = "ephemeral")]
            {
                self.device
                    .ephemeral_closed(self.ephemeral_connection)
                    .await;
                self.ephemeral_connection = crate::ephemeral::ephemeral_connection();
            }
            let lost = match ended {
                // A close code other than `reconnect` ends the connection,
                // on any transport (transport.md, "Reconnecting
                // elsewhere"), and so does the device.
                Ended::Stopped(why) => return why.into(),
                Ended::Refused(why) => return why,
                // A lost transport is followed by another (transport.md,
                // "Connecting again after a loss").
                Ended::Closed(why) => Some(why),
                Ended::Reconnect => None,
            };
            self.wire.close();
            // The device closed the connection and it stayed open only for
            // a `LibraryAttach` under way: it is not opened again.
            if self.closing.load(Ordering::Acquire) {
                return "closed by the device".into();
            }
            match self.reconnect(&mut commands, lost).await {
                Ok(fresh) => {
                    incoming = fresh;
                    notices = self.device.subscribe();
                }
                Err(why) => return why,
            }
        }
    }

    /// One transport's traffic, until it ends.
    async fn run(
        &mut self,
        incoming: &mut mpsc::UnboundedReceiver<Incoming>,
        commands: &mut mpsc::UnboundedReceiver<Command>,
        notices: &mut broadcast::Receiver<crate::device::Notice>,
    ) -> Ended {
        // Each space's present, then the commands taken while the
        // connection opened.
        while let Some(command) = self.held.pop_front() {
            if let Err(error) = self.on_command(command).await {
                return self.failed(error, incoming).await;
            }
        }
        // This device's own ephemeral frames, relayed through the peer
        // (ext-ephemeral.md, "Relaying").
        #[cfg(feature = "ephemeral")]
        let mut ephemeral = self.device.ephemeral_outgoing().await.ok();
        // Set once the device closed the connection while a
        // `LibraryAttach` was under way: the connection ends when that
        // is done, or at this deadline.
        #[cfg_attr(not(feature = "ext-libraries"), allow(unused_mut))]
        let mut closing: Option<BoxFuture<'static, ()>> = None;
        // The device's requests for chunks, as they are made and end.
        let mut requests = self.device.fetches().follow();
        // How long chunks asked for on a stream have been awaited, every
        // few seconds.
        let mut waited = self.runtime.sleep(crate::fetch::AWAIT_TICK);
        // Once the transport has served for `reconnect_wait_cap`, a loss of
        // it starts the waits over (transport.md, "Connecting again after
        // a loss").
        let mut lasting = self.runtime.sleep(reconnect_wait_cap());
        // The silence check, on a transport that can send a Ping
        // (transport.md, 3.15, "Keep-alive and silent loss").
        let mut silence = self
            .wire
            .heard()
            .map(|heard| Silence::new(heard, self.device.probe_waits()));
        let mut quiet: BoxFuture<'static, ()> = match &silence {
            Some(silence) => self.runtime.sleep(Duration::from_millis(silence.probe)),
            None => Box::pin(std::future::pending()),
        };
        loop {
            if closing.is_some() && !self.attaching() {
                return Ended::Stopped("closed by the device".into());
            }
            let overdue = async {
                match closing.as_mut() {
                    Some(deadline) => deadline.await,
                    None => std::future::pending().await,
                }
            };
            #[cfg(feature = "ephemeral")]
            let frame = async {
                // Every frame, targeted or not: an always-on peer relays
                // (ext-ephemeral.md, 3.1 Sending).
                match ephemeral.as_mut() {
                    Some(receiver) => receiver
                        .recv()
                        .await
                        .map(|outgoing| (outgoing.space, outgoing.frame)),
                    None => std::future::pending().await,
                }
            };
            #[cfg(not(feature = "ephemeral"))]
            let frame =
                std::future::pending::<Result<(EventId, Vec<u8>), broadcast::error::RecvError>>();
            let requested = async {
                if requests.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            };
            let step = tokio::select! {
                frame = frame => match frame {
                    Ok((space, outer)) => self.send_ephemeral(space, outer).await,
                    Err(_) => Ok(()),
                },
                message = incoming.recv() => match message {
                    Some(Incoming::Closed(why)) => return Ended::Closed(why),
                    Some(Incoming::Refused(why)) => return Ended::Refused(why),
                    Some(Incoming::Reconnect) => return Ended::Reconnect,
                    None => return Ended::Closed("ended".into()),
                    Some(message) => self.on_incoming(message).await,
                },
                command = commands.recv() => match command {
                    // A create the peer accepted lapses, with its ticket
                    // used, when the connection closes before the genesis
                    // is stored (ext-libraries.md, 3.3 Attaching): the
                    // connection stays open for it.
                    Some(Command::Close) if self.attaching() => {
                        #[cfg(feature = "ext-libraries")]
                        if closing.is_none() {
                            closing = Some(self.runtime.sleep(ATTACH_DRAIN));
                        }
                        Ok(())
                    }
                    Some(Command::Close) | None => {
                        return Ended::Stopped("closed by the device".into());
                    }
                    // The network came back, and this transport ran while
                    // it was offline: a browser cannot tell whether it
                    // survived, so it is lost, and dialed again at once.
                    Some(Command::Online) if self.offline => {
                        self.at_once = true;
                        return Ended::Closed(NETWORK_LOST.into());
                    }
                    Some(command) => self.on_command(command).await,
                },
                () = overdue => return Ended::Stopped("closed by the device".into()),
                () = requested => self.on_requests().await,
                () = &mut waited => {
                    waited = self.runtime.sleep(crate::fetch::AWAIT_TICK);
                    self.on_waited().await
                }
                () = &mut lasting, if !self.lasted => {
                    self.lasted = true;
                    Ok(())
                }
                () = &mut quiet => match silence.as_mut() {
                    Some(silence) => match self.on_quiet(silence).await {
                        Ok(Some(next)) => {
                            quiet = self.runtime.sleep(next);
                            Ok(())
                        }
                        Ok(None) => return Ended::Closed(silence.why()),
                        Err(error) => Err(error),
                    },
                    None => Ok(()),
                },
                notice = notices.recv() => match notice {
                    Ok(notice) => self.on_placed(notice.space, &notice.placed).await,
                    Err(broadcast::error::RecvError::Lagged(_)) => self.resync().await,
                    Err(broadcast::error::RecvError::Closed) => {
                        return Ended::Stopped("the device ended".into());
                    }
                },
            };
            if let Err(error) = step {
                // A space the device forgot meanwhile, as the application
                // did, or as one whose welcome failed its checks: the
                // connection carries it no more, and goes on.
                if matches!(error, Error::UnknownSpace) {
                    self.unfollowed().await;
                    continue;
                }
                return self.failed(error, incoming).await;
            }
        }
    }

    /// The spaces this connection carries that the device no longer
    /// follows, and keeps no residue of, are carried no more: nothing the
    /// peer sends of them is taken, and a present of one, once the device
    /// follows it again, attaches it afresh.
    async fn unfollowed(&mut self) {
        let mut gone = Vec::new();
        for space in self.spaces.keys() {
            if self.device.read(space, |_| ()).await.is_err()
                && !self.device.residue_only(space).await
            {
                gone.push(*space);
            }
        }
        for space in gone {
            self.spaces.remove(&space);
            self.stop_waiting(&space);
            let mut status = self.status();
            status.granted.remove(&space);
            status.served.remove(&space);
            status.answered.remove(&space);
        }
    }

    async fn on_command(&mut self, command: Command) -> Result<()> {
        // A paused space is neither stored nor fetched: its commands wait
        // for the resume, which offers and fetches everything again.
        let paused = match &command {
            Command::Reoffer(space) | Command::Fetch(space) | Command::WantStream(space, _) => {
                Some(*space)
            }
            Command::Upload(space, ..) => Some(*space),
            _ => None,
        }
        .is_some_and(|space| self.paused(&space));
        if paused {
            if let Command::Upload(_, _, reply) = command {
                let _ = reply.send(false);
            }
            return Ok(());
        }
        // The application uses a space it asks this of: while it waits
        // for its turn after presents refused for now, it goes among those
        // that take every other turn.
        let used = match &command {
            Command::Reoffer(space)
            | Command::Resume(space)
            | Command::Seek(space)
            | Command::Fetch(space)
            | Command::OfferPuts(space)
            | Command::Upload(space, ..)
            | Command::WantStream(space, _) => Some(*space),
            #[cfg(feature = "ext-libraries")]
            Command::Library(space) => Some(*space),
            Command::Mailbox(ask, _) => ask.needs_store(),
            _ => None,
        };
        if let Some(space) = used {
            self.promote(space);
        }
        match command {
            Command::Attach(space) => self.attach(space).await,
            Command::Forget(space) => {
                self.spaces.remove(&space);
                self.stop_waiting(&space);
                let mut status = self.status();
                status.granted.remove(&space);
                status.served.remove(&space);
                status.answered.remove(&space);
                Ok(())
            }
            Command::Reoffer(space) => self.reoffer(space).await,
            Command::Resume(space) => self.resume(space).await,
            Command::Seek(space) => {
                self.seeking.insert(space);
                self.attach(space).await
            }
            Command::Fetch(space) => self.fetch_missing(space).await,
            Command::OfferPuts(space) => self.offer_puts(space, false).await,
            Command::Upload(space, locator, reply) => {
                self.upload_answering(space, locator, reply).await
            }
            Command::WantStream(space, stream) => self.want_stream(space, stream).await,
            Command::Mailbox(ask, reply) => self.mailbox(ask, reply).await,
            #[cfg(feature = "ext-libraries")]
            Command::Library(space) => self.library(space).await,
            #[cfg(feature = "ext-libraries")]
            Command::Hold(ask) => self.hold(ask).await,
            // A transport runs.
            Command::Redial(reply) => {
                if let Some(reply) = reply {
                    let _ = reply.send(Ok(()));
                }
                Ok(())
            }
            Command::Offline => {
                self.offline = true;
                Ok(())
            }
            // This transport opened after the network went offline, or the
            // network never did: it runs on.
            Command::Online | Command::Close => Ok(()),
        }
    }

    /// A step failed. A write fails once the transport has ended, and its
    /// reader then says why; any other failure is the device's own.
    async fn failed(
        &mut self,
        error: Error,
        incoming: &mut mpsc::UnboundedReceiver<Incoming>,
    ) -> Ended {
        if !matches!(error, Error::Connection(_)) {
            return Ended::Stopped(error.to_string());
        }
        reader_end(incoming, &self.runtime)
            .await
            .unwrap_or_else(|| Ended::Closed(error.to_string()))
    }

    /// The silence check's timer fired: sends a Ping when [`Silence`] says
    /// so, and returns when to look again, or `None` once the transport is
    /// lost. A Ping that cannot be written within [`PROBE_WAIT`] waits no
    /// longer for its write: the wait after it runs from when it was due.
    async fn on_quiet(&mut self, silence: &mut Silence) -> Result<Option<Duration>> {
        let now = silence.heard.now();
        match silence.step(now, silence.heard.last()) {
            Quiet::Again(millis) => Ok(Some(Duration::from_millis(millis))),
            Quiet::Lost => Ok(None),
            Quiet::Ping => {
                silence.pinged(now);
                let wait = Duration::from_millis(silence.wait);
                let deadline = self.runtime.sleep(wait);
                tokio::select! {
                    written = self.wire.ping() => written?,
                    () = deadline => {}
                }
                let spent = silence.heard.now().saturating_sub(now);
                Ok(Some(Duration::from_millis(
                    silence.wait.saturating_sub(spent).max(1),
                )))
            }
        }
    }

    /// After a `reconnect` close, or a transport lost for the reason
    /// `lost` (transport.md, "Reconnecting elsewhere", "Connecting again
    /// after a loss"): the first wait's bound is [`first_bound`]'s. On the
    /// new transport the device presents every space again, since a proof
    /// holds only for its connection, and offers again each event the peer
    /// has not acknowledged once the store right is granted. Returns the
    /// new transport's messages, or why the connection ends instead.
    async fn reconnect(
        &mut self,
        commands: &mut mpsc::UnboundedReceiver<Command>,
        lost: Option<String>,
    ) -> std::result::Result<mpsc::UnboundedReceiver<Incoming>, Why> {
        let Some(redial) = self.redial.clone() else {
            return Err(lost
                .unwrap_or_else(|| "closed by the peer: reconnect".into())
                .into());
        };
        let bound = first_bound(
            lost.is_some(),
            self.progressed,
            self.lasted,
            self.last_bound,
        );
        // Every space of the transport that ended; one the peer refused
        // `moved` is no longer among them.
        let mut held: VecDeque<Command> =
            self.spaces.keys().copied().map(Command::Attach).collect();
        if lost.is_some() {
            // The connection may stay away for long: a mailbox message
            // that waited for a store right, or for the transport, is
            // answered as one in flight is.
            for (_, _, reply) in std::mem::take(&mut self.mailboxes.waiting) {
                let _ = reply.send(Err(connection_ended()));
            }
            for command in self.held.drain(..) {
                match command {
                    Command::Mailbox(_, reply) => {
                        let _ = reply.send(Err(connection_ended()));
                    }
                    command => held.push_back(command),
                }
            }
        } else {
            held.extend(self.held.drain(..));
        }
        self.drop_transport();
        {
            let mut status = self.status();
            status.reconnecting = true;
            status.granted.clear();
            status.answered.clear();
            status.fetching.clear();
            if lost.is_some() {
                status.losses += 1;
            }
            status.transport_lost.clone_from(&lost);
        }
        self.phase.send_replace(Phase::Retrying(lost.clone()));
        let mut dialing = Vec::new();
        // Found lost as the network came back: dialed again at once.
        if std::mem::take(&mut self.at_once) {
            dialing.push(None);
        }
        let (dialed, bound) = dial_again(
            &self.device,
            &self.runtime,
            &redial,
            &self.status,
            commands,
            &mut held,
            &mut dialing,
            bound,
            lost.as_deref().map_or(Away::Reconnect, Away::Lost),
        )
        .await?;
        let Dialed {
            wire,
            side,
            tx,
            rx,
            ended,
        } = dialed;
        self.wire = wire;
        self.side = side;
        self.incoming = tx;
        self.ended = ended;
        self.held = held;
        self.last_bound = bound;
        self.progressed = false;
        self.lasted = false;
        self.offline = false;
        {
            let mut status = self.status();
            status.reconnecting = false;
            status.transport_lost = None;
            status.reconnects += 1;
        }
        self.phase.send_replace(Phase::Carrying);
        answer_dialing(&mut dialing, &Ok(()));
        Ok(rx)
    }

    /// Whether a `LibraryAttach` is under way on this transport: sent and
    /// not answered, or a create or an import accepted whose genesis the
    /// peer has not acknowledged.
    fn attaching(&self) -> bool {
        #[cfg(feature = "ext-libraries")]
        {
            !self.library_creating.is_empty()
                || self
                    .requests
                    .values()
                    .any(|request| matches!(request, Request::Library { .. }))
        }
        #[cfg(not(feature = "ext-libraries"))]
        false
    }

    /// Forgets what belonged to the transport that ended: its spaces'
    /// state and its requests, none of which will be answered. A mailbox
    /// message's caller learns that the connection ended; a queued hold
    /// goes again, and so does a `LibraryAttach`, with its ticket. A
    /// mailbox message that waits for a store right waits on, unless the
    /// transport was lost ([`Driver::reconnect`]).
    fn drop_transport(&mut self) {
        let mut requests: Vec<Request> = std::mem::take(&mut self.requests).into_values().collect();
        // The queue of presents refused for now goes with its transport,
        // and its wait with it: the next transport presents every space
        // again.
        requests.extend(self.drop_presents());
        #[cfg(feature = "ext-libraries")]
        for request in requests {
            match request {
                Request::Hold(ask) => {
                    if !self.holds.contains(&ask) {
                        self.holds.push(ask);
                    }
                }
                Request::Library { space, signed, .. } => {
                    library::restore(self.device.device_id(), space, signed);
                    self.library_again.insert(space);
                }
                _ => {}
            }
        }
        #[cfg(not(feature = "ext-libraries"))]
        drop(requests);
        #[cfg(feature = "ext-libraries")]
        self.library_creating.clear();
        self.mailboxes.answers.clear();
        self.spaces.clear();
        // The fetches of the transport stop before their next slice, and
        // the next transport takes the device's requests again.
        #[cfg(any(feature = "server", feature = "server-socket"))]
        {
            self.fetches.stop.cancel();
            self.fetches = SliceFetches::default();
            self.stopped.clear();
        }
        self.requested.clear();
    }

    /// Whether this connection may show `space` to the peer
    /// ([`Engine::shown_to_peers`]). When it may not, the space's attach
    /// goes, if it has one, and nothing of it is sent here again until it
    /// may (ext-unhosted-spaces.md, "The client's rule").
    async fn shows(&mut self, space: EventId) -> bool {
        if self.device.shown_to_peers(&space).await {
            return true;
        }
        self.seeking.remove(&space);
        if self.spaces.remove(&space).is_some() {
            self.status().granted.remove(&space);
        }
        self.stop_waiting(&space);
        let (gone, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.mailboxes.waiting)
            .into_iter()
            .partition(|(s, ..)| *s == space);
        self.mailboxes.waiting = waiting;
        for (_, _, reply) in gone {
            let _ = reply.send(Err(Error::Connection(UNHOSTED_CODE.to_owned())));
        }
        false
    }

    /// The peer handed the space over (peers.md, "Hosting a space"): it is
    /// reported `moved`, as other refusals are, and never presented on this
    /// connection again. What waited for it there is answered `moved`.
    fn moved(&mut self, space: EventId) {
        let code = moved_code().to_owned();
        self.moved.insert(space);
        self.spaces.remove(&space);
        self.stop_waiting(&space);
        {
            let mut status = self.status();
            status.granted.remove(&space);
            status.served.remove(&space);
            if !status.refused.contains(&(space, code.clone())) {
                status.refused.push((space, code.clone()));
            }
        }
        let (gone, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.mailboxes.waiting)
            .into_iter()
            .partition(|(s, ..)| *s == space);
        self.mailboxes.waiting = waiting;
        for (_, _, reply) in gone {
            let _ = reply.send(Err(Error::refused_with(code.clone())));
        }
        #[cfg(feature = "ext-libraries")]
        {
            let device = self.device.device_id();
            let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.holds)
                .into_iter()
                .partition(|ask| ask.space == space);
            self.holds = kept;
            for ask in gone {
                holds::answer(device, &ask, Err(holds::refused(&code)));
            }
        }
    }

    /// A request refused `moved`: its space is the one handed over.
    fn refused_moved(&mut self, request: Request) {
        let space = match request {
            Request::Present { space, .. }
            | Request::Merge { space, .. }
            | Request::Fetch { space, .. }
            | Request::Register { space, .. } => space,
            #[cfg(feature = "ext-libraries")]
            Request::Library { space, .. } => {
                library::answer(self.device.device_id(), space, Err(moved_code().to_owned()));
                space
            }
            #[cfg(feature = "ext-libraries")]
            Request::Hold(ask) => {
                holds::answer(
                    self.device.device_id(),
                    &ask,
                    Err(holds::refused(moved_code())),
                );
                ask.space
            }
        };
        self.moved(space);
    }

    fn request(&mut self, request: Request) -> u64 {
        let number = self.next_request;
        self.next_request += 1;
        self.requests.insert(number, request);
        number
    }

    /// Offers again, under the store right, the outbox's events that name
    /// one of `stored` as a parent: events an `Ack` just named that the
    /// peer had refused for now, or that went again as the child of one.
    /// It answered nothing for a child it held pending on such an event
    /// (peers.md, "An event refused for now"), and acknowledges it once
    /// offered again. A child goes once per call that names one of its
    /// parents, so once for each `Ack` that names one.
    async fn offer_children(&mut self, space: EventId, stored: &[EventId]) -> Result<()> {
        let children = self.device.outbox_children(&space, stored).await;
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        if children.is_empty() || !attached.rights.contains(&Right::Store) {
            return Ok(());
        }
        let children = attached.refused_for_now.release(children);
        if children.is_empty() {
            return Ok(());
        }
        attached.session.forget(&children);
        let messages = self
            .device
            .sync_offer(&mut attached.session, &children)
            .await?;
        self.send_sync(space, messages).await
    }

    /// Offers every event of the space not yet durable again, under the
    /// store right: an event whose parent the peer lacked, such as a
    /// roster event whose twin an administration connection has stored
    /// since, is acknowledged once offered again.
    async fn reoffer(&mut self, space: EventId) -> Result<()> {
        if self.device.residue_only(&space).await {
            return Ok(());
        }
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        if !attached.rights.contains(&Right::Store) {
            return Ok(());
        }
        let outbox = self.device.outbox(&space).await;
        if outbox.is_empty() {
            return Ok(());
        }
        attached.session.forget(&outbox);
        let messages = self
            .device
            .sync_offer(&mut attached.session, &outbox)
            .await?;
        self.send_sync(space, messages).await
    }

    async fn attach(&mut self, space: EventId) -> Result<()> {
        if self.spaces.contains_key(&space) || self.moved.contains(&space) {
            return Ok(());
        }
        // An unhosted space is never shown to a peer, nor one whose mark
        // the device has yet to read on a route that does not fetch it
        // from peers: no credential of it is presented, so nothing of it
        // is stored, attached to a library or registered here
        // (ext-unhosted-spaces.md, "The client's rule").
        if !self.shows(space).await {
            return Ok(());
        }
        let mut session = SyncSession::new(space);
        session.set_acknowledges(false);
        // Being made: a request for chunks does not end for want of a
        // connection that will try while this one may yet take it.
        if !self.paused(&space) {
            session.expect(self.device.fetches());
        }
        // This device's own skeleton events go on administration
        // connections only (peers.md, "Administration connections"): the
        // engine names its pseudonyms whenever the session chooses events.
        session.withhold(BTreeSet::new());
        self.spaces.insert(
            space,
            Attached {
                session,
                rights: BTreeSet::new(),
                granted_state: None,
                pending: BTreeSet::new(),
                tried: BTreeSet::new(),
                started: false,
                subscribed: false,
                streams: None,
                offered_outbox: false,
                offered_puts: false,
                creating: false,
                merged: BTreeSet::new(),
                inputs: BTreeSet::new(),
                fetch_token: None,
                store_token: None,
                uploaded: BTreeSet::new(),
                uploading: BTreeSet::new(),
                asked: BTreeMap::new(),
                #[cfg(feature = "iroh")]
                early: BTreeSet::new(),
                #[cfg(feature = "iroh")]
                probing: BTreeMap::new(),
                #[cfg(feature = "iroh")]
                sent_again: BTreeSet::new(),
                upload_answers: BTreeMap::new(),
                deferred: Vec::new(),
                #[cfg(any(feature = "server", feature = "server-socket"))]
                fetching: BTreeSet::new(),
                #[cfg(any(feature = "server", feature = "server-socket"))]
                refused: BTreeSet::new(),
                uploads: BTreeSet::new(),
                fetch_key: false,
                registering: BTreeSet::new(),
                heads_under_fetch: false,
                present_wait: None,
                present_scheduled: false,
                refused_for_now: RefusedForNow::default(),
                source: crate::sync_state::Source::new(&self.device, space, self.by, self.link),
            },
        );
        self.present_current(space).await
    }

    /// Sends this device's ephemeral frame of a space whose `live` right the
    /// connection holds (ext-ephemeral.md, "Sending"), and that it may show
    /// the peer (ext-unhosted-spaces.md, "The client's rule").
    async fn send_ephemeral(&mut self, space: EventId, outer: Vec<u8>) -> Result<()> {
        if !self.shows(space).await {
            return Ok(());
        }
        let live = self
            .spaces
            .get(&space)
            .is_some_and(|attached| attached.rights.contains(&Right::Live));
        if !live {
            return Ok(());
        }
        let message = frasil_transport::messages::Ephemeral {
            scope: Scope::Space(space.0),
            frame: outer,
            origin: None,
        }
        .encode();
        self.wire.ephemeral(&message).await
    }

    /// Sends a mailbox message now, or once the connection holds the store
    /// right it needs.
    async fn mailbox(&mut self, ask: MailboxAsk, reply: MailboxReply) -> Result<()> {
        if let Some(space) = ask.needs_store() {
            // Nothing of a space this device may not show a peer is
            // deposited there (ext-unhosted-spaces.md, "The client's
            // rule"): the ask is answered at once.
            if !self.shows(space).await {
                let _ = reply.send(Err(Error::Connection(UNHOSTED_CODE.to_owned())));
                return Ok(());
            }
            if self.moved.contains(&space) {
                let _ = reply.send(Err(Error::refused_with(moved_code())));
                return Ok(());
            }
            let stores = self
                .spaces
                .get(&space)
                .is_some_and(|attached| attached.rights.contains(&Right::Store));
            if !stores {
                self.mailboxes.waiting.push((space, ask, reply));
                return self.attach(space).await;
            }
        }
        // A peer deletes a drop only on a connection that proved the entry
        // it was placed under, and the heal after a claim moves the
        // connection on: it proves the drop's state's upload key first,
        // and its current one after (ext-invite-links.md, "Making an
        // invite and keeping drops" and "Administering devices").
        #[cfg(feature = "ext-invite-links")]
        let restore = match &ask {
            MailboxAsk::DropDelete {
                space,
                under: Some(state),
                ..
            } => {
                self.present_upload(*space, state.clone()).await?;
                Some(*space)
            }
            _ => None,
        };
        let number = self.next_request;
        self.next_request += 1;
        self.mailboxes.answers.insert(number, reply);
        let message = ask.encode(number);
        self.wire.control(&message).await?;
        #[cfg(feature = "ext-invite-links")]
        if let Some(space) = restore {
            let current = self
                .device
                .read(&space, |replica| replica.current().cloned())
                .await?;
            if let Some(current) = current {
                self.present_upload(space, current).await?;
            }
        }
        Ok(())
    }

    /// Proves a state's upload key on this connection, when the device
    /// writes and holds it.
    #[cfg(feature = "ext-invite-links")]
    async fn present_upload(&mut self, space: EventId, state: RotationSet) -> Result<()> {
        let me = self.device.device_id();
        let publishes = self.publishes_claim(&space).await;
        let upload = self
            .device
            .read(&space, |replica| {
                credentials(replica, &me, &state, publishes).and_then(|(_, upload)| upload)
            })
            .await?;
        match upload {
            Some(upload) => {
                self.present(space, Credential::Upload, state, &upload)
                    .await
            }
            None => Ok(()),
        }
    }

    /// Sends the mailbox messages that waited for a space's store right.
    async fn mailboxes_after_store(&mut self, space: EventId) -> Result<()> {
        let (ready, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.mailboxes.waiting)
            .into_iter()
            .partition(|(s, ..)| *s == space);
        self.mailboxes.waiting = waiting;
        for (_, ask, reply) in ready {
            self.mailbox(ask, reply).await?;
        }
        Ok(())
    }

    /// Answers a mailbox message: `true` when `request` was one.
    fn mailbox_answered(&mut self, request: u64, answer: MailboxAnswer) -> bool {
        match self.mailboxes.answers.remove(&request) {
            Some(reply) => {
                let _ = reply.send(answer);
                true
            }
            None => false,
        }
    }

    /// Presents the read credential of the space's current state, and its
    /// upload key when the device writes, unless the peer granted it, is
    /// answering it, or refused it since it last acknowledged an event.
    async fn present_current(&mut self, space: EventId) -> Result<()> {
        let state = self
            .device
            .read(&space, |replica| replica.current().cloned())
            .await?;
        match state {
            Some(state) => self.present_state(space, state).await,
            None => self.present_fetch_key(space).await,
        }
    }

    /// Presents a fetch key for a space whose state the device does not
    /// hold, while it recovers: the peer grants catch-up, whose space
    /// events hold the wraps it opens (identity.md, "Recovery", step 1;
    /// transport.md, "Presenting credentials").
    async fn present_fetch_key(&mut self, space: EventId) -> Result<()> {
        let presented = self
            .spaces
            .get(&space)
            .is_none_or(|attached| attached.fetch_key);
        if presented {
            return Ok(());
        }
        let Some(seed) = self.device.fetch_seed(&space).await else {
            return Ok(());
        };
        if !self.shows(space).await {
            return Ok(());
        }
        if let Some(attached) = self.spaces.get_mut(&space) {
            attached.fetch_key = true;
            attached
                .session
                .set_serving(frasil_transport::roster::Serving::Nothing);
        }
        if self.presents.holds(&space) {
            let message = self.side.present(0, &space.0, Credential::Fetch, &seed);
            return self
                .hold_request(space, Request::Fetch { space, message })
                .await;
        }
        let number = self.next_request;
        let message = self
            .side
            .present(number, &space.0, Credential::Fetch, &seed);
        self.request(Request::Fetch {
            space,
            message: message.clone(),
        });
        self.wire.control(&message).await
    }

    /// Registers at the peer, as recovery entries, the fetch keys the
    /// personal space records for each space whose store right the
    /// connection holds, that it has not sent yet (identity.md, "Adding
    /// list members": a device registers every entry whose list member is
    /// active at each peer it uses). `None` checks every such space.
    async fn register_entries(&mut self, only: Option<EventId>) -> Result<()> {
        let spaces: Vec<EventId> = self
            .spaces
            .iter()
            .filter(|(space, attached)| {
                only.is_none_or(|o| o == **space) && attached.rights.contains(&Right::Store)
            })
            .map(|(space, _)| *space)
            .collect();
        if spaces.is_empty() {
            return Ok(());
        }
        let entries = self.device.recovery_entries().await;
        for space in spaces {
            // No recovery entry for a space shown to no peer
            // (ext-unhosted-spaces.md, "The client's rule").
            if !self.shows(space).await {
                continue;
            }
            let keys = entries
                .iter()
                .filter(|(s, _)| *s == space)
                .map(|(_, key)| *key);
            for key in keys {
                let Some(attached) = self.spaces.get_mut(&space) else {
                    continue;
                };
                if !attached.registering.insert(key) {
                    continue;
                }
                let number = self.request(Request::Register { space, key });
                let message = frasil_transport::messages::RegisterRecoveryEntry {
                    request: number,
                    space: space.0,
                    fetch_key: key,
                }
                .encode();
                self.wire.control(&message).await?;
            }
        }
        Ok(())
    }

    /// Presents a state's read credential, and its upload key when the
    /// device writes and holds it.
    async fn present_state(&mut self, space: EventId, state: RotationSet) -> Result<()> {
        let me = self.device.device_id();
        let publishes = self.publishes_claim(&space).await;
        let Some((read, upload)) = self
            .device
            .read(&space, |replica| {
                credentials(replica, &me, &state, publishes)
            })
            .await?
        else {
            return Ok(());
        };
        // A claimant whose successor is not durable, holding no upload key
        // of this state, stores under the state its invite key held
        // (ext-invite-links.md, "Claiming", step 11).
        let claim = match &upload {
            None if publishes => self.claim_upload(&space).await,
            _ => None,
        };
        let upload = upload.map(|seed| (state.clone(), seed)).or(claim);
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        if attached.pending.contains(&state) || attached.granted_state.as_ref() == Some(&state) {
            // A device that came to write, or signed its claim, once the
            // state's read credential was presented presents its upload
            // key then, whether or not the peer has answered: nothing else
            // may happen in the space to bring it back here.
            if let Some((under, upload)) = upload
                && !attached.rights.contains(&Right::Store)
                && attached.uploads.insert(under.clone())
            {
                attached
                    .session
                    .set_serving(frasil_transport::roster::Serving::Everything);
                self.present(space, Credential::Upload, under, &upload)
                    .await?;
            }
            return Ok(());
        }
        if attached.tried.contains(&state) {
            return Ok(());
        }
        attached.pending.insert(state.clone());
        attached.session.set_serving(if upload.is_some() {
            frasil_transport::roster::Serving::Everything
        } else {
            frasil_transport::roster::Serving::Nothing
        });
        if let Some((under, _)) = &upload {
            attached.uploads.insert(under.clone());
        }
        self.present(space, Credential::Read, state, &read).await?;
        if let Some((under, upload)) = upload {
            self.present(space, Credential::Upload, under, &upload)
                .await?;
        }
        Ok(())
    }

    /// The state a claimant's successor is sealed under, and its upload
    /// key, while the successor is not durable.
    #[cfg_attr(not(feature = "ext-invite-links"), allow(clippy::unused_async))]
    async fn claim_upload(&self, space: &EventId) -> Option<(RotationSet, [u8; 32])> {
        #[cfg(feature = "ext-invite-links")]
        {
            self.device.claim_upload(space).await
        }
        #[cfg(not(feature = "ext-invite-links"))]
        {
            let _ = space;
            None
        }
    }

    /// Whether the device publishes a successor of its own in the space
    /// (ext-invite-links.md, "Claiming", step 11).
    #[cfg_attr(not(feature = "ext-invite-links"), allow(clippy::unused_async))]
    async fn publishes_claim(&self, space: &EventId) -> bool {
        #[cfg(feature = "ext-invite-links")]
        {
            self.device.publishes_claim(space).await
        }
        #[cfg(not(feature = "ext-invite-links"))]
        {
            let _ = space;
            false
        }
    }

    /// After the peer refused a state it may not hold yet: presents the
    /// device's current state again after a wait, from `present_retry`,
    /// doubling to 30 seconds, while the connection holds no grant at it
    /// (transport.md, "Presenting credentials"). Another member may store
    /// its entry meanwhile.
    async fn present_later(&mut self, space: EventId) -> Result<()> {
        let current = self
            .device
            .read(&space, |replica| replica.current().cloned())
            .await?;
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        if attached.present_scheduled || (current.is_some() && attached.granted_state == current) {
            return Ok(());
        }
        let wait = attached.present_wait.unwrap_or_else(present_retry);
        attached.present_wait = Some((wait * 2).min(PRESENT_RETRY_MAX));
        attached.present_scheduled = true;
        let incoming = self.incoming.clone();
        let sleep = self.runtime.sleep(wait);
        self.runtime.spawn(async move {
            sleep.await;
            let _ = incoming.send(Incoming::Present(space));
        });
        Ok(())
    }

    /// After the peer refused a state it may not hold yet: the newest
    /// valid rotation the device holds that it has not tried, so that the
    /// device can store the newer rotations under a state the peer knows.
    async fn present_older(&mut self, space: EventId) -> Result<()> {
        let Some(attached) = self.spaces.get(&space) else {
            return Ok(());
        };
        if attached.granted_state.is_some() || !attached.pending.is_empty() {
            return Ok(());
        }
        let skip: BTreeSet<RotationSet> = attached.tried.clone();
        let older = self
            .device
            .read(&space, |replica| {
                let log = replica.log()?;
                log.canonical()
                    .into_iter()
                    .rev()
                    .filter(|id| {
                        replica
                            .status(id)
                            .is_some_and(frasil_space::Status::is_valid)
                            && replica.event(*id).is_some_and(crate::replica::rotates)
                            && replica.secrets_of(id).is_some_and(|s| s.content.is_some())
                    })
                    .map(RotationSet::single)
                    .find(|state| !skip.contains(state))
            })
            .await?;
        match older {
            Some(state) => self.present_state(space, state).await,
            None => Ok(()),
        }
    }

    async fn present(
        &mut self,
        space: EventId,
        credential: Credential,
        state: RotationSet,
        seed: &[u8; 32],
    ) -> Result<()> {
        if !self.shows(space).await {
            return Ok(());
        }
        // While presents refused for now wait, this one waits its turn
        // behind them (transport.md, "A present refused for now"): its
        // number is given when it goes.
        if self.presents.holds(&space) {
            let message = self.side.present(0, &space.0, credential, seed);
            let request = Request::Present {
                space,
                credential,
                state,
                message,
            };
            return self.hold_request(space, request).await;
        }
        let number = self.next_request;
        let message = self.side.present(number, &space.0, credential, seed);
        self.request(Request::Present {
            space,
            credential,
            state,
            message: message.clone(),
        });
        self.wire.control(&message).await
    }

    /// Holds a request of `space` in the queue of presents refused for
    /// now, behind those already there.
    async fn hold_request(&mut self, space: EventId, request: Request) -> Result<()> {
        let first = self.goes_first(&space).await;
        self.presents.hold(space, request, false, first);
        self.note_waiting();
        Ok(())
    }

    /// Whether a waiting space goes before the rest: the device has events
    /// of it not yet durable.
    async fn goes_first(&self, space: &EventId) -> bool {
        !self.device.outbox(space).await.is_empty()
    }

    /// The application asked something of `space`, or wrote in it: while
    /// it waits in the queue of presents refused for now, it goes before
    /// the spaces it neither uses nor writes in.
    fn promote(&mut self, space: EventId) {
        if self.presents.waits(&space) {
            self.presents.promote(space);
        }
    }

    /// The peer granted `credential` of `space` at `state`: if that is the
    /// device's current state, a present of the same credential at another
    /// state that waits would only follow it, and is dropped (transport.md,
    /// "A present refused for now").
    async fn supersede(
        &mut self,
        space: EventId,
        credential: Credential,
        state: RotationSet,
    ) -> Result<()> {
        if !self.presents.held.contains_key(&space) {
            return Ok(());
        }
        let current = self
            .device
            .read(&space, |replica| replica.current().cloned())
            .await?;
        if current.as_ref() != Some(&state) {
            return Ok(());
        }
        let dropped = self.presents.supersede(&space, credential, &state);
        if credential == Credential::Read
            && let Some(attached) = self.spaces.get_mut(&space)
        {
            for state in &dropped {
                attached.pending.remove(state);
            }
        }
        self.note_waiting();
        Ok(())
    }

    /// Shows the application which spaces wait in the queue.
    fn note_waiting(&self) {
        let waiting = self.presents.waiting();
        let mut status = self.status();
        if status.waiting != waiting {
            status.waiting = waiting;
        }
    }

    /// The peer refused a present, or a `LibraryAttach`, for now:
    /// `rate_limited`, past its rate of presents or of messages for spaces
    /// the connection holds no grant in, or `busy` (peers.md, "Refusal
    /// codes"). It judged nothing of it: what the device noted of the
    /// request stands, and the request goes again after a random wait
    /// (transport.md, "A present refused for now"). After `rate_limited`
    /// it waits in the connection's queue, for its space's turn once the
    /// connection's wait is over; after `busy` its space waits on its own,
    /// and holds back no other.
    async fn refused_for_now(&mut self, request: Request, busy: bool) -> Result<()> {
        let space = match &request {
            Request::Present { space, .. } | Request::Fetch { space, .. } => *space,
            #[cfg(feature = "ext-libraries")]
            Request::Library { space, .. } => *space,
            _ => return Ok(()),
        };
        if !self.spaces.contains_key(&space) {
            // Forgotten meanwhile: nothing waits for it here.
            self.let_go(request);
            return self.presents_answered().await;
        }
        // With no random source the wait is its whole bound.
        let random = self.device.platform().nonce::<8>().unwrap_or([0xff; 8]);
        if busy {
            if let Some((generation, cancel, wait)) =
                self.presents.hold_busy(space, request, random)
            {
                self.wake_after(wait, cancel, Incoming::PresentAgain(space, generation));
            }
        } else {
            let first = self.goes_first(&space).await;
            self.presents.hold(space, request, true, first);
            if let Some((generation, cancel, wait)) = self.presents.start_wait(random) {
                self.wake_after(wait, cancel, Incoming::PresentNext(generation));
            }
        }
        self.note_waiting();
        // The turn this ended may have been the last request out.
        self.presents_answered().await
    }

    /// Sends `incoming` to the driver once `wait` is over, unless `cancel`
    /// is given first.
    fn wake_after(&self, wait: Duration, cancel: crate::fetch::Cancel, incoming: Incoming) {
        let to = self.incoming.clone();
        let sleep = self.runtime.sleep(wait);
        self.runtime.spawn(async move {
            tokio::select! {
                () = sleep => {
                    let _ = to.send(incoming);
                }
                () = cancel.cancelled() => {}
            }
        });
    }

    /// A request the queue held for a space no longer carried here: a
    /// `LibraryAttach`'s ticket stays with the device, for the next
    /// connection that carries the space.
    #[cfg_attr(not(feature = "ext-libraries"), allow(clippy::unused_self))]
    fn let_go(&mut self, request: Request) {
        #[cfg(feature = "ext-libraries")]
        if let Request::Library { space, signed, .. } = request {
            library::restore(self.device.device_id(), space, signed);
        }
        #[cfg(not(feature = "ext-libraries"))]
        drop(request);
    }

    /// Takes a space the connection no longer carries out of the queue
    /// of presents refused for now.
    fn stop_waiting(&mut self, space: &EventId) {
        for held in self.presents.remove(space) {
            self.let_go(held.request);
        }
        self.note_waiting();
    }

    /// Drops the queue of presents refused for now and its wait, as its
    /// transport ends: the requests it held.
    fn drop_presents(&mut self) -> Vec<Request> {
        let held = std::mem::take(&mut self.presents.held);
        self.presents = Presents::default();
        self.status().waiting.clear();
        held.into_values()
            .flatten()
            .map(|held| held.request)
            .collect()
    }

    /// Whether a request of `space` is out on the connection: a present,
    /// or a `LibraryAttach`.
    fn asking(&self, space: &EventId) -> bool {
        self.requests.values().any(|request| match request {
            Request::Present { space: of, .. } | Request::Fetch { space: of, .. } => of == space,
            #[cfg(feature = "ext-libraries")]
            Request::Library { space: of, .. } => of == space,
            _ => false,
        })
    }

    /// Once the peer has answered every request of the turn's space, none
    /// for now, it takes presents again: the wait starts over, and the
    /// next space takes its turn.
    async fn presents_answered(&mut self) -> Result<()> {
        if let Some(space) = self.presents.turn
            && !self.asking(&space)
        {
            self.presents.turn_answered();
        }
        self.present_next().await
    }

    /// The next turns of the queue, unless one is under way or a wait
    /// runs: a space's held requests go, renumbered. A turn that sends
    /// nothing, as of a space forgotten meanwhile, gives way to the next.
    async fn present_next(&mut self) -> Result<()> {
        while let Some((space, held)) = self.presents.next() {
            let carried = self.spaces.contains_key(&space) && self.shows(space).await;
            for held in held {
                if carried {
                    self.send_held(held.request).await?;
                } else {
                    self.let_go(held.request);
                }
            }
            if self.asking(&space) {
                break;
            }
            self.presents.turn = None;
        }
        self.presents.settle();
        self.note_waiting();
        Ok(())
    }

    /// Sends a held request with the next number: a present with the same
    /// proof, which binds to the connection and not to the number.
    async fn send_held(&mut self, request: Request) -> Result<()> {
        let number = self.next_request;
        let request = match request {
            Request::Present {
                space,
                credential,
                state,
                message,
            } => {
                let Some(message) = renumbered(&message, number) else {
                    return Ok(());
                };
                Request::Present {
                    space,
                    credential,
                    state,
                    message,
                }
            }
            Request::Fetch { space, message } => {
                let Some(message) = renumbered(&message, number) else {
                    return Ok(());
                };
                Request::Fetch { space, message }
            }
            other => other,
        };
        let message = match &request {
            Request::Present { message, .. } | Request::Fetch { message, .. } => message.clone(),
            #[cfg(feature = "ext-libraries")]
            Request::Library {
                space,
                purpose,
                signed,
            } => frasil_libraries::LibraryAttach {
                request: number,
                space: space.0,
                purpose: *purpose,
                signed: signed.clone(),
            }
            .encode(),
            _ => return Ok(()),
        };
        self.request(request);
        self.wire.control(&message).await
    }

    async fn on_incoming(&mut self, incoming: Incoming) -> Result<()> {
        match incoming {
            Incoming::Control(message) => self.on_control(message).await,
            // What a peer sends for a paused space is not taken.
            Incoming::Sync(space, _)
                if self.paused(&space) || self.device.residue_only(&space).await =>
            {
                Ok(())
            }
            Incoming::Sync(space, _) if self.device.read(&space, |_| ()).await.is_err() => {
                self.unfollowed().await;
                Ok(())
            }
            Incoming::Sync(space, bytes) => self.on_sync(space, &bytes).await,
            Incoming::Retry(space, event) => {
                // Sent again only by the attachment that scheduled it, while
                // the connection may still store in the space and the event
                // is still not durable (peers.md, "An event refused for
                // now"): a space forgotten and followed again since starts
                // afresh.
                if !self
                    .spaces
                    .get_mut(&space)
                    .is_some_and(|attached| attached.refused_for_now.due(event))
                    || self.device.residue_only(&space).await
                    || !self.device.outbox(&space).await.contains(&event)
                {
                    return Ok(());
                }
                let Some(attached) = self.spaces.get_mut(&space) else {
                    return Ok(());
                };
                if !attached.rights.contains(&Right::Store) {
                    return Ok(());
                }
                attached.session.forget(&[event]);
                let messages = self
                    .device
                    .sync_offer(&mut attached.session, &[event])
                    .await?;
                self.send_sync(space, messages).await
            }
            Incoming::Present(space) => {
                let Some(attached) = self.spaces.get_mut(&space) else {
                    return Ok(());
                };
                attached.present_scheduled = false;
                // Refused states may have entries at the peer by now, and
                // the space may be there.
                attached.tried.clear();
                attached.creating = false;
                self.present_current(space).await
            }
            Incoming::PresentNext(generation) => {
                if !self.presents.wait_over(generation) {
                    return Ok(());
                }
                self.present_next().await
            }
            Incoming::PresentAgain(space, generation) => {
                let first = self.goes_first(&space).await;
                if !self.presents.busy_over(space, generation, first) {
                    return Ok(());
                }
                self.note_waiting();
                self.present_next().await
            }
            Incoming::Restated(space) => {
                let Some(attached) = self.spaces.get_mut(&space) else {
                    return Ok(());
                };
                let messages = self
                    .device
                    .sync_restated(&mut attached.session, self.by)
                    .await?;
                self.send_raw(space, messages).await
            }
            Incoming::Closed(_) | Incoming::Refused(_) | Incoming::Reconnect => Ok(()),
            #[cfg(any(feature = "server", feature = "server-socket"))]
            Incoming::Fetched(fetched) => self.on_fetched(fetched).await,
            #[cfg(any(feature = "server", feature = "server-socket"))]
            Incoming::Again(request) => {
                self.on_again(request).await;
                Ok(())
            }
        }
    }

    async fn on_control(&mut self, message: Message) -> Result<()> {
        let answers = matches!(
            message.kind,
            MessageType::Granted | MessageType::Refused | MessageType::Accepted
        );
        self.on_control_message(message).await?;
        // A turn of the queue of presents refused for now ends once the
        // peer has answered all its requests.
        if answers {
            self.presents_answered().await?;
        }
        Ok(())
    }

    async fn on_control_message(&mut self, message: Message) -> Result<()> {
        match message.kind {
            MessageType::Granted => {
                let Ok(granted) = Granted::read(&message) else {
                    return Ok(());
                };
                self.progressed = true;
                let (space, credential, state) = match self.requests.remove(&granted.request) {
                    Some(Request::Present {
                        space,
                        credential,
                        state,
                        ..
                    }) => (space, credential, Some(state)),
                    Some(Request::Fetch { space, .. }) => (space, Credential::Fetch, None),
                    _ => return Ok(()),
                };
                // Objects whose upload found no store token yet: the units
                // held back behind them go once they are at the peer.
                let mut to_upload = BTreeSet::new();
                if let Some(attached) = self.spaces.get_mut(&space) {
                    if let Some(token) = granted.transfer_token {
                        if granted.rights.contains(&Right::Store) {
                            attached.store_token = Some(token);
                            to_upload = attached
                                .deferred
                                .iter()
                                .flat_map(|(_, waiting)| waiting.iter().copied())
                                .filter(|locator| !attached.uploading.contains(locator))
                                .collect();
                        }
                        if granted.rights.contains(&Right::Fetch)
                            || granted.rights.contains(&Right::CatchUp)
                        {
                            attached.fetch_token = Some(token);
                        }
                    }
                    if credential == Credential::Read
                        && let Some(state) = &state
                    {
                        attached.pending.remove(state);
                        attached.granted_state = Some(state.clone());
                        attached.present_wait = None;
                    }
                }
                self.presents.granted(&space);
                if let Some(state) = state {
                    self.supersede(space, credential, state).await?;
                }
                for locator in to_upload {
                    self.upload(space, locator).await?;
                }
                self.on_granted(space, granted.rights).await?;
                self.fetch_missing(space).await
            }
            MessageType::Refused => {
                let Ok(refused) = Refused::read(&message) else {
                    return Ok(());
                };
                if self.mailbox_answered(
                    refused.request,
                    Err(Error::refused_with(refused.code.clone())),
                ) {
                    return Ok(());
                }
                let Some(request) = self.requests.remove(&refused.request) else {
                    return Ok(());
                };
                self.on_refused(request, refused.code).await
            }
            MessageType::Accepted => {
                let Ok(accepted) = Accepted::read(&message) else {
                    return Ok(());
                };
                if self.mailbox_answered(accepted.request, Ok(Vec::new())) {
                    return Ok(());
                }
                let request = self.requests.remove(&accepted.request);
                #[cfg(feature = "ext-libraries")]
                if let Some(Request::Library { space, purpose, .. }) = request {
                    return self.library_accepted(space, purpose).await;
                }
                #[cfg(feature = "ext-libraries")]
                if let Some(Request::Hold(ask)) = request {
                    return self.hold_accepted(ask).await;
                }
                if let Some(Request::Register { space, key }) = request {
                    self.status().registered.insert((space, key));
                    return Ok(());
                }
                if let Some(Request::Merge { space, state }) = request {
                    self.status().merges.push((space, state));
                    // The merge entry is live: present the merged state.
                    if let Some(attached) = self.spaces.get_mut(&space) {
                        attached.tried.clear();
                    }
                    self.present_current(space).await?;
                }
                Ok(())
            }
            MessageType::EventRefused => {
                let Ok(refused) = EventRefused::read(&message) else {
                    return Ok(());
                };
                self.on_event_refused(refused);
                Ok(())
            }
            // A frame the peer relays (ext-ephemeral.md, "Relaying"): taken
            // as from any member; one that fails is dropped.
            #[cfg(feature = "ephemeral")]
            MessageType::Ephemeral => {
                if let Ok(frame) = frasil_transport::messages::Ephemeral::read(
                    &message,
                    ConnectionKind::DeviceToPeer,
                ) && let Scope::Space(space) = frame.scope
                {
                    let delivery = frasil_ephemeral::replay::Delivery {
                        connection: self.ephemeral_connection,
                        origin: frame.origin,
                    };
                    let _ = self
                        .device
                        .receive_ephemeral(EventId(space), &frame.frame, delivery)
                        .await;
                }
                Ok(())
            }
            // The peer names an origin gone: the ephemeral slot values it
            // delivered with it are dropped (ext-ephemeral.md, "Relaying").
            #[cfg(feature = "ephemeral")]
            MessageType::Gone => {
                if let Ok(gone) =
                    frasil_transport::messages::Gone::read(&message, ConnectionKind::DeviceToPeer)
                    && let Scope::Space(space) = gone.scope
                {
                    self.device
                        .ephemeral_gone(EventId(space), self.ephemeral_connection, gone.origin)
                        .await;
                }
                Ok(())
            }
            MessageType::MailboxItems => {
                if let Ok(items) = frasil_transport::mailbox::MailboxItems::read(&message) {
                    self.mailbox_answered(items.request, Ok(items.items));
                }
                Ok(())
            }
            // Nothing else concerns space traffic.
            _ => Ok(()),
        }
    }

    /// Whether a credential the device presented for a space is not yet
    /// answered, or waits to go again after a refusal for now: a grant may
    /// still follow.
    fn presenting(&self, space: &EventId) -> bool {
        self.presents.held.contains_key(space)
            || self.requests.values().any(|request| match request {
                Request::Present { space: of, .. } | Request::Fetch { space: of, .. } => {
                    of == space
                }
                _ => false,
            })
    }

    async fn on_granted(&mut self, space: EventId, rights: Vec<Right>) -> Result<()> {
        let paused = self.paused(&space);
        #[cfg(any(feature = "server", feature = "server-socket"))]
        let slices = self.wire.by_slices();
        let presenting = self.presenting(&space);
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        // Catch-up gave way to fetch: the device presented the newer state
        // that catch-up brought it (transport.md, "Presenting
        // credentials"), and syncs again with everything in reach.
        let caught_up = !attached.rights.contains(&Right::Fetch)
            && attached.rights.contains(&Right::CatchUp)
            && rights.contains(&Right::Fetch);
        // The store right alone started the sync, as when the peer refused
        // the read credential for now and granted the upload key sent
        // behind it: the peer dropped the heads sent then, since the
        // connection could not read, and the sync starts again.
        let reads = |right: &Right| matches!(right, Right::Fetch | Right::CatchUp);
        if attached.started && !attached.rights.iter().any(reads) && rights.iter().any(reads) {
            attached.started = false;
            // The outbox was offered with that first start too. The peer
            // may have held some of it pending, answering nothing, and
            // placed it once another connection stored what it rests on
            // (peers.md, 3.2 "Pending"); the heads it sends now show those
            // events as held, so the sync sends nothing of them. The
            // outbox is offered again with the new start, and the peer
            // acknowledges an identical retry (peers.md, 3.2 "An
            // identical retry"; units.md, 3.13 "Durable").
            attached.offered_outbox = false;
        }
        attached.rights.extend(rights.iter().copied());
        if caught_up {
            attached.started = false;
            attached.offered_outbox = false;
        }
        let all = attached.rights.clone();
        let fetches = all.contains(&Right::Fetch) || all.contains(&Right::CatchUp);
        let stores = all.contains(&Right::Store);
        // The connection takes the space's requests from here on, where
        // it may fetch, and is no longer one still being made.
        #[cfg(any(feature = "server", feature = "server-socket"))]
        let tokened = !slices || attached.fetch_token.is_some();
        #[cfg(not(any(feature = "server", feature = "server-socket")))]
        let tokened = true;
        if fetches && tokened && !paused {
            attached.session.taker(self.device.fetches());
        } else if !presenting {
            attached.session.unexpect();
        }
        {
            let mut status = self.status();
            status.granted.insert(space, all.clone());
            status.served.insert(space);
        }
        let mut messages = Vec::new();
        // A newcomer admitted "from now on" places no event before its
        // snapshot (admission.md, "The newcomer's snapshot"): it fetches
        // the snapshot first, then syncs.
        let awaits = self
            .device
            .read(&space, |replica| {
                replica.awaited_snapshot().is_some() || replica.wants_snapshot()
            })
            .await
            .unwrap_or(false);
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        if awaits {
            return Ok(());
        }
        if all.contains(&Right::Live) && !attached.subscribed {
            attached.subscribed = true;
            // The channel through the peer starts: this device's receiver
            // nonce and its live ephemeral slots (ext-ephemeral.md).
            #[cfg(feature = "ephemeral")]
            {
                let _ = self.device.start_receiving(space).await;
                let _ = self.device.republish_slots(space, true).await;
            }
            // A partial replica subscribes to its frame and its streams.
            let held = self
                .device
                .read(&space, |replica| {
                    replica.held_streams().map(|held| {
                        let mut streams = held.clone();
                        streams.extend(replica.system_stream());
                        streams
                    })
                })
                .await
                .ok()
                .flatten();
            let Some(attached) = self.spaces.get_mut(&space) else {
                return Ok(());
            };
            attached.streams = held.clone();
            messages.push(SyncMessage {
                space,
                message: UnitMessage::Subscribe {
                    streams: held.map(|h| h.into_iter().collect()).unwrap_or_default(),
                },
            });
        }
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        // A source of the space from here on: the peer serves its whole
        // state and pushes what it stores, and its `Heads` follow.
        if attached.subscribed && all.contains(&Right::Fetch) && !paused {
            attached.source.connect();
        }
        if !attached.started && (fetches || stores) {
            attached.started = true;
            messages.extend(self.device.sync_start(&mut attached.session).await?);
        }
        if stores && self.mailboxes.waiting.iter().any(|(s, ..)| *s == space) {
            self.mailboxes_after_store(space).await?;
        }
        if stores {
            self.register_entries(Some(space)).await?;
        }
        // A `LibraryAttach` the transport before did not see answered goes
        // again; a create or an import sent it already, before its genesis.
        #[cfg(feature = "ext-libraries")]
        if stores && self.library_again.remove(&space) {
            self.send_library_attach(space).await?;
        }
        #[cfg(feature = "ext-libraries")]
        self.send_holds().await?;
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        if stores && !attached.offered_outbox {
            // Every event not yet durable is offered again on every
            // connection; the peer acknowledges an identical retry.
            attached.offered_outbox = true;
            let outbox = self.device.outbox(&space).await;
            attached.session.forget(&outbox);
            messages.extend(
                self.device
                    .sync_offer(&mut attached.session, &outbox)
                    .await?,
            );
        }
        self.send_sync(space, messages).await?;
        let offers = self
            .spaces
            .get_mut(&space)
            .is_some_and(|attached| stores && !std::mem::replace(&mut attached.offered_puts, true));
        if offers {
            self.offer_puts(space, true).await?;
        }
        Ok(())
    }

    /// Asks the peer again whether it holds the objects this device put in
    /// a space whose record still says that no peer is known to hold
    /// them, and that no unit of the outbox names
    /// ([`Engine::puts_to_offer`]): at a connection, once the peer
    /// acknowledged a unit that names one, and at upkeep. The device
    /// releases an object once the peer answers such a question put after
    /// that acknowledgement (at-rest.md, "Retention", an object the device
    /// put). The question is the upload a writer makes before a unit, to
    /// which a peer that holds the object answers so; on a stream, where
    /// that answer names no upload, it is a request for one chunk of the
    /// object once the peer acknowledged a unit that names it.
    async fn offer_puts(&mut self, space: EventId, connected: bool) -> Result<()> {
        let stores = self
            .spaces
            .get(&space)
            .is_some_and(|attached| attached.rights.contains(&Right::Store));
        if !stores || self.paused(&space) || self.transport_ended() {
            return Ok(());
        }
        for locator in self.device.puts_to_offer(space, self.by, connected).await? {
            // At a connection the object is uploaded, so that a peer that
            // lost it takes it at once.
            #[cfg(feature = "iroh")]
            if !connected && self.ask_for_chunk(space, locator).await? {
                continue;
            }
            let Some(attached) = self.spaces.get_mut(&space) else {
                return Ok(());
            };
            if attached.uploading.contains(&locator) {
                continue;
            }
            // What an earlier upload on this connection left is asked
            // again: the peer may have collected the object since.
            attached.uploaded.remove(&locator);
            self.upload(space, locator).await?;
        }
        Ok(())
    }

    /// On a stream, asks the peer for the last chunk of an object this
    /// device put, once the peer acknowledged a unit that names it: a peer
    /// serves only an object it holds whole (peers.md, "Objects"), and
    /// `ObjectChunks` answers this `ObjectWant` and nothing sent before
    /// it, so the chunk says that the peer holds the object now
    /// ([`chunk_answered`](Self::chunk_answered)). `false` when the
    /// question is not put this way, and the object is uploaded instead:
    /// on another binding, before such an acknowledgement, or when an
    /// earlier such question on this connection had no answer, as from a
    /// peer that lost the object, which takes the upload and is asked for
    /// a chunk again once it holds it ([`uploaded`](Self::uploaded)).
    /// Without the fetch right no chunk can be asked for: the object is
    /// uploaded, unless a chunk of it went on this connection before the
    /// acknowledgement, when no answer to an upload releases it here.
    #[cfg(feature = "iroh")]
    async fn ask_for_chunk(&mut self, space: EventId, locator: Locator) -> Result<bool> {
        if !matches!(self.wire, Wire::Iroh(_)) {
            return Ok(false);
        }
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(false);
        };
        if !attached.rights.contains(&Right::Fetch) {
            return Ok(attached.early.contains(&locator));
        }
        if attached.probing.remove(&locator).is_some() {
            attached.sent_again.insert(locator);
            return Ok(false);
        }
        let Some((have, Some(total))) = self.device.object_progress(&space, &locator).await else {
            return Ok(false);
        };
        if total == 0 || have < total {
            return Ok(false);
        }
        if !self.device.put_asking(space, self.by, &locator).await {
            return Ok(false);
        }
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(true);
        };
        attached.probing.insert(locator, total - 1);
        self.send_raw(
            space,
            vec![SyncMessage {
                space,
                message: UnitMessage::ObjectWant {
                    locator,
                    first: total - 1,
                    count: 1,
                },
            }],
        )
        .await?;
        Ok(true)
    }

    /// The peer sent the chunk asked of an object this device put
    /// ([`ask_for_chunk`](Self::ask_for_chunk)): if it is the chunk this
    /// device holds, the peer holds the object, by an answer to a question
    /// put after its acknowledgement.
    #[cfg(feature = "iroh")]
    async fn chunk_answered(
        &mut self,
        space: EventId,
        locator: Locator,
        index: u64,
        chunk: &[u8],
    ) -> Result<()> {
        if !self.device.same_chunk(&space, &locator, index, chunk).await {
            return Ok(());
        }
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        attached.probing.remove(&locator);
        attached.asked.insert(locator, true);
        self.uploaded(space, locator).await
    }

    async fn on_refused(&mut self, request: Request, code: String) -> Result<()> {
        if code == moved_code() {
            self.refused_moved(request);
            return Ok(());
        }
        // Refused for now: the peer judged nothing of it, and it goes
        // again (transport.md, "A present refused for now").
        let for_now = code == frasil_peers::Code::RateLimited.name()
            || code == frasil_peers::Code::Busy.name();
        #[cfg(feature = "ext-libraries")]
        let library = matches!(request, Request::Library { .. });
        #[cfg(not(feature = "ext-libraries"))]
        let library = false;
        if for_now
            && (matches!(request, Request::Present { .. } | Request::Fetch { .. }) || library)
        {
            let busy = code == frasil_peers::Code::Busy.name();
            return self.refused_for_now(request, busy).await;
        }
        match request {
            Request::Present {
                space,
                credential,
                state,
                ..
            } => {
                // A peer that erased the space answers `erased` from then
                // on; what the device's view says of that erasure is told
                // to the application (peers.md, "The administrator's
                // duties").
                if code == "erased" {
                    self.device.note_erased_at_peer(space);
                }
                // With no credential left to be answered, the connection
                // is not about to take the space's requests.
                if !self.presenting(&space)
                    && let Some(attached) = self.spaces.get_mut(&space)
                {
                    attached.session.unexpect();
                }
                if credential == Credential::Read
                    && let Some(attached) = self.spaces.get_mut(&space)
                {
                    attached.pending.remove(&state);
                    attached.tried.insert(state.clone());
                }
                if code == "no_library" && self.seeking.contains(&space) {
                    let mut status = self.status();
                    if !status.refused.contains(&(space, code.clone())) {
                        status.refused.push((space, code));
                    }
                    return Ok(());
                }
                if code == "no_library" {
                    // Another device may create the space at the peer
                    // first, and this genesis then grants nothing: present
                    // again later.
                    self.create(space).await?;
                    return self.present_later(space).await;
                }
                if credential != Credential::Read {
                    return Ok(());
                }
                if code == "credential_refused" {
                    if state.len() > 1 {
                        self.merged_refused(space, credential, state).await?;
                    }
                    self.present_older(space).await?;
                    // With no state left that it has not tried, the peer
                    // has answered the space for now: only the same
                    // states, presented again later, remain.
                    if self.spaces.get(&space).is_some_and(|attached| {
                        attached.pending.is_empty() && attached.granted_state.is_none()
                    }) {
                        self.status().answered.insert(space);
                    }
                    return self.present_later(space).await;
                }
                self.status().refused.push((space, code));
                Ok(())
            }
            Request::Merge { space, state } => {
                self.status().refused.push((space, code));
                self.present_inputs(space, state).await
            }
            // A fetch key the peer holds no live recovery entry of: the
            // recovery fails with the peer's refusal (identity.md,
            // "Recovery", step 1). Nothing is created.
            Request::Fetch { space, .. } => {
                if !self.presenting(&space)
                    && let Some(attached) = self.spaces.get_mut(&space)
                {
                    attached.session.unexpect();
                }
                self.status().refused.push((space, code));
                Ok(())
            }
            Request::Register { space, key } => {
                if let Some(attached) = self.spaces.get_mut(&space) {
                    attached.registering.remove(&key);
                }
                self.status().refused.push((space, code));
                Ok(())
            }
            #[cfg(feature = "ext-libraries")]
            Request::Library { space, .. } => {
                if let Some(attached) = self.spaces.get_mut(&space) {
                    attached.creating = false;
                }
                library::answer(self.device.device_id(), space, Err(code.clone()));
                self.status().refused.push((space, code));
                Ok(())
            }
            #[cfg(feature = "ext-libraries")]
            Request::Hold(ask) => self.hold_refused(ask, code).await,
        }
    }

    /// The peer does not host the space: store its genesis, which creates
    /// it (peers.md, "Hosting a space"), then present again.
    async fn create(&mut self, space: EventId) -> Result<()> {
        if !self.shows(space).await {
            return Ok(());
        }
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        if attached.creating {
            return Ok(());
        }
        attached.creating = true;
        // ext-libraries.md, 3.3 Attaching: a ticket the device holds for
        // the space goes first; the genesis follows its `Accepted`.
        #[cfg(feature = "ext-libraries")]
        if self.send_library_attach(space).await? {
            return Ok(());
        }
        self.send_genesis(space).await
    }

    /// Stores the space's genesis at the peer, which creates it there.
    async fn send_genesis(&mut self, space: EventId) -> Result<()> {
        if !self.shows(space).await {
            return Ok(());
        }
        let genesis = self
            .device
            .read(&space, |replica| {
                replica.event(space).map(frasil_events::Event::signed)
            })
            .await?;
        let Some(genesis) = genesis else {
            return Ok(());
        };
        self.send_sync(
            space,
            vec![SyncMessage {
                space,
                message: UnitMessage::Events {
                    events: vec![genesis],
                },
            }],
        )
        .await
    }

    /// A merged state the peer holds no entry for: a writer that holds
    /// every input's upload seed tells it the merged credentials; otherwise
    /// the device presents its inputs' credentials (peers.md, "Merge
    /// statements"). Nothing goes for a space it may not show the peer
    /// (ext-unhosted-spaces.md, "The client's rule").
    async fn merged_refused(
        &mut self,
        space: EventId,
        credential: Credential,
        state: RotationSet,
    ) -> Result<()> {
        if !self.shows(space).await {
            return Ok(());
        }
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        if attached.merged.contains(&state) || credential != Credential::Read {
            return Ok(());
        }
        let statement = self
            .device
            .read(&space, |replica| merge_statement(replica, &space, &state))
            .await?;
        match statement {
            Some(statement) => {
                attached.merged.insert(state.clone());
                let number = self.request(Request::Merge { space, state });
                let message = Merge {
                    request: number,
                    statement: statement.encode(),
                }
                .encode()
                .map_err(Error::class)?;
                self.wire.control(&message).await
            }
            None => self.present_inputs(space, state).await,
        }
    }

    /// Presents the credentials of each input of a merged state the device
    /// holds, of a space it may show the peer.
    async fn present_inputs(&mut self, space: EventId, state: RotationSet) -> Result<()> {
        if !self.shows(space).await {
            return Ok(());
        }
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        if !attached.inputs.insert(state.clone()) {
            return Ok(());
        }
        let me = self.device.device_id();
        let inputs = self
            .device
            .read(&space, |replica| {
                state
                    .ids()
                    .iter()
                    .filter_map(|id| {
                        let secrets = replica.secrets_of(id)?;
                        let read = read_credential(secrets.content.as_ref()?).seed;
                        let upload = replica
                            .uploads(&me)
                            .then(|| secrets.upload.as_ref().map(|w| upload_key(w).seed))
                            .flatten();
                        Some((*id, read, upload))
                    })
                    .collect::<Vec<_>>()
            })
            .await?;
        for (id, read, upload) in inputs {
            let single = RotationSet::single(id);
            self.present(space, Credential::Read, single.clone(), &read)
                .await?;
            if let Some(upload) = upload {
                self.present(space, Credential::Upload, single, &upload)
                    .await?;
            }
        }
        Ok(())
    }

    fn on_event_refused(&mut self, refused: EventRefused) {
        let space = EventId(refused.space);
        let event = EventId(refused.event);
        // A genesis refused: the pending create lapsed.
        #[cfg(feature = "ext-libraries")]
        self.library_creating.remove(&space);
        // An event of a space handed over since the connection was granted
        // in it (peers.md, "Hosting a space").
        if refused.code == moved_code() {
            self.moved(space);
        }
        match refused.code.as_str() {
            // Not stored now, and not judged: sent again after a random
            // wait whose bound doubles at each further refusal of the
            // event, to at most `refused_wait_cap`, so that a peer that refuses it
            // each time is asked again at a bounded rate, and the devices
            // it refuses at once do not all come back at once (peers.md,
            // "An event refused for now").
            "busy" | "rate_limited" => {
                // With no random source the wait is its whole bound.
                let random = self.device.platform().nonce::<8>().unwrap_or([0xff; 8]);
                if let Some(attached) = self.spaces.get_mut(&space)
                    && let Some(wait) = attached.refused_for_now.refused_with(
                        event,
                        refused.code == frasil_peers::Code::Busy.name(),
                        random,
                    )
                {
                    let incoming = self.incoming.clone();
                    let sleep = self.runtime.sleep(wait);
                    self.runtime.spawn(async move {
                        sleep.await;
                        let _ = incoming.send(Incoming::Retry(space, event));
                    });
                }
            }
            code => {
                if let Some(attached) = self.spaces.get_mut(&space) {
                    attached.refused_for_now.ended(event);
                }
                if code == "conflict" {
                    self.status().note_fork(space, event);
                }
            }
        }
        self.status()
            .refused_events
            .push((space, event, refused.code));
    }

    async fn on_sync(&mut self, space: EventId, bytes: &[u8]) -> Result<()> {
        let Ok(Received::Message(message)) = SyncMessage::read(bytes) else {
            return Ok(());
        };
        if message.space != space {
            return Ok(());
        }
        // What the peer is known to hold: what it sends, lists as its heads
        // or acknowledges (peers.md, "The administrator's duties": votes
        // wait for each reached peer to hold a checkpoint's cut).
        if let Acknowledger::Peer(by) = self.by {
            let held: Vec<EventId> = match &message.message {
                UnitMessage::Heads { heads, .. } | UnitMessage::Ack { heads } => heads.clone(),
                UnitMessage::Events { events } => events
                    .iter()
                    .filter_map(|signed| frasil_events::decode(signed).ok())
                    .map(|event| event.id())
                    .collect(),
                _ => Vec::new(),
            };
            self.device.peer_holds(space, by, &held);
        }
        match message.message {
            UnitMessage::ObjectHave { locators, counts } => {
                // An object's acknowledgement (transport.md, 3.12).
                self.progressed = true;
                return self.on_object_have(space, locators, counts).await;
            }
            UnitMessage::ObjectChunks {
                locator,
                header,
                index,
                chunk,
            } => {
                return self
                    .on_object_chunk(space, locator, header, index, chunk)
                    .await;
            }
            UnitMessage::StreamHeads {
                stream,
                latest_snapshot,
                writers,
            } => {
                // Completeness: the peer's gaps asked for by ID, and a
                // peer that serves less than this device holds reported.
                let (missing, withheld) = self
                    .device
                    .stream_heads_check(space, stream, latest_snapshot, &writers)
                    .await;
                {
                    let mut status = self.status();
                    status
                        .stream_heads
                        .insert((space, stream), (latest_snapshot, writers));
                    if withheld {
                        status.withheld.insert((space, stream));
                        status
                            .lost
                            .insert((space, crate::outbox::LossClass::Withheld));
                    }
                }
                if withheld {
                    self.device.report_loss(crate::outbox::Loss {
                        space,
                        by: self.by,
                        class: crate::outbox::LossClass::Withheld,
                        events: Vec::new(),
                    });
                }
                if !missing.is_empty() {
                    self.send_raw(
                        space,
                        vec![SyncMessage {
                            space,
                            message: UnitMessage::Want {
                                ids: missing,
                                ranges: Vec::new(),
                                kinds: Vec::new(),
                                streams: Vec::new(),
                            },
                        }],
                    )
                    .await?;
                }
                return Ok(());
            }
            _ => {}
        }
        let acknowledged = match &message.message {
            UnitMessage::Ack { heads } => Some(heads.clone()),
            _ => None,
        };
        self.progressed |= acknowledged.is_some();
        let heads = matches!(message.message, UnitMessage::Heads { .. });
        let created = match &message.message {
            UnitMessage::Ack { heads } => heads.contains(&space),
            _ => false,
        };
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        if heads && attached.rights.contains(&Right::Fetch) {
            attached.heads_under_fetch = true;
        }
        // A peer lists less to a connection without the fetch right: only
        // under it do its `Heads` show its whole state (units.md, 3.13
        // "Detected loss").
        attached
            .session
            .set_judges(attached.rights.contains(&Right::Fetch));
        let messages = self
            .device
            .sync_receive(&mut attached.session, self.by, message)
            .await?;
        if attached.session.take_stated_missing() {
            // The peer may not have received a statement's heads yet:
            // asked again once `withholding_grace` has passed (units.md,
            // 3.13 "Head statements").
            let incoming = self.incoming.clone();
            let grace = Duration::from_secs(crate::statements::withholding_grace() + 1);
            let sleep = self.runtime.sleep(grace);
            self.runtime.spawn(async move {
                sleep.await;
                let _ = incoming.send(Incoming::Restated(space));
            });
        }
        let lost = self.device.lost_by(&self.by);
        self.status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lost
            .extend(lost);
        // What the peer listed, under the fetch right and live delivery:
        // the space's source entry lists it.
        if heads
            && attached.heads_under_fetch
            && attached.subscribed
            && let Some(listed) = attached.session.their_heads().map(<[EventId]>::to_vec)
        {
            attached.source.listed(&listed).await;
        }
        if attached.heads_under_fetch
            && self
                .device
                .read(&space, |replica| attached.session.caught_up(replica))
                .await
                .unwrap_or(false)
        {
            self.status
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .caught_up
                .insert(space);
        }
        let mut stored = Vec::new();
        if let Some(heads) = &acknowledged {
            // The peer may hold entries it lacked: try again.
            attached.tried.clear();
            // The peer stores in the space again (peers.md, "An event
            // refused for now").
            stored = attached.refused_for_now.acknowledged(heads);
            if attached.refused_for_now.releases() {
                let outbox = self.device.outbox(&space).await;
                attached.refused_for_now.still_held(&outbox);
            }
        }
        #[cfg(feature = "ext-libraries")]
        if created {
            self.library_creating.remove(&space);
        }
        if created && attached.creating {
            attached.creating = false;
            self.status().created.push(space);
        }
        self.send_sync(space, messages).await?;
        if !stored.is_empty() {
            self.offer_children(space, &stored).await?;
        }
        // An object this device put that the peer now holds a unit of is
        // asked for again: the answer releases it (at-rest.md,
        // "Retention", an object the device put).
        if acknowledged.is_some() {
            self.offer_puts(space, false).await?;
        }
        self.present_current(space).await?;
        self.fetch_missing(space).await
    }

    async fn on_placed(&mut self, space: EventId, placed: &[EventId]) -> Result<()> {
        // The genesis placed may show the space unhosted: its attach goes.
        if self.spaces.contains_key(&space) && !self.shows(space).await {
            return Ok(());
        }
        self.follow_streams(space).await?;
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        if attached.started {
            let messages = self
                .device
                .sync_offer(&mut attached.session, placed)
                .await?;
            self.send_sync(space, messages).await?;
        }
        // A space the device writes in goes among those that take every
        // other turn in the queue of presents refused for now.
        if self.presents.waits(&space) && self.goes_first(&space).await {
            self.promote(space);
        }
        // A new recovery entry in the personal space is registered at once.
        if self.device.personal_space().await == Some(space) {
            self.register_entries(None).await?;
        }
        self.present_current(space).await
    }

    /// At a partial replica, the streams it opened since it last
    /// subscribed: each is asked for by `StreamWant`, and `Subscribe` names
    /// them all again (units.md, "Sync", by stream; "Partial replicas").
    async fn follow_streams(&mut self, space: EventId) -> Result<()> {
        let Some(subscribed) = self
            .spaces
            .get(&space)
            .and_then(|attached| attached.streams.clone())
        else {
            return Ok(());
        };
        let held = self
            .device
            .read(&space, |replica| {
                replica.held_streams().map(|held| {
                    let mut streams = held.clone();
                    streams.extend(replica.system_stream());
                    streams
                })
            })
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        let new: Vec<StreamId> = held.difference(&subscribed).copied().collect();
        if new.is_empty() {
            return Ok(());
        }
        if let Some(attached) = self.spaces.get_mut(&space) {
            attached.streams = Some(held.clone());
        }
        self.send_raw(
            space,
            vec![SyncMessage {
                space,
                message: UnitMessage::Subscribe {
                    streams: held.into_iter().collect(),
                },
            }],
        )
        .await?;
        for stream in new {
            self.want_stream(space, stream).await?;
        }
        Ok(())
    }

    /// Whether the application paused the space's sync with peers.
    fn paused(&self, space: &EventId) -> bool {
        self.device.links().is_paused(space)
    }

    /// A pause ended: the space's heads are offered again, as at the start,
    /// and what it lacks is fetched, so it catches up.
    async fn resume(&mut self, space: EventId) -> Result<()> {
        if self.device.residue_only(&space).await {
            return Ok(());
        }
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        // A source again, until the peer's `Heads` list what it holds.
        if attached.subscribed && attached.rights.contains(&Right::Fetch) {
            attached.source.connect();
        }
        if attached.started {
            let messages = self.device.sync_start(&mut attached.session).await?;
            self.send_sync(space, messages).await?;
        }
        self.fetch_missing(space).await
    }

    /// After missing notices: offer every space's heads again.
    async fn resync(&mut self) -> Result<()> {
        let spaces: Vec<EventId> = self.spaces.keys().copied().collect();
        for space in spaces {
            if self.device.residue_only(&space).await {
                continue;
            }
            let Some(attached) = self.spaces.get_mut(&space) else {
                continue;
            };
            if !attached.started {
                continue;
            }
            let messages = self.device.sync_start(&mut attached.session).await?;
            self.send_sync(space, messages).await?;
        }
        Ok(())
    }

    async fn send_sync(&mut self, space: EventId, messages: Vec<SyncMessage>) -> Result<()> {
        let mut out = Vec::new();
        for message in messages {
            match message.message {
                UnitMessage::Events { events } => {
                    let ready = self.hold_back(space, events).await?;
                    if !ready.is_empty() {
                        out.push(SyncMessage {
                            space,
                            message: UnitMessage::Events { events: ready },
                        });
                    }
                }
                other => out.push(SyncMessage {
                    space,
                    message: other,
                }),
            }
        }
        self.send_raw(space, out).await
    }

    async fn send_raw(&mut self, space: EventId, messages: Vec<SyncMessage>) -> Result<()> {
        // A paused space sends nothing: no store, no fetch. Nor one this
        // device may not show to a peer.
        if self.paused(&space) || !self.shows(space).await {
            return Ok(());
        }
        for message in messages {
            // units.md's messages for members only never go to a peer.
            if message.message.member_connections_only() {
                continue;
            }
            let wrapped = Sync {
                scope: Scope::Space(space.0),
                message: message.encode(),
            }
            .encode();
            self.wire.sync(space, &wrapped, &self.incoming).await?;
        }
        Ok(())
    }
}

/// The locators a signed event names, if it is a unit, or the record
/// object it names, if it is a skeleton cut and `records` holds.
fn named(signed: &[u8], records: bool) -> BTreeSet<Locator> {
    let Ok(event) = frasil_events::decode(signed) else {
        return BTreeSet::new();
    };
    // A skeleton cut names its checkpoint's record object, which its author
    // uploads before the cut and the checkpoint reach the peer (roster.md,
    // "The record object"; peers.md, "Skeleton cuts").
    if event.kind() == frasil_events::kind::STORAGE {
        return frasil_peers::body::StorageBody::read(event.unverified_body())
            .ok()
            .and_then(|body| body.cut().map(|cut| cut.record))
            .filter(|_| records)
            .into_iter()
            .collect();
    }
    frasil_units::Unit::from_event(event)
        .ok()
        .map(|unit| unit.body.objects.iter().copied().collect())
        .unwrap_or_default()
}

/// Why an upload over the HTTP chunk routes stopped.
#[cfg(any(feature = "server", feature = "server-socket"))]
enum Stopped {
    /// The transfer failed or the peer refused a slice: what it said.
    Refused(String),
    /// The device no longer holds a chunk it was to send.
    Gone,
    /// The connection is closing: the next one goes on from what the peer
    /// holds.
    Closing,
}

impl Driver {
    /// Splits events into those ready to send and units held back until
    /// the objects they name are at the peer, whose uploads it starts. An
    /// event after a held-back one waits behind it, so that the peer
    /// receives each event after its parents: one whose parent it lacks
    /// it neither stores nor refuses.
    async fn hold_back(&mut self, space: EventId, events: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
        let mut ready = Vec::new();
        let mut uploads = BTreeSet::new();
        // A device that stores cuts without their records for a test
        // uploads none here either.
        let records = !self.device.stores_cuts_without_records();
        {
            let Some(attached) = self.spaces.get_mut(&space) else {
                return Ok(events);
            };
            for signed in events {
                let waiting: BTreeSet<Locator> = named(&signed, records)
                    .into_iter()
                    .filter(|locator| !attached.uploaded.contains(locator))
                    .collect();
                if waiting.is_empty() && attached.deferred.is_empty() {
                    ready.push(signed);
                } else {
                    uploads.extend(
                        waiting
                            .iter()
                            .filter(|locator| !attached.uploading.contains(*locator))
                            .copied(),
                    );
                    attached.deferred.push((signed, waiting));
                }
            }
        }
        // What is ready goes first: an upload that completes at once sends
        // the units held back behind it, which may be children of these.
        if !uploads.is_empty() && !ready.is_empty() {
            self.send_raw(
                space,
                vec![SyncMessage {
                    space,
                    message: UnitMessage::Events {
                        events: std::mem::take(&mut ready),
                    },
                }],
            )
            .await?;
        }
        for locator in uploads {
            self.upload(space, locator).await?;
        }
        Ok(ready)
    }

    /// Uploads an object: over HTTP on the server binding, in `ObjectChunks`
    /// on an object stream over iroh (transport.md, section 3.15; units.md,
    /// "Sync", objects).
    async fn upload(&mut self, space: EventId, locator: Locator) -> Result<()> {
        // Nothing of a space shown to no peer is stored at one
        // (ext-unhosted-spaces.md, "The client's rule").
        if !self.shows(space).await {
            return Ok(());
        }
        // A reference's object is the source's, which a peer holds for the
        // space: the device registers a hold instead (adapter-blobs.md,
        // "References").
        #[cfg(all(feature = "ext-libraries", feature = "adapter-blobs"))]
        if let Some((source, object_key)) = self.device.reference_of(&space, &locator).await {
            return self
                .hold(holds::HoldAsk {
                    space,
                    source,
                    locator,
                    object_key,
                })
                .await;
        }
        // Read a chunk at a time as it is sent, never whole.
        let Some(source) = self.device.object_upload(&space, &locator).await else {
            return self.no_copy(space, locator).await;
        };
        if self.transport_ended() {
            // The next transport uploads it, under its own token.
            return Ok(());
        }
        // Whether the peer already acknowledged a unit that names it.
        let after = self.device.put_asking(space, self.by, &locator).await;
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        #[cfg(feature = "iroh")]
        let after = if matches!(self.wire, Wire::Iroh(_)) {
            if !after {
                attached.early.insert(locator);
            }
            after && !attached.early.contains(&locator)
        } else {
            after
        };
        attached.uploading.insert(locator);
        attached.asked.insert(locator, after);
        match &mut self.wire {
            #[cfg(feature = "server")]
            Wire::Server(_, http) => {
                let Some(token) = attached.store_token else {
                    attached.uploading.remove(&locator);
                    return Ok(());
                };
                match http
                    .put_object(&token, &space, &locator, source, &self.closing)
                    .await
                {
                    Ok(()) => self.uploaded(space, locator).await,
                    Err(Stopped::Closing) => {
                        if let Some(attached) = self.spaces.get_mut(&space) {
                            attached.uploading.remove(&locator);
                        }
                        Ok(())
                    }
                    Err(Stopped::Gone) => {
                        if let Some(attached) = self.spaces.get_mut(&space) {
                            attached.uploading.remove(&locator);
                        }
                        self.no_copy(space, locator).await
                    }
                    Err(Stopped::Refused(code)) => {
                        if let Some(attached) = self.spaces.get_mut(&space) {
                            attached.uploading.remove(&locator);
                            attached.asked.remove(&locator);
                        }
                        // A transfer of a transport that ended was no
                        // refusal. A peer that refused an object this
                        // device put is not offered it again on this
                        // connection.
                        if !self.transport_ended() {
                            self.device.put_refused(space, self.by, &locator).await;
                            self.status().refused.push((space, code));
                        }
                        Ok(())
                    }
                }
            }
            #[cfg(feature = "server-socket")]
            Wire::Socket(socket, origin) => {
                let Some(token) = attached.store_token else {
                    attached.uploading.remove(&locator);
                    return Ok(());
                };
                let put = socket::put_object(
                    socket.as_ref(),
                    origin,
                    &token,
                    &space,
                    &locator,
                    source,
                    &self.closing,
                )
                .await;
                match put {
                    Ok(()) => self.uploaded(space, locator).await,
                    Err(Stopped::Closing) => {
                        if let Some(attached) = self.spaces.get_mut(&space) {
                            attached.uploading.remove(&locator);
                        }
                        Ok(())
                    }
                    Err(Stopped::Gone) => {
                        if let Some(attached) = self.spaces.get_mut(&space) {
                            attached.uploading.remove(&locator);
                        }
                        self.no_copy(space, locator).await
                    }
                    Err(Stopped::Refused(code)) => {
                        if let Some(attached) = self.spaces.get_mut(&space) {
                            attached.uploading.remove(&locator);
                            attached.asked.remove(&locator);
                        }
                        // A transfer of a transport that ended was no
                        // refusal. A peer that refused an object this
                        // device put is not offered it again on this
                        // connection.
                        if !self.transport_ended() {
                            self.device.put_refused(space, self.by, &locator).await;
                            self.status().refused.push((space, code));
                        }
                        Ok(())
                    }
                }
            }
            #[cfg(feature = "iroh")]
            Wire::Iroh(wire) => {
                let encode = |part: crate::snapshots::ObjectPart| {
                    Sync {
                        scope: Scope::Space(space.0),
                        message: SyncMessage {
                            space,
                            message: UnitMessage::ObjectChunks {
                                locator,
                                header: part.header,
                                index: part.index,
                                chunk: part.chunk,
                            },
                        }
                        .encode(),
                    }
                    .encode()
                };
                // The peer answers `ObjectHave` on the space's sync stream,
                // which must be open.
                wire.ensure_sync(space, &self.incoming).await?;
                if wire.object(space, source, encode).await? {
                    return Ok(());
                }
                if let Some(attached) = self.spaces.get_mut(&space) {
                    attached.uploading.remove(&locator);
                }
                self.no_copy(space, locator).await
            }
        }
    }

    /// An object to upload of which this device holds no copy it can give,
    /// or no longer does part way through.
    async fn no_copy(&mut self, space: EventId, locator: Locator) -> Result<()> {
        // A held file not served while its space has no provider may
        // still be the object's copy: the unit waits for it.
        if self.transport_ended() || self.device.keeps_held(&space, &locator).await {
            return Ok(());
        }
        // An object this device holds no copy of, such as a held one whose
        // file was saved over: its units go without it (units.md, 3.4 What
        // a writer does, item 7), and a device that holds it uploads it
        // when it offers them.
        self.release(space, locator).await
    }

    /// Uploads an object, then answers whether the peer holds it. What an
    /// earlier upload on this connection left is asked again: the peer may
    /// have collected the object since. An upload that does not start, or
    /// that the peer refuses, answers no; one that waits for `ObjectHave`
    /// answers then, or the answer is dropped with the connection.
    async fn upload_answering(
        &mut self,
        space: EventId,
        locator: Locator,
        reply: tokio::sync::oneshot::Sender<bool>,
    ) -> Result<()> {
        let Some(attached) = self.spaces.get_mut(&space) else {
            let _ = reply.send(false);
            return Ok(());
        };
        attached
            .upload_answers
            .entry(locator)
            .or_default()
            .push(reply);
        attached.uploaded.remove(&locator);
        if !attached.uploading.contains(&locator) {
            self.upload(space, locator).await?;
        }
        if let Some(attached) = self.spaces.get_mut(&space)
            && !attached.uploading.contains(&locator)
            && !attached.uploaded.contains(&locator)
        {
            for reply in attached.upload_answers.remove(&locator).unwrap_or_default() {
                let _ = reply.send(false);
            }
        }
        Ok(())
    }

    /// An object is at the peer: send the units that waited for it.
    async fn uploaded(&mut self, space: EventId, locator: Locator) -> Result<()> {
        // A hold that waited for its source's upload may go now.
        #[cfg(feature = "ext-libraries")]
        self.send_holds().await?;
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        attached.uploading.remove(&locator);
        attached.uploaded.insert(locator);
        // An object this device put has another holder now, if the peer
        // was asked after it acknowledged a unit that names the object.
        let after = attached.asked.remove(&locator).unwrap_or(false);
        #[cfg(feature = "iroh")]
        let again = attached.sent_again.remove(&locator) && !after;
        self.device
            .object_at_peer(space, self.by, &locator, after)
            .await?;
        // A skeleton cut naming it may go on an administration connection
        // to this peer now, by whichever of its names that connection
        // reaches it (roster.md, "The record object").
        let names: Vec<Acknowledger> = core::iter::once(self.by)
            .chain(self.also.iter().copied())
            .collect();
        self.device.record_at_peer(space, &names, &locator).await;
        for reply in attached.upload_answers.remove(&locator).unwrap_or_default() {
            let _ = reply.send(true);
        }
        // A peer that sent no chunk of the object when asked holds it
        // again: asked once more, since on a stream the answer to this
        // upload may release nothing.
        #[cfg(feature = "iroh")]
        if again {
            self.ask_for_chunk(space, locator).await?;
        }
        self.release(space, locator).await
    }

    /// Sends the units that waited for an object and wait for nothing else:
    /// once it is at the peer, or once this device finds it holds no copy.
    /// The latter is not taken as at the peer, so a later unit that names
    /// it asks again whether this device holds it. Events go in the order
    /// they were held back: one that waits for nothing more still waits
    /// behind an earlier one that does, since it may be its child.
    async fn release(&mut self, space: EventId, locator: Locator) -> Result<()> {
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        let mut ready = Vec::new();
        let mut still = Vec::new();
        for (signed, mut waiting) in std::mem::take(&mut attached.deferred) {
            waiting.remove(&locator);
            if waiting.is_empty() && still.is_empty() {
                ready.push(signed);
            } else {
                still.push((signed, waiting));
            }
        }
        attached.deferred = still;
        if ready.is_empty() {
            return Ok(());
        }
        self.send_raw(
            space,
            vec![SyncMessage {
                space,
                message: UnitMessage::Events { events: ready },
            }],
        )
        .await
    }

    async fn on_object_have(
        &mut self,
        space: EventId,
        locators: Vec<Locator>,
        counts: Option<Vec<u64>>,
    ) -> Result<()> {
        let counts = counts.unwrap_or_default();
        for (i, locator) in locators.into_iter().enumerate() {
            let Some(held) = counts.get(i).copied() else {
                continue;
            };
            // Whole here, by the header's chunk count.
            let Some((have, Some(total))) = self.device.object_progress(&space, &locator).await
            else {
                continue;
            };
            if have >= total && held >= total {
                self.uploaded(space, locator).await?;
            }
        }
        Ok(())
    }

    /// A chunk the peer sent in answer to an `ObjectWant` of this
    /// connection: checked as it arrives (units.md, "Sync", objects), and
    /// kept if it is still wanted. A chunk that fails is this peer's
    /// fault, and the object is no longer asked of it; what the device
    /// held of the object stays ([`Engine::receive_part`]).
    ///
    /// [`Engine::receive_part`]: crate::device::Engine::receive_part
    async fn on_object_chunk(
        &mut self,
        space: EventId,
        locator: Locator,
        header: Option<Vec<u8>>,
        index: u64,
        chunk: Vec<u8>,
    ) -> Result<()> {
        use crate::objects::Taken;
        let Some(attached) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        if !attached.session.is_fetching(&locator) {
            #[cfg(feature = "iroh")]
            if attached.probing.get(&locator) == Some(&index) {
                return self.chunk_answered(space, locator, index, &chunk).await;
            }
            return Ok(());
        }
        let part = crate::snapshots::ObjectPart {
            locator,
            header,
            index,
            chunk,
        };
        let (taken, wants) = self.device.take_chunk(&mut attached.session, part).await?;
        // The fetch's progress, while chunks of the object are awaited or
        // yet to ask for: the stored bytes held of it.
        let fetching = attached.session.is_fetching(&locator);
        let held = match taken {
            Taken::Kept | Taken::Dropped if fetching => {
                self.device.object_bytes_held(&space, &locator).await
            }
            _ => None,
        };
        {
            let mut status = self.status();
            match held {
                Some(held) => status.fetching.insert(locator, held),
                None => status.fetching.remove(&locator),
            };
        }
        // The next chunks, once every chunk asked for is in.
        self.send_raw(space, wants).await?;
        // Whole now: every chunk kept, or the plaintext with the application.
        if taken == Taken::Whole {
            return self.start_after_snapshot(space).await;
        }
        Ok(())
    }

    /// Sends `StreamWant` for a stream, with each writer's frontier the
    /// device holds, from the latest snapshot.
    async fn want_stream(&mut self, space: EventId, stream: StreamId) -> Result<()> {
        let held = self
            .device
            .read(&space, |replica| {
                replica.log().map(|log| {
                    frasil_units::compaction::covers(
                        log,
                        |id| crate::compaction::stream_of(log, id),
                        &log.heads(),
                        &stream,
                    )
                })
            })
            .await?
            .unwrap_or_default();
        self.send_raw(
            space,
            vec![SyncMessage {
                space,
                message: UnitMessage::StreamWant {
                    stream,
                    held,
                    from_snapshot: true,
                },
            }],
        )
        .await
    }

    /// Fetches the objects the space's units name that the device lacks,
    /// and the chunks the device was asked for: by slices over HTTP on
    /// the server binding, each on a task beside the connection, and by
    /// `ObjectWant` over iroh. The connection goes on meanwhile.
    async fn fetch_missing(&mut self, space: EventId) -> Result<()> {
        if !self.fetches(&space) {
            return Ok(());
        }
        let missing = self.device.missing_objects(&space).await;
        for locator in missing {
            // The next transport fetches the rest, under its own token.
            if self.transport_ended() {
                return Ok(());
            }
            if self.wire.by_slices() {
                #[cfg(any(feature = "server", feature = "server-socket"))]
                self.queue_object(space, locator);
            } else {
                // A state object's header comes first: it must name no
                // more than the adapter loads before the rest is asked
                // for.
                let Some(attached) = self.spaces.get_mut(&space) else {
                    return Ok(());
                };
                let wants = self.device.want_in(&mut attached.session, locator).await;
                self.send_raw(space, wants).await?;
            }
        }
        self.take_requests(space).await?;
        #[cfg(any(feature = "server", feature = "server-socket"))]
        self.pump().await;
        self.start_after_snapshot(space).await
    }

    /// Whether the connection fetches a space's objects now: it holds the
    /// fetch or the catch-up right, and the space is not paused.
    fn fetches(&self, space: &EventId) -> bool {
        !self.paused(space)
            && self.spaces.get(space).is_some_and(|attached| {
                attached.rights.contains(&Right::Fetch) || attached.rights.contains(&Right::CatchUp)
            })
    }

    /// Takes the requests for chunks made of the device for a space
    /// ([`Engine::fetch_chunks`]) that this transport has not taken yet.
    ///
    /// [`Engine::fetch_chunks`]: crate::device::Engine::fetch_chunks
    async fn take_requests(&mut self, space: EventId) -> Result<()> {
        if !self.fetches(&space) || self.transport_ended() {
            return Ok(());
        }
        if !self.wire.by_slices() {
            let Some(attached) = self.spaces.get_mut(&space) else {
                return Ok(());
            };
            let wants = self
                .device
                .want_requests(&mut attached.session, false)
                .await;
            return self.send_raw(space, wants).await;
        }
        // The connection takes the space's requests once it may fetch.
        #[cfg(any(feature = "server", feature = "server-socket"))]
        if let Some(attached) = self.spaces.get_mut(&space)
            && attached.fetch_token.is_some()
        {
            attached.session.taker(self.device.fetches());
        }
        // A request for an object refused on this connection is left: its
        // holder heard why when it made it, unless another connection
        // will try.
        #[cfg(any(feature = "server", feature = "server-socket"))]
        for request in self.device.fetches().of(&space) {
            let served = self.spaces.get(&space).is_some_and(|attached| {
                attached.fetch_token.is_some() && !attached.refused.contains(&request.locator)
            });
            if served && self.requested.insert(request.id) {
                self.fetches.queue.push(request);
            }
        }
        Ok(())
    }

    /// The device's requests for chunks changed: each space takes those
    /// made since, and the fetches that wait start.
    async fn on_requests(&mut self) -> Result<()> {
        let live = self.device.fetches().clone();
        self.requested.retain(|id| live.is_live(*id));
        #[cfg(any(feature = "server", feature = "server-socket"))]
        self.stopped.retain(|id, _| live.is_live(*id));
        let spaces: Vec<EventId> = self.spaces.keys().copied().collect();
        for space in spaces {
            self.take_requests(space).await?;
        }
        #[cfg(any(feature = "server", feature = "server-socket"))]
        self.pump().await;
        Ok(())
    }

    /// A few seconds passed: on a stream, each space gives up the chunks
    /// it awaited too long with no answer and asks for what it has yet
    /// to ask for (units.md, "Sync", objects), and an object none of
    /// whose chunks is awaited any longer is no longer reported.
    async fn on_waited(&mut self) -> Result<()> {
        if self.wire.by_slices() || self.transport_ended() {
            return Ok(());
        }
        let spaces: Vec<EventId> = self.spaces.keys().copied().collect();
        for space in spaces {
            if self.paused(&space) {
                continue;
            }
            let Some(attached) = self.spaces.get_mut(&space) else {
                continue;
            };
            let wants = self
                .device
                .sync_waited(&mut attached.session, crate::fetch::AWAIT_TICK)
                .await;
            self.send_raw(space, wants).await?;
        }
        let spaces = &self.spaces;
        lock(&self.status).fetching.retain(|locator, _| {
            spaces
                .values()
                .any(|attached| attached.session.is_fetching(locator))
        });
        Ok(())
    }

    /// Syncs a space whose start waited for the newcomer's snapshot, once
    /// the device took it.
    async fn start_after_snapshot(&mut self, space: EventId) -> Result<()> {
        let waiting = self
            .spaces
            .get(&space)
            .is_some_and(|attached| !attached.started && !attached.rights.is_empty());
        if waiting {
            self.on_granted(space, Vec::new()).await?;
        }
        Ok(())
    }
}

/// A state's read seed, and its upload seed when the device writes and
/// holds it.
fn credentials(
    replica: &Replica,
    me: &DeviceId,
    state: &RotationSet,
    publishes_claim: bool,
) -> Option<([u8; 32], Option<[u8; 32]>)> {
    let (content, _) = replica.state_key(state)?;
    let read = *read_credential(&content).seed;
    let upload = (publishes_claim || replica.uploads(me))
        .then(|| replica.state_upload(state))
        .flatten()
        .map(|seed| *upload_key(&seed).seed);
    Some((read, upload))
}

/// A merge statement of a merged state, when the device holds its key and
/// every input's upload seed.
fn merge_statement(
    replica: &Replica,
    space: &EventId,
    state: &RotationSet,
) -> Option<MergeStatement> {
    let (content, _) = replica.state_key(state)?;
    let upload = replica.state_upload(state)?;
    let seeds: Vec<[u8; 32]> = state
        .ids()
        .iter()
        .map(|id| {
            replica
                .secrets_of(id)
                .and_then(|s| s.upload.as_ref())
                .map(|w| *upload_key(w).seed)
        })
        .collect::<Option<_>>()?;
    Some(MergeStatement::sign(
        *space,
        state.clone(),
        read_credential(&content).public,
        upload_key(&upload).public,
        &seeds,
    ))
}

/// How a fetch by slices ended.
#[cfg(any(feature = "server", feature = "server-socket"))]
enum SliceFetch {
    /// Every slice taken, or every chunk wanted held already.
    Done,
    /// The peer lacks it, the transfer was cut, or the transport or the
    /// space's sync stopped: what is kept stays, and a later fetch takes
    /// the rest.
    Stopped,
    /// The request was cancelled: the fetch stopped before its next slice.
    Cancelled,
    /// It gave way to a more urgent request: it waits again, and goes on
    /// from what the device holds by then.
    GaveWay,
    /// A chunk failed its check: the peer is asked for no more of the
    /// object on this connection.
    Refused,
    /// A slice did not read as the header gives it: the peer is asked
    /// for no more of the object on this connection.
    Malformed,
    /// The device could not keep a part.
    Failed(Error),
}

/// A fetch by slices that ended.
#[cfg(any(feature = "server", feature = "server-socket"))]
struct Fetched {
    /// The request it served: the device's, or, with number 0, an object
    /// the space's units name.
    request: crate::fetch::Request,
    /// The transport's number for the fetch.
    serial: u64,
    ended: SliceFetch,
    /// Whether it kept a chunk itself.
    kept: bool,
}

/// A fetch by slices that runs.
#[cfg(any(feature = "server", feature = "server-socket"))]
struct Running {
    space: EventId,
    locator: Locator,
    priority: crate::fetch::FetchPriority,
    /// Signalled when a more urgent request waits for its place.
    gives_way: crate::fetch::Cancel,
    /// Signalled when another fetch of the object found the peer's bytes
    /// wrong: the object is no longer asked of this peer.
    refused: crate::fetch::Cancel,
}

/// The slices that the fetches of one transport share, by space, locator
/// and slice index.
#[cfg(any(feature = "server", feature = "server-socket"))]
type SharedSlices = crate::fetch::Slices<(EventId, Locator, u64), Vec<u8>>;

/// The fetches by slices of one transport.
#[cfg(any(feature = "server", feature = "server-socket"))]
#[derive(Default)]
struct SliceFetches {
    /// Those that wait for a task, most urgent first.
    queue: crate::fetch::Queue,
    /// Those that run, each one slice request at a time, by the numbers
    /// the transport gave them.
    running: BTreeMap<u64, Running>,
    /// Counts the fetches started.
    started: u64,
    /// The slices they share.
    slices: Arc<SharedSlices>,
    /// Signalled when the transport ends: each stops before its next
    /// slice.
    stop: crate::fetch::Cancel,
}

/// The slices a fetch is about to take: the next one and the one after,
/// which a fetch of the neighbouring chunks takes too
/// ([`Slices`](crate::fetch::Slices)).
#[cfg(any(feature = "server", feature = "server-socket"))]
struct Claims {
    slices: Arc<SharedSlices>,
    space: EventId,
    locator: Locator,
    claimed: BTreeSet<u64>,
}

#[cfg(any(feature = "server", feature = "server-socket"))]
impl Claims {
    fn new(slices: Arc<SharedSlices>, space: EventId, locator: Locator) -> Self {
        Self {
            slices,
            space,
            locator,
            claimed: BTreeSet::new(),
        }
    }

    /// Claims `slice` and the one after, and releases every other.
    fn window(&mut self, slice: u64) {
        let wanted = [slice, slice.saturating_add(1)];
        for index in wanted {
            if self.claimed.insert(index) {
                self.slices.claim((self.space, self.locator, index));
            }
        }
        let taken: Vec<u64> = self
            .claimed
            .iter()
            .copied()
            .filter(|index| !wanted.contains(index))
            .collect();
        for index in taken {
            self.claimed.remove(&index);
            self.slices.release(&(self.space, self.locator, index));
        }
    }
}

#[cfg(any(feature = "server", feature = "server-socket"))]
impl Drop for Claims {
    fn drop(&mut self) {
        for index in &self.claimed {
            self.slices.release(&(self.space, self.locator, *index));
        }
    }
}

/// Why a slice did not arrive.
#[cfg(any(feature = "server", feature = "server-socket"))]
enum NoSlice {
    /// The peer lacks the object.
    Lacking,
    /// The request failed: what it said.
    Failed(#[allow(dead_code)] String),
}

/// The HTTP chunk routes of a transport (transport.md, "Objects over
/// HTTP"), for a fetch that runs beside the connection.
#[cfg(any(feature = "server", feature = "server-socket"))]
#[derive(Clone)]
enum SliceRoutes {
    #[cfg(feature = "server")]
    Server(server::Http),
    #[cfg(feature = "server-socket")]
    Socket(Arc<dyn socket::ServerSocket>, String),
}

#[cfg(any(feature = "server", feature = "server-socket"))]
impl SliceRoutes {
    /// One slice of an object's stored bytes from the peer. `abort` is
    /// signalled when the answer is no longer wanted.
    async fn get(
        &self,
        token: &[u8; 32],
        space: &EventId,
        locator: &Locator,
        index: u64,
        abort: &crate::fetch::Cancel,
    ) -> std::result::Result<Vec<u8>, NoSlice> {
        let slice = match self {
            // Dropping the request ends its transfer.
            #[cfg(feature = "server")]
            Self::Server(http) => http.get_slice(token, space, locator, index).await,
            #[cfg(feature = "server-socket")]
            Self::Socket(socket, origin) => {
                socket::get_slice(socket.as_ref(), origin, token, space, locator, index, abort)
                    .await
            }
        };
        #[cfg(not(feature = "server-socket"))]
        let _ = abort;
        match slice {
            Ok(Some(slice)) => Ok(slice),
            Ok(None) => Err(NoSlice::Lacking),
            Err(why) => Err(NoSlice::Failed(why)),
        }
    }
}

/// One fetch of chunks of an object by slices of its stored bytes, on a
/// task beside the connection: one slice at a time, from the slice of
/// the first chunk the device lacks, leaving out the chunks it holds.
/// Each sealed chunk is cut out once its slices arrived, checked and
/// kept as a part on a stream is ([`Engine::receive_part`]): partial
/// objects stay in the store, and the object, once whole, is checked
/// against its locator's digest (units.md, "Reading an object", step 0).
/// The fetch holds the slice being read and the bytes of one chunk.
///
/// [`Engine::receive_part`]: crate::device::Engine::receive_part
#[cfg(any(feature = "server", feature = "server-socket"))]
struct SliceTask {
    device: Engine,
    routes: SliceRoutes,
    token: [u8; 32],
    request: crate::fetch::Request,
    /// The header the device held when the fetch was planned, and the
    /// first chunk it lacked.
    header: Option<Vec<u8>>,
    first: u64,
    slices: Arc<SharedSlices>,
    claims: Claims,
    /// Signalled when the transport ends.
    stop: crate::fetch::Cancel,
    /// Signalled when a more urgent request waits for this fetch's place.
    gives_way: crate::fetch::Cancel,
    /// Signalled when another fetch of the object found the peer's bytes
    /// wrong.
    refused: crate::fetch::Cancel,
    /// Set once the transport's readers end.
    ended: Arc<AtomicBool>,
    /// Set once the connection is to close.
    closing: Arc<AtomicBool>,
    status: Arc<Mutex<PeerStatus>>,
    /// Whether this fetch kept a chunk: its own progress, whatever other
    /// fetches of the object kept meanwhile.
    kept: bool,
    /// The connection's place among those that take the space's
    /// requests: each chunk the fetch takes is its progress.
    taker: Option<Arc<crate::fetch::Taker>>,
}

#[cfg(any(feature = "server", feature = "server-socket"))]
impl SliceTask {
    /// Whether the header the peer serves, in slice 0 of the object's
    /// stored bytes, is another one than the device holds, in its store
    /// or in the windows of readers that store nothing. `false` when the
    /// device holds none, or the slice cannot be had: the peer is then
    /// asked no further on this connection, and what is held stays.
    async fn peer_header_differs(&self, space: &EventId, locator: &Locator) -> bool {
        let held = self
            .device
            .read(space, |replica| {
                replica.object_header(locator).map(<[u8]>::to_vec)
            })
            .await
            .ok()
            .flatten()
            .or_else(|| {
                self.device
                    .readers()
                    .header(&(*space, crate::replica::object_id(locator)))
            });
        let Some(held) = held else {
            return false;
        };
        let abort = crate::fetch::Cancel::new();
        let Ok(slice) = self
            .routes
            .get(&self.token, space, locator, 0, &abort)
            .await
        else {
            return false;
        };
        let served = slice
            .get(..4)
            .and_then(|length| length.try_into().ok())
            .map(u32::from_be_bytes)
            .and_then(|length| usize::try_from(length).ok())
            .and_then(|length| slice.get(4..4usize.saturating_add(length)));
        served != Some(held.as_slice())
    }

    async fn run(&mut self) -> SliceFetch {
        use crate::objects::{Received, SliceReader};
        let (space, locator) = (self.request.space, self.request.locator);
        let end = self.request.chunks.end;
        // Whether the peer's bytes are read under the header the peer
        // itself serves in slice 0, and not under one the device held.
        let mut own = self.header.is_none();
        let mut reader = SliceReader::start(locator, self.header.take(), self.first..end);
        'slices: loop {
            if self.request.cancel.is_cancelled() {
                return SliceFetch::Cancelled;
            }
            if self.gives_way.is_cancelled() {
                return SliceFetch::GaveWay;
            }
            if self.stop.is_cancelled()
                || self.refused.is_cancelled()
                || self.ended.load(Ordering::Acquire)
                || self.closing.load(Ordering::Acquire)
                || self.device.links().is_paused(&space)
            {
                return SliceFetch::Stopped;
            }
            // Chunks that arrived meanwhile, in another fetch or from
            // another party, are left out.
            if let Some(next) = reader.next_chunk() {
                match self
                    .device
                    .chunks_to_fetch(&space, &locator, next..end)
                    .await
                {
                    Some((_, lacked)) => reader.seek(lacked),
                    None => return SliceFetch::Done,
                }
            }
            let Some(index) = reader.next_slice() else {
                return SliceFetch::Done;
            };
            self.claims.window(index);
            let abort = crate::fetch::Cancel::new();
            let key = (space, locator, index);
            let slice = tokio::select! {
                slice = self.slices.get(
                    &key,
                    self.routes.get(&self.token, &space, &locator, index, &abort),
                ) => slice,
                () = self.request.cancel.cancelled() => {
                    abort.cancel();
                    return SliceFetch::Cancelled;
                }
                () = self.stop.cancelled() => {
                    abort.cancel();
                    return SliceFetch::Stopped;
                }
                () = self.refused.cancelled() => {
                    abort.cancel();
                    return SliceFetch::Stopped;
                }
                // What a reader waits for goes first: the slice under way
                // is given up, and asked for again later.
                () = self.gives_way.cancelled() => {
                    abort.cancel();
                    return SliceFetch::GaveWay;
                }
            };
            let slice = match slice {
                Ok(slice) => slice,
                // The peer does not hold the object: tried again later, as
                // any fetch that stopped. Where this fetch kept nothing of
                // it, the connection counts the peer as lacking it until it
                // serves a chunk of it.
                Err(NoSlice::Lacking) => {
                    if !self.kept
                        && let Some(taker) = &self.taker
                    {
                        taker.lacks(&locator);
                    }
                    return SliceFetch::Stopped;
                }
                Err(NoSlice::Failed(_)) => return SliceFetch::Stopped,
            };
            let Ok(parts) = reader.take(&slice) else {
                drop(slice);
                // A slice that does not read under the header the device
                // held, from a peer that serves another header: the
                // peer's bytes are judged under its own. One that does
                // not read under its own header is the peer's fault, and
                // what the device holds stays.
                if !own && self.peer_header_differs(&space, &locator).await {
                    own = true;
                    reader = SliceReader::start(locator, None, self.first..end);
                    continue;
                }
                return SliceFetch::Malformed;
            };
            drop(slice);
            // The chunks asked for lie past the object's end by the
            // header the peer serves: a reader that asked by the size its
            // entry shows hears of the header, and asks for a chunk the
            // object has.
            if let Some(header) = reader.beyond() {
                let key = (space, crate::replica::object_id(&locator));
                self.device.readers().hint(&key, header);
            }
            for part in parts {
                // Cancelled while the slice was on its way: none of its
                // parts is stored for this request.
                if self.request.cancel.is_cancelled() {
                    return SliceFetch::Cancelled;
                }
                // Looked at again where the part is admitted to the
                // store: the request may end between here and there, and
                // a read that began since must not get its part.
                let cancel = &self.request.cancel;
                let taker = &self.taker;
                let asked = crate::objects::Asked {
                    wanted: &|| !cancel.is_cancelled(),
                    stores: self.request.stores,
                    taken: &|| {
                        if let Some(taker) = taker {
                            taker.progressed(&locator);
                        }
                    },
                };
                match self.device.receive_part(space, part, asked).await {
                    Ok(Received::Kept) => self.kept = true,
                    Ok(Received::Whole) => return SliceFetch::Done,
                    Ok(Received::Refused) => return SliceFetch::Refused,
                    // The chunk does not check, and that is the peer's
                    // fault: it is asked for no more of the object, and
                    // what the device holds stays. A peer whose own
                    // header is another one than the device held, under
                    // which its bytes were cut, is first judged under its
                    // own: its chunks then come with that header, and
                    // the device judges them as any part under another
                    // header ([`Engine::receive_part`]).
                    //
                    // [`Engine::receive_part`]: crate::device::Engine::receive_part
                    Ok(Received::BadChunk) => {
                        if !own && self.peer_header_differs(&space, &locator).await {
                            own = true;
                            reader = SliceReader::start(locator, None, self.first..end);
                            continue 'slices;
                        }
                        return SliceFetch::Refused;
                    }
                    // What the device held of the object went meanwhile,
                    // or the receive of it through a provider does not
                    // take this chunk: a later fetch starts from where
                    // the device stands then.
                    Ok(Received::Headerless | Received::Left) => return SliceFetch::Stopped,
                    // Nothing says whether the chunk or what the device
                    // holds is not the object's: the peer is not given
                    // up, and a later fetch asks again. A peer whose own
                    // header is another one than the device held is
                    // judged under its own first, as above.
                    Ok(Received::Undecided) => {
                        if !own && self.peer_header_differs(&space, &locator).await {
                            own = true;
                            reader = SliceReader::start(locator, None, self.first..end);
                            continue 'slices;
                        }
                        return SliceFetch::Stopped;
                    }
                    // Nobody waits for the chunk any more: another
                    // connection brought it first. No failure of this
                    // fetch, which goes on with what is still lacking and
                    // is not tried again after a wait.
                    Ok(Received::Unwanted) => {}
                    Err(error) => return SliceFetch::Failed(error),
                }
            }
            // The fetch's progress: the stored bytes held of the object.
            if let Some(held) = self.device.object_bytes_held(&space, &locator).await {
                lock(&self.status).fetching.insert(locator, held);
            }
        }
    }
}

#[cfg(any(feature = "server", feature = "server-socket"))]
impl Driver {
    /// Queues a fetch of an object the space's units name, whole, behind
    /// what readers wait for, unless it waits or runs already.
    fn queue_object(&mut self, space: EventId, locator: Locator) {
        let Some(attached) = self.spaces.get_mut(&space) else {
            return;
        };
        if attached.fetch_token.is_none()
            || attached.refused.contains(&locator)
            || !attached.fetching.insert(locator)
        {
            return;
        }
        self.fetches
            .queue
            .push(crate::fetch::Request::of_units(space, locator));
    }

    /// Starts the fetches that wait, most urgent first, each on a task of
    /// its own, while fewer than [`SLICES_AT_ONCE`] run: the connection
    /// goes on reading messages, and hears of each as it ends. When as
    /// many run as may, and a request waits that is more urgent than one
    /// of them, the least urgent gives way.
    ///
    /// [`SLICES_AT_ONCE`]: crate::fetch::SLICES_AT_ONCE
    async fn pump(&mut self) {
        loop {
            if self.fetches.running.len() >= crate::fetch::SLICES_AT_ONCE {
                self.give_way();
                return;
            }
            let Some(request) = self.fetches.queue.pop() else {
                return;
            };
            let (space, locator) = (request.space, request.locator);
            let token = self
                .spaces
                .get(&space)
                .filter(|attached| !attached.refused.contains(&locator))
                .and_then(|attached| attached.fetch_token);
            let routes = self.wire.slice_routes();
            let (Some(token), Some(routes)) = (token, routes) else {
                self.unserved(&request);
                continue;
            };
            if self.transport_ended() || self.paused(&space) {
                self.unserved(&request);
                continue;
            }
            // Where it starts, as the device stands now.
            let Some((header, first)) = self
                .device
                .chunks_to_fetch(&space, &locator, request.chunks.clone())
                .await
            else {
                // Nothing of it is lacking.
                if let Some(attached) = self.spaces.get_mut(&space)
                    && request.id == 0
                {
                    attached.fetching.remove(&locator);
                }
                continue;
            };
            // What the device holds of it already is the fetch's progress
            // from its start.
            if let Some(held) = self.device.object_bytes_held(&space, &locator).await {
                self.status().fetching.insert(locator, held);
            }
            // Its first slices are claimed before it runs, so that a fetch
            // of the neighbouring chunks started beside it shares them.
            let mut claims = Claims::new(self.fetches.slices.clone(), space, locator);
            claims.window(if header.is_some() { first } else { 0 });
            let gives_way = crate::fetch::Cancel::new();
            let refused = crate::fetch::Cancel::new();
            self.fetches.started += 1;
            let serial = self.fetches.started;
            self.fetches.running.insert(
                serial,
                Running {
                    space,
                    locator,
                    priority: request.priority,
                    gives_way: gives_way.clone(),
                    refused: refused.clone(),
                },
            );
            let mut task = SliceTask {
                device: self.device.clone(),
                routes,
                token,
                request,
                header,
                first,
                slices: self.fetches.slices.clone(),
                claims,
                stop: self.fetches.stop.clone(),
                gives_way,
                refused,
                ended: self.ended.clone(),
                closing: self.closing.clone(),
                status: self.status.clone(),
                kept: false,
                taker: self
                    .spaces
                    .get(&space)
                    .and_then(|attached| attached.session.taker_if_any()),
            };
            let incoming = self.incoming.clone();
            self.runtime.spawn(async move {
                let ended = task.run().await;
                let _ = incoming.send(Incoming::Fetched(Fetched {
                    request: task.request,
                    serial,
                    ended,
                    kept: task.kept,
                }));
            });
        }
    }

    /// Makes room for a request that waits and is more urgent than a
    /// fetch that runs: the least urgent of those, and the last started
    /// among them, stops and waits again. One at a time: the next gives
    /// way once this one is heard of.
    fn give_way(&mut self) {
        let Some(waiting) = self.fetches.queue.most_urgent() else {
            return;
        };
        let running = &self.fetches.running;
        if running.values().any(|fetch| fetch.gives_way.is_cancelled()) {
            return;
        }
        if let Some(least) = running.values().max_by_key(|fetch| fetch.priority)
            && least.priority > waiting
        {
            least.gives_way.cancel();
        }
    }

    /// A fetch that did not run: an object the space's units name is
    /// queued again when the space next fetches, and so is a request of
    /// the device.
    fn unserved(&mut self, request: &crate::fetch::Request) {
        if request.id == 0 {
            if let Some(attached) = self.spaces.get_mut(&request.space) {
                attached.fetching.remove(&request.locator);
            }
        } else {
            self.requested.remove(&request.id);
        }
    }

    /// A fetch ended: the next one that waits starts. One that gave way
    /// waits again at once. A request of the device whose fetch stopped,
    /// because its transfer was cut or the peer lacks the object for
    /// now, is tried again after a wait ([`again_after`]). One whose
    /// slices the peer sent wrong is given up for good: the object is not
    /// asked of this peer again on this connection, the other fetches of
    /// it that run stop, and whoever asked for its chunks, or asks later,
    /// hears why once no other connection of the space will try.
    ///
    /// [`again_after`]: crate::fetch::again_after
    async fn on_fetched(&mut self, fetched: Fetched) -> Result<()> {
        let Fetched {
            request,
            serial,
            ended,
            kept,
        } = fetched;
        self.fetches.running.remove(&serial);
        let (space, locator, id) = (request.space, request.locator, request.id);
        // The object's progress stays while another fetch of it runs.
        let fetching = |fetches: &SliceFetches| {
            fetches
                .running
                .values()
                .any(|fetch| fetch.space == space && fetch.locator == locator)
        };
        if !fetching(&self.fetches) {
            self.status().fetching.remove(&locator);
        }
        if matches!(ended, SliceFetch::GaveWay) {
            // It waits again, behind the request it gave way to.
            self.fetches.queue.push(request);
            self.pump().await;
            return Ok(());
        }
        let given_up = match ended {
            SliceFetch::Refused => Some(crate::fetch::FetchEnd::Refused),
            SliceFetch::Malformed => Some(crate::fetch::FetchEnd::Malformed),
            _ => None,
        };
        if let Some(attached) = self.spaces.get_mut(&space) {
            if id == 0 {
                attached.fetching.remove(&locator);
            }
            // Not asked of this peer again on this connection: who asked
            // for its chunks hears why, now and from then on, unless
            // another connection of the space will try.
            if let Some(end) = given_up {
                attached.refused.insert(locator);
                attached
                    .session
                    .taker(self.device.fetches())
                    .give_up(&locator, end);
            }
        }
        if given_up.is_some() {
            for fetch in self.fetches.running.values() {
                if fetch.space == space && fetch.locator == locator {
                    fetch.refused.cancel();
                }
            }
        }
        if id != 0 && matches!(ended, SliceFetch::Stopped) {
            let served = self
                .spaces
                .get(&space)
                .is_some_and(|attached| !attached.refused.contains(&locator));
            if served && !request.cancel.is_cancelled() {
                self.again(request, kept);
            } else {
                self.requested.remove(&id);
            }
        } else if id != 0 {
            self.stopped.remove(&id);
        }
        self.pump().await;
        match ended {
            SliceFetch::Failed(error) => Err(error),
            _ => self.start_after_snapshot(space).await,
        }
    }

    /// Tries a request whose fetch stopped again, after a wait that grows
    /// while its fetches keep nothing: `kept` says whether this one kept
    /// a chunk itself, which starts the wait over, whatever another fetch
    /// or connection kept of the object meanwhile. The request stays
    /// taken meanwhile, so that it is queued once.
    fn again(&mut self, request: crate::fetch::Request, kept: bool) {
        let stopped = self.stopped.entry(request.id).or_default();
        if kept {
            *stopped = 0;
        }
        let wait = self.runtime.sleep(crate::fetch::again_after(*stopped));
        *stopped = stopped.saturating_add(1);
        let incoming = self.incoming.clone();
        self.runtime.spawn(async move {
            wait.await;
            let _ = incoming.send(Incoming::Again(request));
        });
    }

    /// The wait of a request whose fetch stopped is over: it is queued
    /// again, unless it was cancelled meanwhile.
    async fn on_again(&mut self, request: crate::fetch::Request) {
        if request.cancel.is_cancelled() || !self.requested.contains(&request.id) {
            self.requested.remove(&request.id);
            return;
        }
        self.fetches.queue.push(request);
        self.pump().await;
    }
}

#[cfg(feature = "ext-libraries")]
impl Driver {
    /// Attaches a space to a library with the ticket the device holds for
    /// it: a space the peer does not host yet is created (or imported)
    /// with it; one it hosts is moved.
    async fn library(&mut self, space: EventId) -> Result<()> {
        if !self.shows(space).await {
            return Ok(());
        }
        let Some(attached) = self.spaces.get_mut(&space) else {
            return self.attach(space).await;
        };
        if attached.rights.is_empty() {
            attached.creating = false;
            return self.create(space).await;
        }
        self.send_library_attach(space).await.map(|_| ())
    }

    /// Sends `LibraryAttach` with the device's ticket for the space, to a
    /// peer that lists service 5; whether it was sent.
    async fn send_library_attach(&mut self, space: EventId) -> Result<bool> {
        use frasil_transport::codes::Service;
        if !self.side.peer_hello.services().contains(&Service::Library) {
            return Ok(false);
        }
        let creating = self
            .spaces
            .get(&space)
            .is_some_and(|attached| attached.creating);
        let Some((purpose, signed)) = library::take(self.device.device_id(), space, creating)
        else {
            return Ok(false);
        };
        // Behind presents refused for now, it waits its turn as they do
        // (transport.md, "A present refused for now").
        if self.presents.holds(&space) {
            let request = Request::Library {
                space,
                purpose,
                signed,
            };
            self.hold_request(space, request).await?;
            return Ok(true);
        }
        let request = self.request(Request::Library {
            space,
            purpose,
            signed: signed.clone(),
        });
        let message = frasil_libraries::LibraryAttach {
            request,
            space: space.0,
            purpose,
            signed,
        }
        .encode();
        self.wire.control(&message).await?;
        Ok(true)
    }

    /// The peer accepted a `LibraryAttach`: a create or an import stores
    /// the genesis now; a move lets the space store again.
    async fn library_accepted(
        &mut self,
        space: EventId,
        purpose: frasil_libraries::Purpose,
    ) -> Result<()> {
        library::answer(self.device.device_id(), space, Ok(()));
        if purpose == frasil_libraries::Purpose::Move {
            if let Some(attached) = self.spaces.get_mut(&space) {
                attached.tried.clear();
                attached.offered_outbox = false;
            }
            return self.on_granted(space, Vec::new()).await;
        }
        self.library_creating.insert(space);
        self.send_genesis(space).await
    }
}

/// The library tickets a device holds (ext-libraries.md): its default
/// ticket for the next space it creates at a peer, and each space's own,
/// until a connection sends it. The tickets are opaque but for their
/// purpose, which `LibraryAttach` repeats.
#[cfg(feature = "ext-libraries")]
pub(crate) mod library {
    use frasil_crypto::device::DeviceId;
    use frasil_events::EventId;
    use frasil_libraries::{Purpose, SignedTicket};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Mutex, PoisonError};
    use tokio::sync::oneshot;

    /// A peer's answer to a `LibraryAttach`: accepted, or the code of its
    /// refusal.
    pub(crate) type Answer = std::result::Result<(), String>;

    #[derive(Default)]
    struct Book {
        default: Option<Vec<u8>>,
        spaces: BTreeMap<EventId, Vec<u8>>,
        handed_back: BTreeSet<EventId>,
        waiters: BTreeMap<EventId, Vec<oneshot::Sender<Answer>>>,
    }

    /// Each device's tickets, by its device ID.
    static BOOKS: Mutex<BTreeMap<DeviceId, Book>> = Mutex::new(BTreeMap::new());

    fn with<T>(device: DeviceId, f: impl FnOnce(&mut Book) -> T) -> T {
        let mut books = BOOKS.lock().unwrap_or_else(PoisonError::into_inner);
        f(books.entry(device).or_default())
    }

    /// A signed ticket's purpose; `None` for bytes that are no ticket.
    pub(crate) fn purpose_of(signed: &[u8]) -> Option<Purpose> {
        SignedTicket::decode(signed)
            .ok()
            .map(|signed| signed.ticket.purpose)
    }

    /// Keeps the device's default ticket, for the next space it creates at
    /// a peer that holds none of its own.
    pub(crate) fn set_default(device: DeviceId, signed: Vec<u8>) {
        with(device, |book| book.default = Some(signed));
    }

    /// Keeps a space's ticket; the receiver hears the first peer's answer.
    pub(crate) fn hold(
        device: DeviceId,
        space: EventId,
        signed: Vec<u8>,
    ) -> oneshot::Receiver<Answer> {
        let (reply, answer) = oneshot::channel();
        with(device, |book| {
            book.spaces.insert(space, signed);
            book.handed_back.remove(&space);
            book.waiters.entry(space).or_default().push(reply);
        });
        answer
    }

    /// Takes the ticket to send for a space: its own, or, for a create,
    /// the device's default create ticket.
    pub(crate) fn take(
        device: DeviceId,
        space: EventId,
        creating: bool,
    ) -> Option<(Purpose, Vec<u8>)> {
        with(device, |book| {
            if let Some(signed) = book.spaces.remove(&space) {
                book.handed_back.remove(&space);
                return purpose_of(&signed).map(|purpose| (purpose, signed));
            }
            if !creating {
                return None;
            }
            let signed = book.default.take()?;
            if purpose_of(&signed) == Some(Purpose::Create) {
                Some((Purpose::Create, signed))
            } else {
                book.default = Some(signed);
                None
            }
        })
    }

    /// Keeps again a space's ticket whose `LibraryAttach` got no answer,
    /// unless the device holds a newer one; its waiters wait on.
    pub(crate) fn restore(device: DeviceId, space: EventId, signed: Vec<u8>) {
        with(device, |book| {
            book.spaces.entry(space).or_insert(signed);
        });
    }

    /// Keeps again a space's ticket whose connection closed before the
    /// peer answered its `LibraryAttach`, as [`restore`] does, and marks
    /// it handed back: another connection is to send it.
    pub(crate) fn hand_back(device: DeviceId, space: EventId, signed: Vec<u8>) {
        with(device, |book| {
            book.spaces.entry(space).or_insert(signed);
            book.handed_back.insert(space);
        });
    }

    /// Marks handed back a space's ticket that the device keeps, as
    /// [`hand_back`] does: kept for a connection's next transport, which
    /// will not come.
    pub(crate) fn hand_back_kept(device: DeviceId, space: EventId) {
        with(device, |book| {
            if book.spaces.contains_key(&space) {
                book.handed_back.insert(space);
            }
        });
    }

    /// Whether a closed connection handed the space's ticket back, and no
    /// connection has taken it since.
    pub(crate) fn handed_back(device: DeviceId, space: EventId) -> bool {
        with(device, |book| book.handed_back.contains(&space))
    }

    /// Hands a peer's answer to whoever waits on the space's ticket.
    pub(crate) fn answer(device: DeviceId, space: EventId, answer: Answer) {
        let waiters = with(device, |book| {
            book.waiters.remove(&space).unwrap_or_default()
        });
        for waiter in waiters {
            let _ = waiter.send(answer.clone());
        }
    }
}

#[cfg(feature = "server")]
mod server {
    //! The server binding's WebSocket (transport.md, section 3.15).

    use super::{
        AtomicBool, Heard, Incoming, Ordering, PROBE_WAIT, SILENCE_PROBE, Stopped, coded_close,
        connect_url, read, sort,
    };
    use crate::error::{Error, Result};
    use crate::object_upload::{ObjectUpload, UploadSlices, held_of};
    use frasil_adapter::Locator;
    use frasil_events::EventId;
    use futures_util::{SinkExt, StreamExt};
    use std::sync::Arc;
    use tokio::sync::mpsc;
    use tokio_tungstenite::tungstenite::Message as WsMessage;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::HeaderValue;
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;

    /// The subprotocol of the connect route.
    const SUBPROTOCOL: &str = "frasil.p1";

    /// The socket's writing half.
    type Writer = std::pin::Pin<
        Box<
            dyn futures_util::Sink<WsMessage, Error = tokio_tungstenite::tungstenite::Error>
                + Send
                + std::marker::Sync,
        >,
    >;

    /// How long a connection this device closes may take to send its
    /// `Close`, and then to read the peer's.
    const CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

    /// The stream under a WebSocket, which tells [`Heard`] of every read
    /// that brought bytes and every write that took some.
    pub(super) struct Listening<S> {
        stream: S,
        heard: Heard,
    }

    impl<S> Listening<S> {
        /// `stream`, open from now on.
        pub(super) fn new(stream: S) -> Self {
            Self {
                stream,
                heard: Heard::new(),
            }
        }

        pub(super) fn heard(&self) -> Heard {
            self.heard.clone()
        }
    }

    impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Listening<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let before = buffer.filled().len();
            let read = std::pin::Pin::new(&mut self.stream).poll_read(context, buffer);
            if buffer.filled().len() > before {
                self.heard.record();
            }
            read
        }
    }

    impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Listening<S> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let written = std::pin::Pin::new(&mut self.stream).poll_write(context, bytes);
            if matches!(written, std::task::Poll::Ready(Ok(taken)) if taken > 0) {
                self.heard.wrote();
            }
            written
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.stream).poll_flush(context)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.stream).poll_shutdown(context)
        }
    }

    /// Ends once a write has waited for [`SILENCE_PROBE`] and
    /// [`PROBE_WAIT`] together in which the transport took no byte of it
    /// and none arrived: a path that carries nothing either way, where no
    /// Ping can go out behind the write. Only time watched awake counts,
    /// a second at a time, so a suspend ends no write by itself.
    async fn stalled(heard: Heard) {
        const STEP: u64 = 1_000;
        let limit = (SILENCE_PROBE + PROBE_WAIT).as_millis();
        let mut still = 0;
        let mut moved = heard.moved();
        let mut before = heard.now();
        while still < limit {
            tokio::time::sleep(std::time::Duration::from_millis(STEP)).await;
            let now = heard.now();
            let latest = heard.moved();
            if latest == moved {
                still += u128::from(now.saturating_sub(before).min(2 * STEP));
            } else {
                moved = latest;
                still = 0;
            }
            before = now;
        }
    }

    /// Why a write that [`stalled`] failed.
    const STALLED: &str =
        "a write waited a minute while nothing was taken of it and nothing arrived";

    /// Closes the WebSocket when dropped, as a connection whose future is
    /// dropped part way does.
    pub(super) struct Sink {
        /// The socket's writing half, and the task that reads the other;
        /// none once closed.
        open: Option<(Writer, tokio::task::JoinHandle<()>)>,
        /// When the socket last moved bytes, either way.
        heard: Heard,
    }

    impl Sink {
        pub(super) async fn send(&mut self, message: &[u8]) -> Result<()> {
            self.write(WsMessage::Binary(message.to_vec().into())).await
        }

        /// Sends a WebSocket Ping, which the peer answers with a Pong
        /// (transport.md, 3.15, "Keep-alive and silent loss").
        pub(super) async fn ping(&mut self) -> Result<()> {
            self.write(WsMessage::Ping(Vec::new().into())).await
        }

        /// Writes `message`. The write fails, as on a transport that
        /// ended, once it has [`stalled`]: a path that died under a write
        /// larger than the socket's buffer would otherwise hold the
        /// connection until the operating system gave up.
        async fn write(&mut self, message: WsMessage) -> Result<()> {
            let Some((sink, _)) = &mut self.open else {
                return Err(Error::Connection("closed by the device".into()));
            };
            tokio::select! {
                biased;
                sent = sink.send(message) => {
                    sent.map_err(|error| Error::Connection(error.to_string()))
                }
                () = stalled(self.heard.clone()) => Err(Error::Connection(STALLED.into())),
            }
        }

        /// When the socket last received anything.
        pub(super) fn heard(&self) -> Heard {
            self.heard.clone()
        }

        /// Closes the WebSocket with `done` (transport.md, 3.10: a device
        /// closes an administration connection when done). The reader holds
        /// the socket's other half and answers the peer's keep-alives, so
        /// the socket stays open, and counts at the peer, until the reader
        /// ends: it ends with the peer's `Close`, or is stopped.
        pub(super) fn close(&mut self) {
            let Some((mut sink, mut reader)) = self.open.take() else {
                return;
            };
            let Ok(runtime) = tokio::runtime::Handle::try_current() else {
                reader.abort();
                return;
            };
            runtime.spawn(async move {
                let frame = CloseFrame {
                    code: frasil_transport::Code::Done.websocket().into(),
                    reason: "".into(),
                };
                let sent = sink.send(WsMessage::Close(Some(frame)));
                if matches!(tokio::time::timeout(CLOSE_WAIT, sent).await, Ok(Ok(()))) {
                    let _ = tokio::time::timeout(CLOSE_WAIT, &mut reader).await;
                }
                reader.abort();
            });
        }
    }

    impl Drop for Sink {
        fn drop(&mut self) {
            self.close();
        }
    }

    /// The server binding's HTTP routes for object chunks.
    #[derive(Clone)]
    pub(super) struct Http {
        client: reqwest::Client,
        origin: String,
    }

    /// The size of one slice of a stored object on the chunk routes.
    const SLICE: usize = frasil_transport::frame::OBJECT_CHUNK_BYTES;

    impl Http {
        fn url(&self, space: &EventId, locator: &Locator, index: usize) -> String {
            format!(
                "{}{}",
                self.origin,
                frasil_transport::peer::chunk_path(&space.0, locator, index as u64)
            )
        }

        /// Uploads an object's stored bytes, slice by slice as its chunks
        /// are read; each is stored durably when the peer answers 201, or
        /// held already at 200.
        pub(super) async fn put_object(
            &self,
            token: &[u8; 32],
            space: &EventId,
            locator: &Locator,
            upload: ObjectUpload,
            closing: &AtomicBool,
        ) -> std::result::Result<(), Stopped> {
            let authorization = frasil_transport::peer::transfer_authorization(token);
            let mut slices = UploadSlices::new(upload, SLICE).map_err(|_| Stopped::Gone)?;
            while let Some((index, slice)) = slices.next().await.map_err(|_| Stopped::Gone)? {
                if closing.load(Ordering::Acquire) {
                    return Err(Stopped::Closing);
                }
                let index =
                    usize::try_from(index).map_err(|error| Stopped::Refused(error.to_string()))?;
                let response = self
                    .client
                    .put(self.url(space, locator, index))
                    .header("Authorization", &authorization)
                    .header("Content-Type", "application/octet-stream")
                    .body(slice)
                    .send()
                    .await
                    .map_err(|error| Stopped::Refused(error.to_string()))?;
                let status = response.status().as_u16();
                if status != 200 && status != 201 {
                    return Err(Stopped::Refused(format!("object upload: {status}")));
                }
                // The peer may hold more than this slice already, as when
                // an upload is resumed after a reopen: it goes on from
                // there.
                if let Some(held) = response.bytes().await.ok().and_then(|body| held_of(&body)) {
                    slices.resume(held);
                }
            }
            Ok(())
        }

        /// Fetches one slice of an object's stored bytes. `None` when the
        /// peer lacks it.
        pub(super) async fn get_slice(
            &self,
            token: &[u8; 32],
            space: &EventId,
            locator: &Locator,
            index: u64,
        ) -> std::result::Result<Option<Vec<u8>>, String> {
            let authorization = frasil_transport::peer::transfer_authorization(token);
            let index = usize::try_from(index).map_err(|error| error.to_string())?;
            let response = self
                .client
                .get(self.url(space, locator, index))
                .header("Authorization", &authorization)
                .send()
                .await
                .map_err(|error| error.to_string())?;
            match response.status().as_u16() {
                200 => {}
                404 => return Ok(None),
                status => return Err(format!("object fetch: {status}")),
            }
            let body = response.bytes().await.map_err(|error| error.to_string())?;
            if body.len() > SLICE {
                return Err("an oversized slice".into());
            }
            Ok(Some(body.to_vec()))
        }
    }

    #[allow(clippy::type_complexity)]
    pub(super) async fn open(
        origin: &str,
    ) -> Result<(
        Sink,
        Http,
        mpsc::UnboundedSender<Incoming>,
        mpsc::UnboundedReceiver<Incoming>,
        Arc<AtomicBool>,
    )> {
        let url = connect_url(origin)?;
        let mut request = url
            .into_client_request()
            .map_err(|error| Error::Connection(error.to_string()))?;
        request.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            HeaderValue::from_static(SUBPROTOCOL),
        );
        // The TCP connection is opened here, and not by the WebSocket
        // library, so that every byte read on it counts as heard.
        let uri = request.uri();
        let host = uri
            .host()
            .ok_or_else(|| Error::Connection("an origin with no host".into()))?;
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let port = uri
            .port_u16()
            .or(match uri.scheme_str() {
                Some("wss") => Some(443),
                Some("ws") => Some(80),
                _ => None,
            })
            .ok_or_else(|| Error::Connection("an origin that is not a WebSocket's".into()))?;
        let stream = tokio::net::TcpStream::connect((host, port))
            .await
            .map_err(|error| Error::Connection(error.to_string()))?;
        let stream = Listening::new(stream);
        let heard = stream.heard();
        let (socket, response) =
            tokio_tungstenite::client_async_tls_with_config(request, stream, None, None)
                .await
                .map_err(|error| handshake_failed(&error))?;
        let echoed = response
            .headers()
            .get("Sec-WebSocket-Protocol")
            .is_some_and(|value| value.as_bytes() == SUBPROTOCOL.as_bytes());
        if !echoed {
            return Err(Error::Connection(
                "the peer did not echo the subprotocol".into(),
            ));
        }
        over(socket, heard, origin)
    }

    /// A WebSocket handshake that did not complete: a peer, or a server in
    /// front of it, that answered with an HTTP status of 400 to 499
    /// refused ([`Error::PeerRefused`]); any other failure, a status of
    /// 500 or more among them, is [`Error::Connection`].
    fn handshake_failed(error: &tokio_tungstenite::tungstenite::Error) -> Error {
        match error {
            tokio_tungstenite::tungstenite::Error::Http(response)
                if response.status().is_client_error() =>
            {
                Error::peer_refused(Some(response.status().as_u16()), None, error.to_string())
            }
            error => Error::Connection(error.to_string()),
        }
    }

    /// The connection's parts over a WebSocket of the connect route that
    /// is open, on a stream that tells `heard` what it reads and writes
    /// ([`Listening`]): its reader runs from now on.
    #[allow(clippy::type_complexity)]
    pub(super) fn over<S>(
        socket: tokio_tungstenite::WebSocketStream<S>,
        heard: Heard,
        origin: &str,
    ) -> Result<(
        Sink,
        Http,
        mpsc::UnboundedSender<Incoming>,
        mpsc::UnboundedReceiver<Incoming>,
        Arc<AtomicBool>,
    )>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (sink, mut stream) = socket.split();
        let (tx, rx) = mpsc::unbounded_channel();
        let reader = tx.clone();
        let ended = Arc::new(AtomicBool::new(false));
        let ending = ended.clone();
        let reading = tokio::spawn(async move {
            let why = loop {
                // Whatever arrives counts as heard where the stream reads
                // it ([`Listening`]), a Ping or a Pong included; the
                // WebSocket answers a Ping by itself.
                match stream.next().await {
                    Some(Ok(WsMessage::Binary(bytes))) => match read(&bytes) {
                        Ok(Some(message)) => {
                            if let Some(incoming) = sort(message) {
                                let _ = reader.send(incoming);
                            }
                        }
                        Ok(None) => {}
                        Err(class) => break format!("a message that does not read: {class}"),
                    },
                    Some(Ok(WsMessage::Text(_))) => break "a text message".to_owned(),
                    Some(Ok(WsMessage::Close(frame))) => {
                        let code = frame.map_or(1000, |f| u16::from(f.code));
                        // transport.md, "Reconnecting elsewhere": 4017 is no
                        // error, and any other code of section 2.5 ends the
                        // connection.
                        if let Some(incoming) = coded_close(code) {
                            ending.store(true, Ordering::Release);
                            let _ = reader.send(incoming);
                            return;
                        }
                        break format!("closed by the peer: {code}");
                    }
                    Some(Ok(_)) => {}
                    Some(Err(error)) => break error.to_string(),
                    None => break "the WebSocket ended".to_owned(),
                }
            };
            ending.store(true, Ordering::Release);
            let _ = reader.send(Incoming::Closed(why));
        });
        let sink = Sink {
            open: Some((Box::pin(sink), reading)),
            heard,
        };
        // reqwest takes its TLS provider from the process default, and ring is
        // the only provider linked. An application that installed one keeps it.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| Error::Connection(error.to_string()))?;
        Ok((
            sink,
            Http {
                client,
                origin: origin.trim_end_matches('/').to_owned(),
            },
            tx,
            rx,
            ended,
        ))
    }
}

#[cfg(feature = "iroh")]
mod iroh {
    //! The iroh binding's `frasil/p1/peer` (transport.md, section 3.16).

    use super::{AtomicBool, Incoming, Ordering, Why, sort};
    use crate::error::{Error, Result};
    use frasil_events::EventId;
    use frasil_iroh::{Alpn, Config, Connection, Endpoint, FrameReceiver, FrameSender};
    use frasil_transport::Channel;
    use frasil_transport::messages::Scope;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    fn failed(error: impl core::fmt::Display) -> Error {
        Error::Connection(error.to_string())
    }

    pub(super) struct Wire {
        _endpoint: Endpoint,
        connection: Arc<Connection>,
        control: FrameSender,
        syncs: BTreeMap<EventId, FrameSender>,
        /// Set once a reader ends.
        ended: Arc<AtomicBool>,
    }

    fn read_into(
        mut receiver: FrameReceiver,
        tx: mpsc::UnboundedSender<Incoming>,
        ended: Arc<AtomicBool>,
    ) {
        tokio::spawn(async move {
            let why = loop {
                match receiver.receive().await {
                    Ok(Some(message)) => {
                        if let Some(incoming) = sort(message) {
                            let _ = tx.send(incoming);
                        }
                    }
                    Ok(None) => break "the stream ended".to_owned(),
                    // transport.md, "Reconnecting elsewhere": application
                    // close 17 is no error.
                    Err(error) if error.code() == Some(frasil_transport::Code::Reconnect) => {
                        ended.store(true, Ordering::Release);
                        let _ = tx.send(Incoming::Reconnect);
                        return;
                    }
                    // Any other code the peer closed with ends the
                    // connection.
                    Err(frasil_iroh::Error::ClosedByPeer(number)) => {
                        ended.store(true, Ordering::Release);
                        let name = frasil_transport::Code::from_number(number)
                            .map_or_else(|| number.to_string(), |code| code.name().to_owned());
                        let _ = tx.send(Incoming::Refused(Why::closed_by(&name)));
                        return;
                    }
                    Err(error) => break error.to_string(),
                }
            };
            ended.store(true, Ordering::Release);
            let _ = tx.send(Incoming::Closed(why));
        });
    }

    /// Reads an object stream: its messages, until it ends, which ends
    /// nothing else.
    fn read_objects(mut receiver: FrameReceiver, tx: mpsc::UnboundedSender<Incoming>) {
        tokio::spawn(async move {
            while let Ok(Some(message)) = receiver.receive().await {
                if let Some(incoming) = sort(message) {
                    let _ = tx.send(incoming);
                }
            }
        });
    }

    impl Wire {
        pub(super) async fn control(&mut self, message: &[u8]) -> Result<()> {
            self.control.send(message).await.map_err(failed)
        }

        /// One `Ephemeral`, lossy: a frame the path cannot carry is
        /// dropped.
        pub(super) async fn ephemeral(&mut self, message: &[u8]) -> Result<()> {
            let _ = self.connection.send_lossy(message).await;
            Ok(())
        }

        pub(super) async fn sync(
            &mut self,
            space: EventId,
            message: &[u8],
            incoming: &mpsc::UnboundedSender<Incoming>,
        ) -> Result<()> {
            self.ensure_sync(space, incoming).await?;
            let sender = self.syncs.get_mut(&space).ok_or(Error::UnknownSpace)?;
            sender.send(message).await.map_err(failed)
        }

        /// One object transfer, on an object stream of its own.
        /// Sends an object's chunks on an object stream of its own, each
        /// encoded as it is read: `false` when the device no longer holds
        /// a chunk part way, and the stream ends there.
        pub(super) async fn object(
            &mut self,
            space: EventId,
            mut upload: crate::object_upload::ObjectUpload,
            encode: impl Fn(crate::snapshots::ObjectPart) -> Vec<u8>,
        ) -> Result<bool> {
            let mut sender = self
                .connection
                .open_object(Scope::Space(space.0))
                .await
                .map_err(failed)?;
            loop {
                match upload.next_part().await {
                    Ok(Some(part)) => sender.send(&encode(part)).await.map_err(failed)?,
                    Ok(None) => break,
                    Err(_) => {
                        let _ = sender.finish();
                        return Ok(false);
                    }
                }
            }
            sender.finish().map_err(failed)?;
            Ok(true)
        }

        pub(super) async fn ensure_sync(
            &mut self,
            space: EventId,
            incoming: &mpsc::UnboundedSender<Incoming>,
        ) -> Result<()> {
            if !self.syncs.contains_key(&space) {
                // One sync stream per space, opened by the device.
                let (sender, receiver) = self
                    .connection
                    .open_sync(Scope::Space(space.0))
                    .await
                    .map_err(failed)?;
                read_into(receiver, incoming.clone(), self.ended.clone());
                self.syncs.insert(space, sender);
            }
            Ok(())
        }

        pub(super) fn close(&mut self) {
            self.connection.close(frasil_transport::Code::Done);
        }
    }

    pub(super) async fn open(
        peer: [u8; 32],
        addresses: &[std::net::SocketAddr],
        relays: &[String],
        config: impl FnOnce(Config) -> Config,
    ) -> Result<(
        Wire,
        Channel,
        mpsc::UnboundedSender<Incoming>,
        mpsc::UnboundedReceiver<Incoming>,
        Arc<AtomicBool>,
    )> {
        // A fresh endpoint key per connection.
        let key = frasil_iroh::fresh_secret_key().map_err(failed)?;
        let endpoint = Endpoint::bind(config(Config::new(key, &[Alpn::Peer])))
            .await
            .map_err(failed)?;
        let connection = endpoint
            .connect(&peer, addresses, relays, Alpn::Peer)
            .await
            .map_err(failed)?;
        // The peer opens the control stream and writes PeerHello on it.
        let (control, receiver) = connection.accept_control().await.map_err(failed)?;
        let channel = connection.channel();
        let (tx, rx) = mpsc::unbounded_channel();
        let ended = Arc::new(AtomicBool::new(false));
        read_into(receiver, tx.clone(), ended.clone());
        let connection = Arc::new(connection);
        // Streams the peer opens: object transfers that answer `ObjectWant`.
        // Frames the peer relays as datagrams (ext-ephemeral.md).
        let datagrams = connection.clone();
        let frames = tx.clone();
        tokio::spawn(async move {
            while let Ok(message) = datagrams.receive_datagram().await {
                if frames.send(Incoming::Control(message)).is_err() {
                    return;
                }
            }
        });
        let accepting = connection.clone();
        let streams = tx.clone();
        let ending = ended.clone();
        tokio::spawn(async move {
            while let Ok(stream) = accepting.accept_stream().await {
                match stream {
                    frasil_iroh::Stream::Object { receiver, .. } => {
                        read_objects(receiver, streams.clone());
                    }
                    // Frames the peer relays (ext-ephemeral.md).
                    frasil_iroh::Stream::Ephemeral { receiver } => {
                        read_into(receiver, streams.clone(), ending.clone());
                    }
                    frasil_iroh::Stream::Sync { .. } => {}
                }
            }
        });
        Ok((
            Wire {
                _endpoint: endpoint,
                connection,
                control,
                syncs: BTreeMap::new(),
                ended: ended.clone(),
            },
            channel,
            tx,
            rx,
            ended,
        ))
    }
}

#[cfg(feature = "server-socket")]
pub mod socket {
    //! The server binding over a WebSocket and HTTP that the application
    //! supplies (transport.md, section 3.15), where this crate opens no
    //! socket of its own and tokio has no runtime: in a browser, through
    //! `frasil-wasm`.
    //!
    //! The application opens a WebSocket to [`connect_url`](super::connect_url)
    //! with subprotocol `frasil.p1`, closes it unless the peer echoes the
    //! subprotocol, and hands it to [`connect_socket`] as a
    //! [`ServerSocket`]. The connection then runs as over the native
    //! WebSocket, its tasks and timers on the socket's own.

    use super::{
        AtomicBool, Incoming, Opened, Ordering, PeerHandle, Redial, Runtime, Stopped, Wire,
        administer, coded_close, origin_acknowledger, read, sort, start, start_unopened,
    };
    use crate::device::Engine;
    use crate::error::{Error, Result};
    pub use crate::fetch::Cancel;
    use crate::object_upload::{ObjectUpload, UploadSlices, held_of};
    use frasil_adapter::Locator;
    use frasil_events::EventId;
    use frasil_store::BoxFuture;
    use frasil_store::store::{MaybeSend, MaybeSync};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::mpsc;

    /// One connection's WebSocket and HTTP, as the application supplies
    /// them, with the tasks and timers the connection runs on.
    pub trait ServerSocket: MaybeSend + MaybeSync {
        /// Sends one binary message on the WebSocket.
        fn send<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<(), String>>;

        /// The next binary message the WebSocket received, or why it
        /// ended: closed by either end, failed, or a text message, which
        /// ends it with 1003. Once it has ended, every later call says so.
        fn receive(&self) -> BoxFuture<'_, Result<Vec<u8>, String>>;

        /// Closes the WebSocket.
        fn close(&self);

        /// One HTTP request to `url`, with `Authorization: authorization`
        /// and, for a body, `Content-Type: application/octet-stream`: the
        /// status and the body. It follows no redirect, returning a 3xx as
        /// it is; it never retries; it fails only when no response arrived.
        ///
        /// `abort` is signalled when the answer is no longer wanted, as
        /// when a fetch is cancelled: the request then ends its transfer,
        /// as `fetch` does for an `AbortSignal`, and may fail. The future
        /// may also be dropped before it is ready, which means the same.
        fn request<'a>(
            &'a self,
            method: &'a str,
            url: &'a str,
            authorization: &'a str,
            body: Option<&'a [u8]>,
            abort: &'a Cancel,
        ) -> BoxFuture<'a, Result<(u16, Vec<u8>), String>>;

        /// Runs a task in the background, to its end.
        fn spawn(&self, task: BoxFuture<'static, ()>);

        /// A future that is ready once `duration` has passed.
        fn sleep(&self, duration: Duration) -> BoxFuture<'static, ()>;

        /// The close code of the peer's close, once the WebSocket has
        /// ended with one. A connection the peer closed with 4017,
        /// `reconnect`, opens again (transport.md, "Reconnecting
        /// elsewhere"), and so does one that ended with no close code of
        /// section 2.5, as lost ("Connecting again after a loss"); any
        /// other code of section 2.5 ends it. Without this, every end is a
        /// loss.
        fn close_code(&self) -> Option<u16> {
            None
        }

        /// Opens a new socket to the same connect route, as the first was
        /// opened, for a connection the peer closed with `reconnect` or
        /// whose socket was lost; `None` where the application opens no
        /// other, and the connection then ends.
        #[allow(clippy::type_complexity)]
        fn reopen(&self) -> Option<BoxFuture<'static, Result<Arc<dyn ServerSocket>, String>>> {
            None
        }
    }

    /// Connects to a peer over a socket the application opened to the
    /// connect route of `origin`, such as `https://peer.example.org`, and
    /// presents `spaces`. The connection runs until it closes. When the
    /// peer closes it with `reconnect`, or the socket is lost, it goes on
    /// over the socket that [`ServerSocket::reopen`] opens, where the
    /// application opens one. The connection sends no WebSocket Ping on
    /// such a socket, and silence alone never makes it lost
    /// (transport.md, 3.15, "Keep-alive and silent loss"): it is lost when
    /// [`ServerSocket::receive`] or a send says so.
    /// The record object of a skeleton cut uploaded on it
    /// ([`PeerHandle::upload`](super::PeerHandle::upload)) lets the cut go
    /// on an administration connection by the same origin
    /// ([`administer_socket`]). It trims a trailing `/` from `origin`, as
    /// the other `socket` functions do, while
    /// [`connect_server`](super::connect_server) and
    /// [`administer_server`](super::administer_server) take it as given,
    /// so a connector that mixes them passes the origin in the same form,
    /// without a trailing `/`.
    ///
    /// # Errors
    ///
    /// [`Error::Connection`](crate::Error::Connection) when the handshake
    /// fails.
    pub async fn connect_socket(
        device: &Engine,
        origin: &str,
        socket: Arc<dyn ServerSocket>,
        spaces: Vec<EventId>,
    ) -> Result<PeerHandle> {
        let origin = origin.trim_end_matches('/').to_owned();
        let runtime = Runtime::Supplied(socket.clone());
        let by = origin_acknowledger(&origin);
        let first = opened(socket.clone(), &origin);
        let redial: Redial = Arc::new(move || {
            let reopen = socket.reopen();
            let origin = origin.clone();
            Box::pin(async move {
                let Some(reopen) = reopen else {
                    return Err(Error::Unsupported("the socket does not open again"));
                };
                let socket = reopen.await.map_err(Error::Connection)?;
                Ok(opened(socket, &origin))
            })
        });
        start(
            device.clone(),
            first,
            runtime,
            by,
            Vec::new(),
            Some(redial),
            spaces,
        )
        .await
    }

    /// Opens a new socket to a peer's connect route, each time it is
    /// called ([`connect_socket_when_reachable`]): `Err` with why when it
    /// did not open, as when the peer cannot be reached.
    #[cfg(not(target_arch = "wasm32"))]
    pub type OpenSocket = Arc<
        dyn Fn() -> BoxFuture<'static, Result<Arc<dyn ServerSocket>, String>>
            + Send
            + std::marker::Sync,
    >;
    /// [`OpenSocket`] on `wasm32`, whose futures and sockets stay on one
    /// thread.
    #[cfg(target_arch = "wasm32")]
    pub type OpenSocket =
        Arc<dyn Fn() -> BoxFuture<'static, Result<Arc<dyn ServerSocket>, String>>>;

    /// Connects to a peer over sockets the application opens to the
    /// connect route of `origin`, as [`connect_socket`] does, but returns
    /// at once, before any socket opens: the connection has no transport
    /// yet ([`PeerStatus::opening`](super::PeerStatus::opening),
    /// `reconnecting`). It calls `open` at once, and after each attempt that
    /// fails, whose socket does not open or whose handshake does not
    /// complete, again under the waits of a connection that was lost: a
    /// random wait whose bound starts at `reconnect_wait` and doubles to
    /// `reconnect_wait_cap`, for as long as it takes (transport.md,
    /// "Connecting again after a loss"). Once a transport runs, the
    /// connection goes on as [`connect_socket`]'s, and opens every later
    /// socket with `open` too. A close code other than `reconnect`, or a
    /// `PeerHello` the device refuses, as of another version or revision,
    /// ends it, with the reason in
    /// [`PeerStatus::closed`](super::PeerStatus::closed), as it ends a
    /// connection that had been open. Its tasks and timers run on `tasks`,
    /// the device's own, since no socket exists yet to supply them. It
    /// trims a trailing `/` from `origin`, as the other `socket` functions
    /// do; checking the origin is the caller's, as with
    /// [`connect_url`](super::connect_url) before it opens a socket.
    pub fn connect_socket_when_reachable(
        device: &Engine,
        origin: &str,
        open: OpenSocket,
        tasks: Arc<dyn crate::tasks::Tasks>,
        spaces: Vec<EventId>,
    ) -> PeerHandle {
        let origin = origin.trim_end_matches('/').to_owned();
        let by = origin_acknowledger(&origin);
        let redial: Redial = Arc::new(move || {
            let (open, origin) = (open.clone(), origin.clone());
            Box::pin(async move {
                let socket = open().await.map_err(Error::Connection)?;
                Ok(opened(socket, &origin))
            })
        });
        start_unopened(device.clone(), Runtime::Tasks(tasks), by, redial, spaces)
    }

    /// A connection's transport over `socket`, read on its own tasks.
    fn opened(socket: Arc<dyn ServerSocket>, origin: &str) -> Opened {
        let (tx, rx, _, ended) = reading(&socket);
        Opened {
            wire: Wire::Socket(socket, origin.to_owned()),
            channel: frasil_transport::peer::server_channel(origin),
            tx,
            rx,
            ended,
        }
    }

    /// A [`Bare`](super::Bare) connection over a socket the application
    /// opened to the connect route of `origin` for it alone: a new
    /// WebSocket, as for an administration connection.
    ///
    /// # Errors
    ///
    /// [`Error::Connection`](crate::Error::Connection) when the handshake
    /// fails.
    pub async fn bare_socket(
        device: &Engine,
        origin: &str,
        socket: Arc<dyn ServerSocket>,
    ) -> Result<super::Bare> {
        let origin = origin.trim_end_matches('/').to_owned();
        let runtime = Runtime::Supplied(socket.clone());
        super::Bare::open(device, opened(socket, &origin), runtime).await
    }

    /// Stores this device's own skeleton events of `space` at a peer over
    /// a socket the application opened to the connect route of `origin`
    /// for this alone: an administration connection (peers.md,
    /// "Administration connections"), as
    /// [`administer_server`](super::administer_server) opens natively. The
    /// socket is closed once the peer has acknowledged them. A skeleton cut
    /// goes once a connection that knows the peer by `origin`, such as
    /// [`connect_socket`]'s, saw it take the cut's record object, or with
    /// an erasure of the device's own that waits after it. It trims a
    /// trailing `/` from `origin`, while
    /// [`connect_server`](super::connect_server) and
    /// [`administer_server`](super::administer_server) take it as given,
    /// so a connector that mixes them passes the origin in the same form,
    /// without a trailing `/`. Returns whether anything was stored.
    ///
    /// # Errors
    ///
    /// [`Error::Connection`](crate::Error::Connection) when the handshake
    /// or the present fails; [`Error::Timeout`](crate::Error::Timeout).
    pub async fn administer_socket(
        device: &Engine,
        origin: &str,
        socket: Arc<dyn ServerSocket>,
        space: EventId,
    ) -> Result<bool> {
        let (tx, rx, runtime, _) = reading(&socket);
        let origin = origin.trim_end_matches('/').to_owned();
        let channel = frasil_transport::peer::server_channel(&origin);
        let by = origin_acknowledger(&origin);
        let mut wire = Wire::Socket(socket, origin);
        // Nothing of a space shown to no peer goes on it
        // (ext-unhosted-spaces.md, "The client's rule").
        if !device.shown_to_peers(&space).await {
            wire.close();
            return Ok(false);
        }
        let done = administer(device, &mut wire, &runtime, &channel, by, tx, rx, space).await;
        wire.close();
        done
    }

    /// The socket's messages, read on its own tasks into the connection's
    /// channel, and the flag its reader sets when it ends.
    fn reading(
        socket: &Arc<dyn ServerSocket>,
    ) -> (
        mpsc::UnboundedSender<Incoming>,
        mpsc::UnboundedReceiver<Incoming>,
        Runtime,
        Arc<AtomicBool>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let runtime = Runtime::Supplied(socket.clone());
        let reader = tx.clone();
        let receiving = socket.clone();
        let ended = Arc::new(AtomicBool::new(false));
        let ending = ended.clone();
        runtime.spawn(async move {
            let why = loop {
                match receiving.receive().await {
                    Ok(bytes) => match read(&bytes) {
                        Ok(Some(message)) => {
                            if let Some(incoming) = sort(message) {
                                let _ = reader.send(incoming);
                            }
                        }
                        Ok(None) => {}
                        Err(class) => break format!("a message that does not read: {class}"),
                    },
                    // transport.md, "Reconnecting elsewhere": 4017 is no
                    // error, and any other code of section 2.5 ends the
                    // connection.
                    Err(why) => {
                        if let Some(incoming) = receiving.close_code().and_then(coded_close) {
                            ending.store(true, Ordering::Release);
                            let _ = reader.send(incoming);
                            return;
                        }
                        break why;
                    }
                }
            };
            ending.store(true, Ordering::Release);
            let _ = reader.send(Incoming::Closed(why));
        });
        (tx, rx, runtime, ended)
    }

    /// The size of one slice of a stored object on the chunk routes.
    const SLICE: usize = frasil_transport::frame::OBJECT_CHUNK_BYTES;

    fn url(origin: &str, space: &EventId, locator: &Locator, index: usize) -> String {
        format!(
            "{origin}{}",
            frasil_transport::peer::chunk_path(&space.0, locator, index as u64)
        )
    }

    /// Uploads an object's stored bytes, slice by slice as its chunks are
    /// read; each is stored durably when the peer answers 201, or held
    /// already at 200.
    pub(super) async fn put_object(
        socket: &dyn ServerSocket,
        origin: &str,
        token: &[u8; 32],
        space: &EventId,
        locator: &Locator,
        upload: ObjectUpload,
        closing: &AtomicBool,
    ) -> std::result::Result<(), Stopped> {
        let authorization = frasil_transport::peer::transfer_authorization(token);
        let mut slices = UploadSlices::new(upload, SLICE).map_err(|_| Stopped::Gone)?;
        // An upload stops between slices, never part way through one.
        let never = Cancel::new();
        while let Some((index, slice)) = slices.next().await.map_err(|_| Stopped::Gone)? {
            if closing.load(Ordering::Acquire) {
                return Err(Stopped::Closing);
            }
            let index =
                usize::try_from(index).map_err(|error| Stopped::Refused(error.to_string()))?;
            let (status, body) = socket
                .request(
                    "PUT",
                    &url(origin, space, locator, index),
                    &authorization,
                    Some(&slice),
                    &never,
                )
                .await
                .map_err(Stopped::Refused)?;
            if status != 200 && status != 201 {
                return Err(Stopped::Refused(format!("object upload: {status}")));
            }
            // As over HTTP: the upload goes on from what the peer holds.
            if let Some(held) = held_of(&body) {
                slices.resume(held);
            }
        }
        Ok(())
    }

    /// Fetches one slice of an object's stored bytes. `None` when the peer
    /// lacks it. `abort` is signalled when the slice is no longer wanted.
    pub(super) async fn get_slice(
        socket: &dyn ServerSocket,
        origin: &str,
        token: &[u8; 32],
        space: &EventId,
        locator: &Locator,
        index: u64,
        abort: &Cancel,
    ) -> std::result::Result<Option<Vec<u8>>, String> {
        let authorization = frasil_transport::peer::transfer_authorization(token);
        let index = usize::try_from(index).map_err(|error| error.to_string())?;
        let (status, body) = socket
            .request(
                "GET",
                &url(origin, space, locator, index),
                &authorization,
                None,
                abort,
            )
            .await?;
        match status {
            200 => {}
            404 => return Ok(None),
            status => return Err(format!("object fetch: {status}")),
        }
        if body.len() > SLICE {
            return Err("an oversized slice".into());
        }
        Ok(Some(body))
    }
}

#[cfg(all(test, feature = "server"))]
#[path = "peer_probe_tests.rs"]
mod probe_tests;

#[cfg(all(test, any(feature = "server", feature = "server-socket")))]
mod tests {
    use super::read;

    /// An administration connection is done once every event that still
    /// waits was refused for good there or descends from one that was,
    /// and not while any waits that the peer may still answer.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    #[test]
    fn a_connection_is_done_once_nothing_it_waits_for_can_be_answered() {
        use super::{EventId, administered, settled};
        use std::collections::BTreeSet;
        let (a, b, c) = (EventId([1; 32]), EventId([2; 32]), EventId([3; 32]));
        // `a` and `b` stand apart; `c` names `a` as a parent.
        let lineage = vec![(a, vec![]), (b, vec![]), (c, vec![a])];
        let sent = BTreeSet::from([a, b, c]);
        let none = BTreeSet::new();
        let done = |left: &[EventId], refused: &[EventId], answered: bool| {
            let refused = refused.iter().copied().collect();
            let settled = settled(&lineage, &refused, &none);
            administered(true, answered, left, &sent, &settled)
        };
        assert!(!done(&[a, b, c], &[], false), "nothing answered yet");
        assert!(!done(&[a, b, c], &[a], false), "b may still be answered");
        assert!(done(&[a, b, c], &[a, b], false), "c is held on a");
        assert!(done(&[b], &[b], false), "the rest acknowledged");
        assert!(!done(&[b, c], &[c], false), "b may still be answered");
        assert!(!done(&[], &[a], false), "the awaiting report comes");
        assert!(done(&[], &[], true));
        let refused = BTreeSet::from([a, b]);
        assert!(
            !administered(
                false,
                false,
                &[a, b, c],
                &sent,
                &settled(&lineage, &refused, &none)
            ),
            "never before the grant"
        );
        // An event the peer refused and stores all the same holds nothing
        // pending: what names it may still be acknowledged.
        let kept = BTreeSet::from([a]);
        let refused = BTreeSet::from([b]);
        let after = settled(&lineage, &refused, &kept);
        assert!(
            !administered(true, false, &[a, b, c], &sent, &after),
            "c may still be acknowledged, and a with it"
        );
        assert!(administered(true, false, &[a, b], &sent, &after));
        // The descent is followed whatever the order sent.
        let lineage = vec![(c, vec![b]), (b, vec![a]), (a, vec![])];
        let refused = BTreeSet::from([a]);
        assert_eq!(settled(&lineage, &refused, &none), sent);
    }

    /// An event the peer refuses as a `conflict` each time it is offered
    /// is one fork; a second event is another.
    #[test]
    fn a_fork_refused_twice_is_reported_once() {
        use super::{EventId, PeerStatus};
        let space = EventId([1; 32]);
        let mut status = PeerStatus::default();
        status.note_fork(space, EventId([2; 32]));
        status.note_fork(space, EventId([2; 32]));
        status.note_fork(space, EventId([3; 32]));
        assert_eq!(
            status.forks,
            vec![(space, EventId([2; 32])), (space, EventId([3; 32]))]
        );
    }
    use frasil_transport::frame::MessageType;
    use frasil_transport::messages::{Gone, Scope};

    /// A relaying peer's `Gone` travels as control (transport.md, "Stream
    /// classes"): the device reads it, and the connection goes on.
    #[test]
    fn a_gone_from_the_peer_reads() {
        let gone = Gone {
            scope: Scope::Space([7; 32]),
            origin: [1; 8],
        }
        .encode();
        let message = read(&gone).expect("it reads").expect("a known type");
        assert_eq!(message.kind, MessageType::Gone);
    }

    /// transport.md, "The server binding": HTTPS, or HTTP to a loopback
    /// host; the host is the one the origin parses to.
    #[test]
    fn the_connect_route_takes_origins_alone() {
        use super::connect_url;
        let path = frasil_transport::peer::CONNECT_PATH;
        for (origin, expected) in [
            ("https://peer.example", format!("wss://peer.example{path}")),
            ("https://peer.example/", format!("wss://peer.example{path}")),
            (
                "https://peer.example:8443",
                format!("wss://peer.example:8443{path}"),
            ),
            (
                "http://localhost:8080",
                format!("ws://localhost:8080{path}"),
            ),
            ("http://127.0.0.1:1", format!("ws://127.0.0.1:1{path}")),
            ("http://[::1]:9", format!("ws://[::1]:9{path}")),
            ("http://[::1]", format!("ws://[::1]{path}")),
        ] {
            assert_eq!(connect_url(origin).ok(), Some(expected), "{origin}");
        }
        for origin in [
            // User information before the host the loopback test reads.
            "http://localhost:1@evil.example",
            "http://localhost@evil.example",
            "http://127.0.0.1:80@evil.example:80",
            "http://[::1]:1@evil.example",
            "https://user:pass@peer.example",
            "https://peer.example@evil.example",
            // Paths, queries and fragments.
            "http://localhost:1/evil",
            "https://peer.example/path",
            "https://peer.example?x=1",
            "https://peer.example#frag",
            "http://localhost:1#@evil.example",
            "http://localhost:1?@evil.example",
            "http://localhost:1\\@evil.example",
            // Not loopback, or no host, or a bad port.
            "http://evil.example",
            "http://localhost.evil.example:1",
            "http://127.0.0.1.evil.example",
            "http://",
            "https://",
            "https://:443",
            "http://localhost:",
            "http://localhost:65536",
            "http://localhost:1:2",
            "http://[::1",
            "http://[evil.example]:1",
            "http://[::1]x",
            "ftp://localhost",
            "localhost:1",
        ] {
            assert!(connect_url(origin).is_err(), "{origin}");
        }
    }

    /// transport.md, "Reconnecting elsewhere": the first bound is
    /// `reconnect_wait`, doubled after each attempt that fails, to at most
    /// `reconnect_wait_cap`; the wait is uniform from 0 to the bound.
    #[test]
    fn the_reconnect_waits_follow_the_backoff() {
        use super::{random_wait_with, reconnect_bound_after, reconnect_wait};
        use std::time::Duration;
        let mut bound = reconnect_wait();
        assert_eq!(bound, Duration::from_secs(5));
        let mut bounds = Vec::new();
        for _ in 0..6 {
            bound = reconnect_bound_after(bound);
            bounds.push(bound.as_secs());
        }
        assert_eq!(bounds, [10, 20, 40, 60, 60, 60]);
        let five = Duration::from_secs(5);
        assert_eq!(random_wait_with(five, [0; 8]), Duration::ZERO);
        assert_eq!(
            random_wait_with(five, 5000_u64.to_be_bytes()),
            Duration::from_secs(5)
        );
        assert_eq!(
            random_wait_with(five, 5001_u64.to_be_bytes()),
            Duration::ZERO
        );
        assert!(random_wait_with(five, [0xff; 8]) <= five);
    }

    /// The first bound after a transport ends: after `reconnect`, as
    /// "Reconnecting elsewhere" has it, `reconnect_wait` once the peer
    /// granted or acknowledged and the last bound doubled otherwise; after
    /// a loss, `reconnect_wait` only once the transport also served for
    /// `reconnect_wait_cap`, and otherwise the last bound doubled
    /// (transport.md, "Connecting again after a loss").
    #[test]
    fn the_first_bound_after_a_transport_ends_follows_how_it_ended() {
        use super::first_bound;
        use std::time::Duration;
        let s = Duration::from_secs;
        // `reconnect`: whether the transport served long does not matter.
        assert_eq!(first_bound(false, true, false, Some(s(40))), s(5));
        assert_eq!(first_bound(false, true, true, Some(s(40))), s(5));
        assert_eq!(first_bound(false, false, true, Some(s(40))), s(60));
        assert_eq!(first_bound(false, false, false, Some(s(5))), s(10));
        assert_eq!(first_bound(false, false, false, None), s(5));
        // A loss: a grant alone, or a long life alone, is not enough.
        assert_eq!(first_bound(true, false, false, None), s(5));
        assert_eq!(first_bound(true, true, false, None), s(5));
        assert_eq!(first_bound(true, true, false, Some(s(5))), s(10));
        assert_eq!(first_bound(true, false, true, Some(s(20))), s(40));
        assert_eq!(first_bound(true, true, false, Some(s(60))), s(60));
        assert_eq!(first_bound(true, true, true, Some(s(60))), s(5));
    }

    /// A command that asks again what a held command asks is held once,
    /// unless a `Forget` of its space came between; commands of other
    /// kinds or spaces are each held.
    #[test]
    fn a_command_asked_again_while_away_is_held_once() {
        use super::{Command, EventId, repeats};
        use std::collections::VecDeque;
        let (a, b) = (EventId([1; 32]), EventId([2; 32]));
        let mut held = VecDeque::from([
            Command::Attach(a),
            Command::Fetch(a),
            Command::WantStream(a, [3; 16]),
        ]);
        for again in [
            Command::Attach(a),
            Command::Fetch(a),
            Command::WantStream(a, [3; 16]),
        ] {
            assert!(repeats(&held, &again));
        }
        for other in [
            Command::Attach(b),
            Command::Reoffer(a),
            Command::Resume(a),
            Command::Seek(a),
            Command::OfferPuts(a),
            Command::WantStream(a, [4; 16]),
            Command::Forget(a),
        ] {
            assert!(!repeats(&held, &other));
        }
        held.push_back(Command::Forget(a));
        assert!(!repeats(&held, &Command::Attach(a)), "forgotten since");
        held.push_back(Command::Attach(a));
        assert!(repeats(&held, &Command::Attach(a)));
    }

    /// The random bytes that draw the whole of a bound of `secs` seconds.
    fn whole(secs: u64) -> [u8; 8] {
        (secs * 1000).to_be_bytes()
    }

    /// peers.md, "An event refused for now": the wait is uniform from 0
    /// to a bound of one second, doubled at each further refusal of the
    /// event to at most 30 seconds.
    #[test]
    fn an_event_refused_for_now_waits_under_a_doubling_bound() {
        use super::RefusedForNow;
        use frasil_events::EventId;
        use std::time::Duration;
        let event = EventId([1; 32]);
        let mut refused = RefusedForNow::default();
        let mut waits = Vec::new();
        for secs in [1, 2, 4, 8, 16, 30, 30] {
            waits.push(refused.refused_with(event, true, whole(secs)).unwrap());
            assert!(refused.due(event));
        }
        assert_eq!(
            waits,
            [1, 2, 4, 8, 16, 30, 30].map(Duration::from_secs).to_vec()
        );
        // The draw spreads the wait over the bound.
        let mut refused = RefusedForNow::default();
        assert_eq!(
            refused.refused_with(event, true, [0; 8]),
            Some(Duration::ZERO)
        );
        assert!(refused.due(event));
        assert_eq!(
            refused.refused_with(event, true, 1500_u64.to_be_bytes()),
            Some(Duration::from_millis(1500))
        );
        assert!(refused.due(event));
        assert!(refused.refused_with(event, true, [0xff; 8]).unwrap() <= Duration::from_secs(4));
    }

    /// peers.md, "An event refused for now": a refusal that arrives while
    /// a sending again is scheduled schedules no other and does not
    /// double the bound; a refusal with a final code ends the waits.
    #[test]
    fn an_event_refused_for_now_is_scheduled_once() {
        use super::RefusedForNow;
        use frasil_events::EventId;
        use std::time::Duration;
        let event = EventId([1; 32]);
        let mut refused = RefusedForNow::default();
        assert!(refused.refused_with(event, true, whole(1)).is_some());
        assert_eq!(refused.refused_with(event, true, whole(2)), None);
        assert_eq!(refused.refused_with(event, false, whole(2)), None);
        assert!(refused.due(event));
        assert!(!refused.due(event), "one sending again per schedule");
        assert_eq!(
            refused.refused_with(event, true, whole(2)),
            Some(Duration::from_secs(2)),
            "doubled once, not at the refusals meanwhile"
        );
        refused.ended(event);
        assert!(!refused.due(event), "a final refusal ends the wait");
        assert_eq!(
            refused.refused_with(event, true, whole(1)),
            Some(Duration::from_secs(1))
        );
    }

    /// peers.md, "An event refused for now": once the peer stores an event
    /// it refused for now, its children go again, but not one whose own
    /// sending again is scheduled; a child that went is followed in turn
    /// by its own children once stored, and an event the peer never
    /// refused, nor sent as such a child, brings none.
    #[test]
    fn the_children_of_a_stored_refused_event_go_again_once() {
        use super::RefusedForNow;
        use frasil_events::EventId;
        let parent = EventId([1; 32]);
        let waiting = EventId([2; 32]);
        let held = EventId([3; 32]);
        let grandchild = EventId([4; 32]);
        let other = EventId([5; 32]);
        let mut refused = RefusedForNow::default();
        assert!(refused.refused_with(parent, false, whole(1)).is_some());
        assert!(refused.due(parent));
        assert!(refused.refused_with(waiting, false, whole(1)).is_some());
        assert_eq!(refused.acknowledged(&[parent]), vec![parent]);
        assert_eq!(
            refused.release(vec![waiting, held]),
            vec![held],
            "a child with its own wait goes on it"
        );
        // A refused event that also went as a child, acknowledged for both.
        assert!(refused.due(waiting));
        assert_eq!(refused.release(vec![waiting]), vec![waiting]);
        assert_eq!(refused.acknowledged(&[waiting]), vec![waiting]);
        assert!(refused.acknowledged(&[waiting]).is_empty());
        assert_eq!(refused.acknowledged(&[held]), vec![held]);
        assert_eq!(refused.release(vec![grandchild]), vec![grandchild]);
        assert_eq!(refused.acknowledged(&[grandchild]), vec![grandchild]);
        assert!(refused.acknowledged(&[other]).is_empty());
        assert!(
            refused.acknowledged(&[held]).is_empty(),
            "each stored event brings its children once"
        );
        // A child that went is durable through a descendant's `Ack`: it
        // leaves the outbox, is no longer noted, and brings none.
        let durable = EventId([6; 32]);
        let kept = EventId([7; 32]);
        assert_eq!(refused.release(vec![durable, kept]), vec![durable, kept]);
        refused.still_held(&[kept]);
        assert!(refused.releases(), "the one still in the outbox stays");
        assert!(refused.acknowledged(&[durable]).is_empty());
        refused.still_held(&[]);
        assert!(!refused.releases(), "nothing outlives the outbox");
        assert!(refused.acknowledged(&[kept]).is_empty());
    }

    /// peers.md, "An event refused for now": an acknowledgement in the
    /// space brings back to one second the bound of every event refused
    /// `busy`, and of an event refused `rate_limited` only once that
    /// event is acknowledged.
    #[test]
    fn an_acknowledgement_resets_busy_waits_but_not_rate_limited_ones() {
        use super::RefusedForNow;
        use frasil_events::EventId;
        use std::time::Duration;
        let busy = EventId([1; 32]);
        let limited = EventId([2; 32]);
        let acked = EventId([3; 32]);
        let mut refused = RefusedForNow::default();
        for secs in [1, 2, 4] {
            for (event, is_busy) in [(busy, true), (limited, false), (acked, false)] {
                assert_eq!(
                    refused.refused_with(event, is_busy, whole(secs)),
                    Some(Duration::from_secs(secs))
                );
                assert!(refused.due(event));
            }
        }
        // A sending again of `acked` is scheduled when it is acknowledged.
        assert!(refused.refused_with(acked, false, whole(8)).is_some());
        assert_eq!(
            refused.acknowledged(&[acked]),
            vec![acked],
            "a stored event the peer had refused: its children go again"
        );
        assert!(
            !refused.due(acked),
            "an acknowledged event is not sent again"
        );
        assert_eq!(
            refused.refused_with(busy, true, whole(1)),
            Some(Duration::from_secs(1)),
            "busy starts again from one second"
        );
        assert_eq!(
            refused.refused_with(limited, false, whole(8)),
            Some(Duration::from_secs(8)),
            "rate_limited keeps its bound"
        );
        assert_eq!(
            refused.refused_with(acked, false, whole(1)),
            Some(Duration::from_secs(1)),
            "an acknowledged event starts afresh"
        );
    }

    /// The presents refused for now.
    mod presents {
        use super::super::{
            Credential, EventId, Held, PRESENT_RETRY_MAX, Presents, Request, RotationSet,
            present_retry,
        };
        use std::collections::BTreeSet;
        use std::time::Duration;

        fn present_of(space: EventId, n: u8) -> Request {
            present_at(space, Credential::Read, n)
        }

        fn present_at(space: EventId, credential: Credential, n: u8) -> Request {
            Request::Present {
                space,
                credential,
                state: RotationSet::single(EventId([n; 32])),
                message: vec![n],
            }
        }

        fn states(held: &[Held]) -> Vec<u8> {
            held.iter()
                .map(|held| match &held.request {
                    Request::Present { message, .. } => message[0],
                    _ => 0,
                })
                .collect()
        }

        /// Random bytes that draw the whole of `bound`.
        fn at_bound(bound: Duration) -> [u8; 8] {
            u64::try_from(bound.as_millis()).unwrap().to_be_bytes()
        }

        /// Presents refused `rate_limited` wait in one queue: nothing else
        /// goes while it holds anything, one space takes its turn at a time
        /// once the wait is over, and the wait is random below a bound that
        /// doubles at each refusal and starts over once a turn is answered.
        #[test]
        fn presents_refused_rate_limited_take_turns_after_a_random_doubling_wait() {
            let (a, b, c) = (EventId([1; 32]), EventId([2; 32]), EventId([3; 32]));
            let mut queue = Presents::default();
            assert!(!queue.holds(&a), "an empty queue holds nothing back");
            queue.hold(a, present_of(a, 1), true, false);
            assert!(queue.holds(&b) && queue.holds(&a));
            let (first, _, wait) = queue.start_wait([0; 8]).unwrap();
            assert_eq!(wait, Duration::ZERO, "the wait is drawn below its bound");
            assert!(queue.start_wait([0; 8]).is_none(), "one wait at a time");
            queue.hold(b, present_of(b, 2), false, false);
            queue.hold(c, present_of(c, 3), false, true);
            assert!(queue.next().is_none(), "nothing goes while the wait runs");
            assert!(!queue.wait_over(first + 1), "only the latest wait ends it");
            assert!(queue.wait_over(first));
            // The space with changes goes first.
            let (space, held) = queue.next().unwrap();
            assert_eq!((space, states(&held)), (c, vec![3]));
            assert!(queue.next().is_none(), "one turn at a time");
            assert!(!queue.holds(&c), "the turn's space presents at once");
            // Refused again: it goes to the back, and the bound doubles.
            queue.hold(c, present_of(c, 3), true, true);
            let bound = present_retry() * 2;
            let (second, _, wait) = queue.start_wait(at_bound(bound)).unwrap();
            assert_eq!(wait, bound);
            assert!(queue.wait_over(second));
            let (space, _) = queue.next().unwrap();
            assert_eq!(space, a);
            // Answered: the bound starts over, and the next turn may come.
            queue.turn_answered();
            let (space, _) = queue.next().unwrap();
            assert_eq!(space, c);
            queue.turn_answered();
            let (space, _) = queue.next().unwrap();
            assert_eq!(space, b);
            queue.turn_answered();
            assert!(queue.next().is_none());
            assert!(!queue.holds(&a), "an emptied queue holds nothing back");
            queue.hold(a, present_of(a, 1), true, false);
            let bound = present_retry();
            let (_, _, wait) = queue.start_wait(at_bound(bound)).unwrap();
            assert_eq!(wait, bound, "the bound started over");
        }

        /// A space's refused presents go back before those it made since,
        /// in the order they were sent, and a space promoted goes first.
        #[test]
        fn a_spaces_refused_presents_keep_their_order_and_promotion_moves_it_up() {
            let (a, b) = (EventId([1; 32]), EventId([2; 32]));
            let mut queue = Presents::default();
            queue.hold(a, present_of(a, 1), true, false);
            queue.hold(a, present_of(a, 3), false, false);
            queue.hold(a, present_of(a, 2), true, false);
            queue.hold(b, present_of(b, 4), true, false);
            queue.promote(b);
            let (space, held) = queue.next().unwrap();
            assert_eq!((space, states(&held)), (b, vec![4]));
            queue.turn_answered();
            let (space, held) = queue.next().unwrap();
            assert_eq!((space, states(&held)), (a, vec![1, 2, 3]));
            assert_eq!(queue.waiting(), BTreeSet::from([a]));
        }

        /// Spaces that go first take every other turn, and the rest the
        /// others: spaces with changes that keep coming back, refused
        /// again each time, do not shut the rest out.
        #[test]
        fn spaces_that_go_first_take_every_other_turn() {
            let (f, g, r, s) = (
                EventId([1; 32]),
                EventId([2; 32]),
                EventId([3; 32]),
                EventId([4; 32]),
            );
            let mut queue = Presents::default();
            queue.hold(r, present_of(r, 3), true, false);
            queue.hold(s, present_of(s, 4), true, false);
            queue.hold(f, present_of(f, 1), true, true);
            queue.hold(g, present_of(g, 2), true, true);
            let mut turns = Vec::new();
            for _ in 0..4 {
                let (space, held) = queue.next().unwrap();
                turns.push(space);
                if space == f || space == g {
                    // Refused again: back among those that go first.
                    for held in held {
                        queue.hold(space, held.request, true, true);
                    }
                    let (generation, ..) = queue.start_wait([0; 8]).unwrap();
                    assert!(queue.wait_over(generation));
                } else {
                    queue.turn_answered();
                }
            }
            assert_eq!(turns, [f, r, g, s]);
            assert_eq!(queue.waiting(), BTreeSet::from([f, g]));
        }

        /// A space refused `busy` waits on its own and holds back no other:
        /// its presents, and those it makes meanwhile, wait for the end of
        /// its own random wait, and then join the queue. Its bound doubles
        /// at each refusal and starts over once the peer grants there.
        #[test]
        fn a_space_refused_busy_waits_on_its_own() {
            let (a, b) = (EventId([1; 32]), EventId([2; 32]));
            let mut queue = Presents::default();
            let (first, _, wait) = queue.hold_busy(a, present_of(a, 1), [0; 8]).unwrap();
            assert_eq!(wait, Duration::ZERO, "the wait is drawn below its bound");
            assert!(queue.holds(&a), "the busy space waits");
            assert!(!queue.holds(&b), "and holds back no other");
            assert_eq!(queue.waiting(), BTreeSet::from([a]));
            assert!(queue.next().is_none(), "it takes no turn while it waits");
            queue.hold(a, present_of(a, 2), false, false);
            assert!(queue.next().is_none());
            assert!(
                queue.hold_busy(a, present_of(a, 3), [0; 8]).is_none(),
                "one wait at a time"
            );
            assert!(!queue.busy_over(a, first + 1, false), "only its own wait");
            assert!(queue.busy_over(a, first, false));
            assert!(queue.holds(&b), "once over, it joins the queue");
            let (space, held) = queue.next().unwrap();
            assert_eq!((space, states(&held)), (a, vec![1, 3, 2]));
            // Busy again: the bound has doubled.
            let bound = present_retry() * 2;
            let (_, _, wait) = queue
                .hold_busy(a, present_of(a, 1), at_bound(bound))
                .unwrap();
            assert_eq!(wait, bound);
            queue.turn_answered();
            assert!(!queue.holds(&b), "the turn ended");
            // A grant while the wait runs brings the bound back.
            queue.granted(&a);
            let generation = queue.busy[&a].1.as_ref().unwrap().generation;
            assert!(queue.busy_over(a, generation, false));
            queue.next().unwrap();
            let bound = present_retry();
            let (_, _, wait) = queue
                .hold_busy(a, present_of(a, 1), at_bound(bound))
                .unwrap();
            assert_eq!(wait, bound);
            let mut queue = Presents::default();
            let mut bound = present_retry();
            for _ in 0..8 {
                let (generation, _, wait) = queue
                    .hold_busy(a, present_of(a, 1), at_bound(bound))
                    .unwrap();
                assert_eq!(wait, bound);
                assert!(queue.busy_over(a, generation, false));
                queue.next().unwrap();
                queue.turn_answered();
                bound = (bound * 2).min(PRESENT_RETRY_MAX);
            }
            assert_eq!(bound, PRESENT_RETRY_MAX);
        }

        /// Once the peer grants a credential at the current state, the
        /// presents of that credential at other states that wait are
        /// dropped; those of the other credential stay.
        #[test]
        fn a_grant_at_the_current_state_drops_older_presents_that_wait() {
            let (a, b) = (EventId([1; 32]), EventId([2; 32]));
            let current = RotationSet::single(EventId([9; 32]));
            let mut queue = Presents::default();
            queue.hold(a, present_at(a, Credential::Read, 1), true, false);
            queue.hold(a, present_at(a, Credential::Upload, 1), true, false);
            queue.hold(b, present_at(b, Credential::Read, 2), true, false);
            let dropped = queue.supersede(&a, Credential::Read, &current);
            assert_eq!(dropped, [RotationSet::single(EventId([1; 32]))]);
            assert_eq!(queue.held[&a].len(), 1, "the upload key stays");
            let dropped = queue.supersede(&a, Credential::Upload, &current);
            assert_eq!(dropped.len(), 1);
            assert_eq!(queue.waiting(), BTreeSet::from([b]), "nothing left of a");
            let (space, _) = queue.next().unwrap();
            assert_eq!(space, b);
        }

        /// A space taken out leaves nothing behind, and once no space is
        /// queued the wait is cancelled: no wait outlives the queue, nor a
        /// busy space's.
        #[test]
        fn the_waits_are_cancelled_once_nothing_waits() {
            let (a, b) = (EventId([1; 32]), EventId([2; 32]));
            let mut queue = Presents::default();
            queue.hold(a, present_of(a, 1), true, false);
            queue.hold(b, present_of(b, 2), true, false);
            let (_, cancel, _) = queue.start_wait([0; 8]).unwrap();
            assert_eq!(queue.remove(&a).len(), 1);
            assert!(!cancel.is_cancelled(), "b still waits");
            queue.remove(&b);
            assert!(cancel.is_cancelled());
            assert!(queue.waiting().is_empty() && !queue.holds(&a));
            let (_, busy, _) = queue.hold_busy(a, present_of(a, 1), [0; 8]).unwrap();
            queue.remove(&a);
            assert!(busy.is_cancelled(), "a busy space's wait ends with it");
            // Dropped with its connection, the queue cancels its waits too.
            queue.hold(a, present_of(a, 1), true, false);
            let (_, cancel, _) = queue.start_wait([0; 8]).unwrap();
            let (_, busy, _) = queue.hold_busy(b, present_of(b, 2), [0; 8]).unwrap();
            drop(queue);
            assert!(cancel.is_cancelled() && busy.is_cancelled());
        }
    }
}

#[cfg(feature = "ext-libraries")]
impl Driver {
    /// Queues a hold, then sends what may go.
    async fn hold(&mut self, ask: holds::HoldAsk) -> Result<()> {
        use frasil_transport::codes::Service;
        if !self.side.peer_hello.services().contains(&Service::Library) {
            // A peer that keeps no libraries holds nothing: there is
            // nothing to wait for here.
            holds::answer(self.device.device_id(), &ask, Ok(()));
            return Ok(());
        }
        if self.moved.contains(&ask.space) {
            holds::answer(
                self.device.device_id(),
                &ask,
                Err(holds::refused(moved_code())),
            );
            return Ok(());
        }
        let in_flight = self
            .requests
            .values()
            .any(|request| matches!(request, Request::Hold(other) if *other == ask));
        if !in_flight && !self.holds.contains(&ask) {
            self.holds.push(ask);
        }
        self.send_holds().await
    }

    /// Sends each queued `HoldObject` (ext-libraries.md, 2.8 HoldObject)
    /// whose time has come: the connection holds the store right for its
    /// space and, when it presents the source too, the fetch right for it;
    /// and the source's object is not still on its way up from this device.
    async fn send_holds(&mut self) -> Result<()> {
        let mut ready = Vec::new();
        let mut waiting = Vec::new();
        for ask in std::mem::take(&mut self.holds) {
            // A hold names both spaces to the peer: neither may be one it
            // is never shown (ext-unhosted-spaces.md, "The client's rule").
            if !self.shows(ask.space).await || !self.shows(ask.source).await {
                let unhosted = Error::Connection(UNHOSTED_CODE.to_owned());
                holds::answer(self.device.device_id(), &ask, Err(unhosted));
                continue;
            }
            let stores = self
                .spaces
                .get(&ask.space)
                .is_some_and(|attached| attached.rights.contains(&Right::Store));
            let source = self.spaces.get(&ask.source);
            let reads_source = source.is_none_or(|attached| {
                attached.rights.contains(&Right::Fetch)
                    && !attached.uploading.contains(&ask.locator)
                    && !attached
                        .deferred
                        .iter()
                        .any(|(_, waiting)| waiting.contains(&ask.locator))
            });
            if stores && reads_source {
                ready.push(ask);
            } else {
                waiting.push(ask);
            }
        }
        self.holds = waiting;
        for ask in ready {
            let request = self.request(Request::Hold(ask.clone()));
            let message = frasil_libraries::HoldObject::prove(
                request,
                &self.side.binding,
                ask.space.0,
                ask.source.0,
                ask.locator,
                &ask.object_key,
            )
            .encode();
            self.wire.control(&message).await?;
        }
        Ok(())
    }

    /// The peer holds the object for the space: the units that name it go.
    async fn hold_accepted(&mut self, ask: holds::HoldAsk) -> Result<()> {
        holds::answer(self.device.device_id(), &ask, Ok(()));
        self.status().held.insert((ask.space, ask.locator));
        self.uploaded(ask.space, ask.locator).await
    }

    /// A refused hold. One of an object the source has not yet stored at
    /// the peer, while this device uploads it, waits for that upload;
    /// another is the application's.
    async fn hold_refused(&mut self, ask: holds::HoldAsk, code: String) -> Result<()> {
        let uploading = code == "unknown_object"
            && self
                .device
                .stored_object(&ask.source, &ask.locator)
                .await
                .is_some()
            && self
                .spaces
                .get(&ask.source)
                .is_some_and(|attached| !attached.uploaded.contains(&ask.locator));
        if uploading {
            self.holds.push(ask);
            return Ok(());
        }
        holds::answer(self.device.device_id(), &ask, Err(holds::refused(&code)));
        self.status().refused.push((ask.space, code));
        Ok(())
    }
}

/// Holds a device asks of its peers (ext-libraries.md, "Holds"), and who
/// waits for their answers.
#[cfg(feature = "ext-libraries")]
pub(crate) mod holds {
    use frasil_adapter::Locator;
    use frasil_crypto::device::DeviceId;
    use frasil_events::EventId;
    use std::collections::BTreeMap;
    use std::sync::{Mutex, PoisonError};
    use tokio::sync::oneshot;

    /// A peer's answer to a `HoldObject`: accepted, or its refusal
    /// ([`refused`]).
    pub(crate) type Answer = std::result::Result<(), crate::Error>;

    /// A hold's refusal code as the client's error: the library class it
    /// names, or the peer's refusal with the code.
    pub(crate) fn refused(code: &str) -> crate::Error {
        use frasil_base::errors::Class as _;
        match frasil_libraries::LibraryClass::from_wire_name(code) {
            Some(class) => crate::Error::Class(class.name()),
            None => crate::Error::refused_with(code),
        }
    }

    /// A hold to register: the holding space, the source that stores the
    /// object, its locator and its key.
    #[derive(Clone, PartialEq, Eq)]
    pub(crate) struct HoldAsk {
        pub space: EventId,
        pub source: EventId,
        pub locator: Locator,
        pub object_key: [u8; 32],
    }

    impl core::fmt::Debug for HoldAsk {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("HoldAsk")
                .field("space", &self.space)
                .field("source", &self.source)
                .finish_non_exhaustive()
        }
    }

    type Key = (DeviceId, EventId, Locator);
    type Waiters = BTreeMap<Key, Vec<oneshot::Sender<Answer>>>;

    /// Who waits for each device's holds, by its device ID.
    static WAITERS: Mutex<Waiters> = Mutex::new(BTreeMap::new());

    /// The receiver hears the first peer's answer to a hold.
    pub(crate) fn wait(
        device: DeviceId,
        space: EventId,
        locator: Locator,
    ) -> oneshot::Receiver<Answer> {
        let (reply, answer) = oneshot::channel();
        WAITERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry((device, space, locator))
            .or_default()
            .push(reply);
        answer
    }

    /// Hands a peer's answer to whoever waits on the hold.
    pub(crate) fn answer(device: DeviceId, ask: &HoldAsk, answer: Answer) {
        let waiters = WAITERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(device, ask.space, ask.locator))
            .unwrap_or_default();
        for waiter in waiters {
            let _ = waiter.send(answer.clone());
        }
    }
}
