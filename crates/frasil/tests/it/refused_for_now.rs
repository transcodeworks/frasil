//! Events a peer refuses for now (peers.md, 2.8 Refusal codes, "An event
//! refused for now"), against a peer this test stands in for: the device's
//! connection runs on a socket whose other end answers as a peer would,
//! and whose timers fire only when the test releases them. Each wait the
//! device draws is read where the connection asks for it, so these tests
//! check the waits' bounds and what is sent after each one without
//! depending on how long anything takes. A peer that holds a child pending
//! on a refused parent, answering nothing for it, gets the child again
//! when it acknowledges the parent, and an event that descends from no
//! refused one only once.
//!
//! A live `frasil-relay` refusing events is `tests/conformance`'s
//! (`client_refused_events`).

use frasil::advanced::peer::socket::{ServerSocket, connect_socket};
use frasil::advanced::peer::{Bare, PeerHandle};
use frasil::advanced::{Connect, Engine, ManualClock, Tasks};
use frasil::{Device, Options, Storage};
use frasil_base::cbor;
use frasil_events::EventId;
use frasil_events::envelope::event_id;
use frasil_store::BoxFuture;
use frasil_transport::codes::{Right, Service};
use frasil_transport::messages::{EventRefused, Granted, Scope, Sync};
use frasil_transport::peer::{Limits, PeerHello};
use frasil_units::messages::{Message, Received, SyncMessage};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

const PEER: &str = "https://peer.example";

/// `Present` and `Sync`.
const PRESENT: u64 = 18;
const SYNC: u64 = 32;

/// How long a test waits for the device to act on what it was sent. It
/// bounds a test that fails; a test that passes never reaches it.
const HANG: Duration = Duration::from_secs(20);

/// A timer the device's connection asked for: it fires when the test
/// releases it.
struct Timer {
    duration: Duration,
    release: Option<oneshot::Sender<()>>,
}

/// The peer this test stands in for.
#[derive(Default)]
struct FakePeer {
    /// The way to the device on its space connection.
    to_device: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
    /// How many more times each event not yet stored is refused, and with
    /// what code.
    refusing: Mutex<Option<(&'static str, usize)>>,
    /// The refusals each event received, per event.
    refusals: Mutex<BTreeMap<EventId, usize>>,
    /// Every event the peer stored and acknowledged.
    stored: Mutex<Vec<EventId>>,
    /// How many times each event arrived.
    sent: Mutex<BTreeMap<EventId, usize>>,
    /// Refuses, with this code and this many times each, only the events
    /// at these places in `arrived`.
    refusing_at: Mutex<Option<(&'static str, std::ops::Range<usize>, usize)>>,
    /// The distinct events that arrived since `refusing_at` was set, in
    /// the order each first arrived.
    arrived: Mutex<Vec<EventId>>,
    /// Whether an event whose parents it has not all stored is held
    /// pending, answered nothing.
    holds_pending: Mutex<bool>,
    /// Every timer the connection asked for, in order.
    timers: Mutex<Vec<Timer>>,
}

impl FakePeer {
    fn send(&self, message: Vec<u8>) {
        if let Some(to_device) = self.to_device.lock().unwrap().as_ref() {
            let _ = to_device.send(message);
        }
    }

    /// Refuses each event that arrives from now on with `code`, `times`
    /// times, and stores it after that.
    fn refuse(&self, code: &'static str, times: usize) {
        *self.refusing.lock().unwrap() = Some((code, times));
    }

    /// Of the distinct events that arrive from now on, stores the first
    /// `skip`, refuses the next `events` with `code`, `times` times each,
    /// and stores the others.
    fn refuse_after(&self, skip: usize, code: &'static str, events: usize, times: usize) {
        self.arrived.lock().unwrap().clear();
        *self.refusing_at.lock().unwrap() = Some((code, skip..skip + events, times));
    }

    /// The distinct events that arrived since [`FakePeer::refuse_after`],
    /// in the order each first arrived.
    fn arrived(&self) -> Vec<EventId> {
        self.arrived.lock().unwrap().clone()
    }

    /// Holds an event whose parents it has not all stored pending, and
    /// answers nothing for it, as a peer does (peers.md, 3.2 Storing an
    /// event, "Pending"); the same event sent again once they are stored
    /// is stored and acknowledged.
    fn hold_pending(&self) {
        *self.holds_pending.lock().unwrap() = true;
    }

    /// How many times each event arrived.
    fn sent(&self) -> BTreeMap<EventId, usize> {
        self.sent.lock().unwrap().clone()
    }

    fn refusals(&self) -> BTreeMap<EventId, usize> {
        self.refusals.lock().unwrap().clone()
    }

    fn refused(&self) -> usize {
        self.refusals().values().sum()
    }

    fn timers(&self) -> usize {
        self.timers.lock().unwrap().len()
    }

    /// The timers asked for from `from` on, by duration.
    fn timers_since(&self, from: usize) -> Vec<Duration> {
        self.timers.lock().unwrap()[from..]
            .iter()
            .map(|timer| timer.duration)
            .collect()
    }

    /// Fires the timers asked for from `from` on.
    fn release_since(&self, from: usize) {
        for timer in &mut self.timers.lock().unwrap()[from..] {
            if let Some(release) = timer.release.take() {
                let _ = release.send(());
            }
        }
    }

    /// Takes one message from the device: grants a present, and refuses
    /// or stores each event.
    fn take(&self, message: &[u8]) {
        let Ok(value) = cbor::decode(message) else {
            return;
        };
        let Ok(map) = value.as_map() else {
            return;
        };
        match map.get(&0).and_then(|v| v.as_unsigned().ok()) {
            Some(PRESENT) => {
                let request = map.get(&1).and_then(|v| v.as_unsigned().ok());
                self.send(
                    Granted {
                        request: request.unwrap_or_default(),
                        rights: vec![Right::Fetch, Right::Live, Right::Store],
                        transfer_token: Some([9; 32]),
                    }
                    .encode(),
                );
            }
            Some(SYNC) => {
                let Some(inner) = map.get(&2).and_then(|v| v.as_bytes().ok()) else {
                    return;
                };
                if let Ok(Received::Message(SyncMessage {
                    space,
                    message: Message::Events { events },
                })) = SyncMessage::read(inner)
                {
                    for signed in events {
                        self.event(space, &signed);
                    }
                }
            }
            _ => {}
        }
    }

    fn event(&self, space: EventId, signed: &[u8]) {
        let Some(id) = cbor::decode(signed)
            .ok()
            .and_then(|value| value.as_array().ok().map(<[_]>::to_vec))
            .and_then(|parts| parts.first().and_then(|e| e.as_bytes().ok().map(event_id)))
        else {
            return;
        };
        *self.sent.lock().unwrap().entry(id).or_default() += 1;
        let refusing_at = self.refusing_at.lock().unwrap().clone();
        if let Some((code, places, times)) = refusing_at {
            let place = {
                let mut arrived = self.arrived.lock().unwrap();
                arrived.iter().position(|a| *a == id).unwrap_or_else(|| {
                    arrived.push(id);
                    arrived.len() - 1
                })
            };
            if places.contains(&place) {
                let mut refusals = self.refusals.lock().unwrap();
                let refused = refusals.entry(id).or_default();
                if *refused < times {
                    *refused += 1;
                    drop(refusals);
                    self.send(
                        EventRefused {
                            space: space.0,
                            event: id.0,
                            code: code.to_owned(),
                        }
                        .encode(),
                    );
                    return;
                }
            }
        }
        let refusing = *self.refusing.lock().unwrap();
        if let Some((code, times)) = refusing {
            let mut refusals = self.refusals.lock().unwrap();
            let refused = refusals.entry(id).or_default();
            if *refused < times {
                *refused += 1;
                drop(refusals);
                self.send(
                    EventRefused {
                        space: space.0,
                        event: id.0,
                        code: code.to_owned(),
                    }
                    .encode(),
                );
                return;
            }
        }
        if *self.holds_pending.lock().unwrap() {
            let stored = self.stored.lock().unwrap();
            let parents = frasil_events::decode(signed)
                .map(|event| event.parents().to_vec())
                .unwrap_or_default();
            if !parents.iter().all(|parent| stored.contains(parent)) {
                return;
            }
        }
        self.stored.lock().unwrap().push(id);
        self.send(
            Sync {
                scope: Scope::Space(space.0),
                message: SyncMessage {
                    space,
                    message: Message::Ack { heads: vec![id] },
                }
                .encode(),
            }
            .encode(),
        );
    }
}

/// The space connection's socket, whose other end is the fake peer.
struct FakeSocket {
    peer: Arc<FakePeer>,
    from_peer: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

impl FakeSocket {
    fn open(peer: &Arc<FakePeer>) -> Arc<dyn ServerSocket> {
        let (to_device, from_peer) = mpsc::unbounded_channel();
        let _ = to_device.send(PeerHello::encode(
            &[1; 32],
            &[Service::Relay, Service::Store],
            &Limits::PROTOCOL,
        ));
        *peer.to_device.lock().unwrap() = Some(to_device);
        Arc::new(Self {
            peer: peer.clone(),
            from_peer: tokio::sync::Mutex::new(from_peer),
        })
    }
}

impl ServerSocket for FakeSocket {
    fn send<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<(), String>> {
        self.peer.take(message);
        Box::pin(async { Ok(()) })
    }

    fn receive(&self) -> BoxFuture<'_, Result<Vec<u8>, String>> {
        Box::pin(async {
            self.from_peer
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| "closed".to_owned())
        })
    }

    fn close(&self) {}

    fn request<'a>(
        &'a self,
        _method: &'a str,
        _url: &'a str,
        _authorization: &'a str,
        _body: Option<&'a [u8]>,
        _abort: &'a frasil::advanced::peer::socket::Cancel,
    ) -> BoxFuture<'a, Result<(u16, Vec<u8>), String>> {
        Box::pin(async { Err("no HTTP here".to_owned()) })
    }

    fn spawn(&self, task: BoxFuture<'static, ()>) {
        tokio::spawn(task);
    }

    /// A timer that fires when the test releases it, and never otherwise.
    fn sleep(&self, duration: Duration) -> BoxFuture<'static, ()> {
        let (release, released) = oneshot::channel();
        self.peer.timers.lock().unwrap().push(Timer {
            duration,
            release: Some(release),
        });
        Box::pin(async move {
            if released.await.is_err() {
                std::future::pending::<()>().await;
            }
        })
    }
}

/// The application's connector: the space connection reaches the fake
/// peer. The device opens no other here.
struct FakeConnect(Arc<FakePeer>);

impl Connect for FakeConnect {
    fn connect(
        &self,
        engine: Engine,
        url: String,
        spaces: Vec<EventId>,
    ) -> BoxFuture<'static, frasil::Result<PeerHandle>> {
        let socket = FakeSocket::open(&self.0);
        Box::pin(async move { connect_socket(&engine, &url, socket, spaces).await })
    }

    fn bare(&self, _engine: Engine, _url: String) -> BoxFuture<'static, frasil::Result<Bare>> {
        Box::pin(async {
            Err(frasil::Error::Unsupported(
                "no other connection to this peer",
            ))
        })
    }
}

/// A device's tasks that run no background upkeep.
struct NoUpkeep;

impl Tasks for NoUpkeep {
    fn spawn(&self, task: BoxFuture<'static, ()>) {
        drop(task);
    }

    fn sleep(&self, _duration: Duration) -> BoxFuture<'static, ()> {
        Box::pin(std::future::pending())
    }
}

/// Polls `done` until it holds, failing the test after [`HANG`].
async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + HANG;
    while !done().await {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A device connected to the fake peer, with a space the peer stored.
async fn connected(peer: &Arc<FakePeer>) -> (Device, frasil::Space, frasil::Peer) {
    let options = Options::new()
        .never_restored()
        .clock(Arc::new(ManualClock::new(1_000, Some(1_800_000_000))))
        .tasks(Arc::new(NoUpkeep))
        .connect_with(Arc::new(FakeConnect(peer.clone())));
    let device = Device::open_with(Storage::Memory, &[7; 32], options)
        .await
        .unwrap();
    let space = device.create_space().await.unwrap();
    let link = device.connect(PEER).await.unwrap();
    until("the space is stored", async || space.is_durable().await).await;
    (device, space, link)
}

/// Makes a change, refused by the peer with `code` `times` times per
/// event, and checks each wait the device draws before it sends the change
/// again: one per refusal, uniform under a bound of one second that doubles
/// at each refusal to 30 seconds, and the change sent again once that wait
/// is over and not before. The change is not durable until the peer stores
/// it, and the connection stays up throughout.
async fn refused_then_stored(code: &'static str, times: usize) {
    let peer = Arc::new(FakePeer::default());
    let (device, space, link) = connected(&peer).await;
    peer.refuse(code, times);
    let mut timers = peer.timers();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "hello"))
        .await
        .unwrap();
    until("the peer refuses the change", async || peer.refused() > 0).await;
    let events = peer.refusals().len();
    for round in 0..times {
        let refused = events * (round + 1);
        until("each event of the change is refused", async || {
            link.status().refused_changes >= refused
        })
        .await;
        assert_eq!(peer.refused(), refused, "{code}: sent once per wait");
        assert!(peer.refusals().values().all(|&n| n == round + 1));
        let bound = Duration::from_secs(1 << round.min(5)).min(Duration::from_secs(30));
        let waits = peer.timers_since(timers);
        assert_eq!(
            waits.len(),
            events,
            "{code}: one wait per refused event, at refusal {round}: {waits:?}"
        );
        for wait in waits {
            assert!(
                wait <= bound,
                "{code}: wait {wait:?} at refusal {round} over {bound:?}"
            );
        }
        assert!(!space.is_durable().await, "{code}: refused, so not durable");
        assert!(link.status().connected, "{code}: the connection stays up");
        // Nothing is sent again until a wait is over.
        tokio::task::yield_now().await;
        assert_eq!(peer.refused(), refused, "{code}: sent before its wait");
        let at = timers;
        timers = peer.timers();
        peer.release_since(at);
    }
    until("the change is stored once sent again", async || {
        space.is_durable().await
    })
    .await;
    assert!(peer.refusals().values().all(|&n| n == times));
    assert!(link.status().connected);
    device.close().await.unwrap();
}

/// A change the peer refuses `busy` is kept and sent again by itself, after
/// waits whose bounds double, until the peer stores it.
#[tokio::test]
async fn a_change_refused_busy_is_sent_again_after_each_wait() {
    refused_then_stored("busy", 7).await;
}

/// The same holds for `rate_limited`.
#[tokio::test]
async fn a_change_refused_rate_limited_is_sent_again_after_each_wait() {
    refused_then_stored("rate_limited", 3).await;
}

/// A change of seven events in a chain, each of which the peer holds
/// pending while a parent is not stored, answering nothing for it. The
/// peer stores the first two and refuses the next `refused` `rate_limited`
/// once each. Once a refused event is stored, the events that name it as a
/// parent go again, and so on down the chain: the change becomes durable;
/// the first two, which descend from no refused event, are sent once; and
/// no other event is sent more than twice beyond its refusals, however
/// many others were refused.
#[tokio::test]
async fn the_events_a_peer_held_pending_on_a_refused_one_go_again_once() {
    const BEFORE: usize = 2;
    for refused in [1, 2, 5] {
        let peer = Arc::new(FakePeer::default());
        let (device, space, link) = connected(&peer).await;
        peer.hold_pending();
        peer.refuse_after(BEFORE, "rate_limited", refused, 1);
        let note = space.create_document().unwrap();
        for word in ["g", "f", "e", "d", "c", "b", "a"] {
            note.edit(|doc| doc.get_text("body").insert(0, word))
                .await
                .unwrap();
        }
        until("the peer refuses them", async || {
            peer.refusals().len() == refused
        })
        .await;
        let deadline = tokio::time::Instant::now() + HANG;
        let mut released = 0;
        while !space.is_durable().await {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{refused} refused: the change becomes durable"
            );
            let timers = peer.timers();
            peer.release_since(released);
            released = timers;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let refusals = peer.refusals();
        let arrived = peer.arrived();
        // One event per edit, and the key-set and feature statement units
        // the first comes with (crypto.md, 2.7 Key sets; units.md, 3.11
        // "Feature statements").
        assert_eq!(
            arrived.len(),
            BEFORE + 7,
            "{refused} refused: one event per edit, and the statements"
        );
        let before = &arrived[..BEFORE];
        assert!(before.iter().all(|event| !refusals.contains_key(event)));
        let sent = peer.sent();
        for event in &arrived {
            let times = sent[event];
            let limit = if before.contains(event) {
                1
            } else {
                refusals.get(event).copied().unwrap_or(0) + 2
            };
            assert!(
                times <= limit,
                "{refused} refused: an event sent {times} times, over {limit}"
            );
        }
        assert!(link.status().connected);
        device.close().await.unwrap();
    }
}
