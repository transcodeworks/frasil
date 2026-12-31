//! The silence check of the server binding's WebSocket (transport.md,
//! 3.15, "Keep-alive and silent loss"), against a peer this test stands in
//! for: each WebSocket the device opens runs over an in-memory stream, gets
//! the peer's `PeerHello`, and is then read by the peer, whose WebSocket
//! answers every Ping with a Pong, until the test makes the peer go quiet:
//! it then neither reads nor writes, and the stream stays open. The peer
//! may send Pings of its own at an interval. A test may put a front
//! between the two, which passes bytes each way at a rate it sets, or
//! none, and closes nothing. Every test runs on tokio's paused clock, so
//! the waits are the driver's own and no test waits for them in real time.

use super::{Opened, PeerHandle, Quiet, Redial, Runtime, Silence, Wire, server, start};
use crate::advanced::{AdapterRegistry, Engine, Platform};
use frasil_transport::codes::Service;
use frasil_transport::peer::{Limits, PeerHello};
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Notify, watch};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

const ORIGIN: &str = "https://peer.example";

/// The device's end of a WebSocket to the test peer.
type Socket = WebSocketStream<server::Listening<DuplexStream>>;

/// A message as large as a peer sends: 1 MiB.
const LARGE: usize = 1 << 20;

/// What stands between the device and the peer: it passes bytes each way
/// at a rate in bytes a second, every byte at once with no rate, and none
/// at a rate of zero. It closes nothing.
struct Front {
    to_device: watch::Sender<Option<usize>>,
    to_peer: watch::Sender<Option<usize>>,
}

impl Front {
    fn new() -> Self {
        Self {
            to_device: watch::channel(None).0,
            to_peer: watch::channel(None).0,
        }
    }

    /// The far end of a stream whose near end is `near`.
    fn behind(&self, near: DuplexStream) -> DuplexStream {
        let (middle, far) = tokio::io::duplex(1 << 16);
        let (from_device, to_device) = tokio::io::split(near);
        let (from_peer, to_peer) = tokio::io::split(middle);
        tokio::spawn(carry(from_device, to_peer, self.to_peer.subscribe()));
        tokio::spawn(carry(from_peer, to_device, self.to_device.subscribe()));
        far
    }
}

async fn carry(
    mut from: tokio::io::ReadHalf<DuplexStream>,
    mut to: tokio::io::WriteHalf<DuplexStream>,
    mut rate: watch::Receiver<Option<usize>>,
) {
    let mut buffer = vec![0; 1 << 14];
    loop {
        let limit = *rate.borrow_and_update();
        let most = match limit {
            Some(0) => {
                if rate.changed().await.is_err() {
                    return;
                }
                continue;
            }
            // A tenth of a second's worth at a time.
            Some(rate) => (rate / 10).clamp(1, buffer.len()),
            None => buffer.len(),
        };
        let read = match from.read(&mut buffer[..most]).await {
            Ok(0) | Err(_) => return,
            Ok(read) => read,
        };
        if to.write_all(&buffer[..read]).await.is_err() {
            return;
        }
        if limit.is_some() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// The peer's side of every WebSocket the connection opens.
struct Peer {
    /// How many WebSockets were opened.
    opened: AtomicUsize,
    /// How many Pings the device sent, on any of them.
    pings: AtomicUsize,
    /// While true, the peer neither reads nor writes on any of them.
    quiet: watch::Sender<bool>,
    /// The interval of the peer's own Pings, if it sends any.
    every: Option<Duration>,
    /// What stands between the device and the peer, if anything.
    front: Option<Front>,
    /// Told when the peer is to send a message of [`LARGE`] bytes.
    large: Notify,
}

impl Peer {
    fn new(every: Option<Duration>) -> Arc<Self> {
        Self::with(every, None)
    }

    /// A peer behind a [`Front`].
    fn behind_a_front(every: Option<Duration>) -> Arc<Self> {
        Self::with(every, Some(Front::new()))
    }

    fn with(every: Option<Duration>, front: Option<Front>) -> Arc<Self> {
        Arc::new(Self {
            opened: AtomicUsize::new(0),
            pings: AtomicUsize::new(0),
            quiet: watch::channel(false).0,
            every,
            front,
            large: Notify::new(),
        })
    }

    fn front(&self) -> &Front {
        self.front.as_ref().expect("a peer behind a front")
    }

    fn opened(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }

    fn pings(&self) -> usize {
        self.pings.load(Ordering::SeqCst)
    }

    fn quiet(&self, quiet: bool) {
        self.quiet.send_replace(quiet);
    }

    /// A fresh WebSocket: the device's end, open; the peer's end is served.
    async fn open(self: &Arc<Self>) -> Socket {
        let (device, peer) = tokio::io::duplex(1 << 16);
        let peer = match &self.front {
            Some(front) => front.behind(peer),
            None => peer,
        };
        let (device, peer) = tokio::join!(
            tokio_tungstenite::client_async(
                "wss://peer.example/frasil/p1/connect",
                server::Listening::new(device)
            ),
            tokio_tungstenite::accept_async(peer),
        );
        self.opened.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(self.clone().serve(peer.unwrap()));
        device.unwrap().0
    }

    async fn serve(self: Arc<Self>, mut socket: WebSocketStream<DuplexStream>) {
        let mut quiet = self.quiet.subscribe();
        if quiet.wait_for(|quiet| !*quiet).await.is_err() {
            return;
        }
        let hello = PeerHello::encode(
            &[9; 32],
            &[Service::Relay, Service::Store, Service::Mailbox],
            &Limits::PROTOCOL,
        );
        if socket.send(Message::Binary(hello.into())).await.is_err() {
            return;
        }
        let every = self.every.unwrap_or(Duration::from_secs(1 << 30));
        let mut keepalive = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            if *quiet.borrow_and_update() {
                if quiet.wait_for(|quiet| !*quiet).await.is_err() {
                    return;
                }
                continue;
            }
            tokio::select! {
                // Reading flushes the Pong the WebSocket queued for a Ping.
                frame = socket.next() => match frame {
                    Some(Ok(Message::Ping(_))) => {
                        self.pings.fetch_add(1, Ordering::SeqCst);
                    }
                    Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                    Some(Ok(_)) => {}
                },
                _ = keepalive.tick(), if self.every.is_some() => {
                    if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                        return;
                    }
                }
                // While the device takes it, the peer neither reads nor
                // pings, as a peer that answers a sync does.
                () = self.large.notified() => {
                    if socket.send(Message::Binary(vec![0; LARGE].into())).await.is_err() {
                        return;
                    }
                }
                _ = quiet.changed() => {}
            }
        }
    }
}

fn opened(socket: Socket) -> crate::error::Result<Opened> {
    let heard = socket.get_ref().heard();
    let (sink, http, tx, rx, ended) = server::over(socket, heard, ORIGIN)?;
    Ok(Opened {
        wire: Wire::Server(sink, http),
        channel: frasil_transport::peer::server_channel(ORIGIN),
        tx,
        rx,
        ended,
    })
}

/// A device connected to `peer` over the server binding, presenting no
/// space; a loss opens a fresh WebSocket to the same peer.
async fn connected(peer: &Arc<Peer>) -> (Engine, PeerHandle) {
    let device = Engine::create(
        Platform::memory(),
        &[83; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap()
    .0;
    let to = peer.clone();
    let redial: Redial = Arc::new(move || {
        let peer = to.clone();
        Box::pin(async move { opened(peer.open().await) })
    });
    let first = redial().await.unwrap();
    let handle = start(
        device.clone(),
        first,
        Runtime::Tokio,
        super::origin_acknowledger(ORIGIN),
        Vec::new(),
        Some(redial),
        Vec::new(),
    )
    .await
    .unwrap();
    (device, handle)
}

/// Moves the paused clock to `at` from `start`, in small steps so that every
/// task runs on time.
async fn to(start: tokio::time::Instant, at: Duration) {
    while start.elapsed() < at {
        let left = at.saturating_sub(start.elapsed());
        tokio::time::sleep(left.min(Duration::from_millis(100))).await;
    }
}

fn s(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// Nothing at all from the peer for 45 s: the device sends one Ping. The
/// Pong keeps the transport, and the next Ping comes 45 s after it. A Ping
/// of the peer's own, a frame like any other, moves the next one too.
#[tokio::test(start_paused = true)]
async fn silence_sends_one_ping_and_an_answer_keeps_the_transport() {
    let peer = Peer::new(None);
    let start = tokio::time::Instant::now();
    let (_device, handle) = connected(&peer).await;
    to(start, Duration::from_millis(44_900)).await;
    assert_eq!(peer.pings(), 0, "not before 45 s");
    to(start, Duration::from_millis(45_100)).await;
    assert_eq!(peer.pings(), 1, "one Ping at 45 s");
    to(start, Duration::from_millis(89_900)).await;
    assert_eq!(peer.pings(), 1, "answered: none until 45 s after the Pong");
    to(start, Duration::from_millis(90_100)).await;
    assert_eq!(peer.pings(), 2);
    let status = handle.status();
    assert_eq!((status.losses, status.reconnects), (0, 0));
    assert!(handle.is_reachable());
    assert_eq!(peer.opened(), 1);
    handle.close();
}

/// Nothing at all for 15 s after the Ping: the transport is lost, as one
/// with no close code is, and the connection opens another.
#[tokio::test(start_paused = true)]
async fn nothing_after_the_ping_loses_the_transport_and_another_opens() {
    let peer = Peer::new(None);
    let start = tokio::time::Instant::now();
    let (_device, handle) = connected(&peer).await;
    peer.quiet(true);
    to(start, s(60)).await;
    let status = handle.status();
    assert_eq!(status.losses, 0, "not before the wait after the Ping ends");
    assert!(handle.is_reachable());
    to(start, Duration::from_millis(61_100)).await;
    let status = handle.status();
    assert_eq!(status.losses, 1, "lost once the reader had its last turn");
    assert!(status.reconnecting);
    let why = status.transport_lost.unwrap_or_default();
    assert!(why.contains("after a Ping"), "{why}");
    assert_eq!(status.closed, None);
    assert!(!handle.is_reachable());
    peer.quiet(false);
    tokio::time::timeout(s(600), async {
        while !(peer.opened() == 2 && handle.is_reachable()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("open again");
    let status = handle.status();
    assert_eq!((status.losses, status.reconnects), (1, 1));
    assert_eq!(status.closed, None);
    handle.close();
}

/// A peer that pings every 30 s is never sent a Ping.
#[tokio::test(start_paused = true)]
async fn a_peer_that_pings_every_30_s_is_never_probed() {
    let peer = Peer::new(Some(s(30)));
    let start = tokio::time::Instant::now();
    let (_device, handle) = connected(&peer).await;
    to(start, s(900)).await;
    assert_eq!(peer.pings(), 0);
    assert_eq!(handle.status().losses, 0);
    assert!(handle.is_reachable());
    handle.close();
}

/// A peer whose interval is 120 s is sent one Ping for each 45 s of
/// silence, and the connection stays.
#[tokio::test(start_paused = true)]
async fn a_peer_with_a_long_interval_is_probed_and_stays() {
    let peer = Peer::new(Some(s(120)));
    let start = tokio::time::Instant::now();
    let (_device, handle) = connected(&peer).await;
    to(start, s(599)).await;
    // At 45, 90, 165, 210, 285, 330, 405, 450, 525 and 570: the peer's
    // own Pings at 120, 240, 360 and 480 each move the next one.
    assert_eq!(peer.pings(), 10);
    let status = handle.status();
    assert_eq!((status.losses, status.reconnects), (0, 0));
    assert!(handle.is_reachable());
    handle.close();
}

/// A jump of the clock, as after a suspend, ends nothing by itself: the
/// device sends a Ping, and the Pong keeps the transport. A jump while a
/// Ping waits for its answer sends another, whose answer may come later
/// than the reader's last turn, as while the network comes back.
#[tokio::test(start_paused = true)]
async fn a_jump_of_the_clock_alone_ends_nothing() {
    let peer = Peer::new(None);
    let start = tokio::time::Instant::now();
    let (_device, handle) = connected(&peer).await;
    to(start, s(10)).await;
    tokio::time::advance(s(3_600)).await;
    to(start, s(3_640)).await;
    assert_eq!(peer.pings(), 1, "one Ping after the jump");
    assert_eq!(handle.status().losses, 0);

    // The next Ping, at 3,655 s, 45 s after the Pong, finds the peer
    // quiet; the clock jumps while it waits, and the peer answers 5 s
    // after the jump, past the reader's last turn.
    peer.quiet(true);
    to(start, s(3_660)).await;
    assert_eq!(peer.pings(), 1, "the second Ping is not read yet");
    tokio::time::advance(s(3_600)).await;
    tokio::time::sleep(s(5)).await;
    peer.quiet(false);
    tokio::time::sleep(s(30)).await;
    let status = handle.status();
    assert_eq!((status.losses, status.reconnects), (0, 0));
    assert_eq!(peer.pings(), 3, "the Ping before the jump and one after");
    assert_eq!(peer.opened(), 1);
    assert!(handle.is_reachable());
    handle.close();
}

/// A message that takes a quarter of an hour to arrive whole, at a
/// kilobyte a second, is no silence: every part of it counts as heard, so
/// the device sends no Ping behind it and loses nothing, though the peer
/// neither pings nor reads while it sends.
#[tokio::test(start_paused = true)]
async fn a_message_that_arrives_slowly_is_no_silence() {
    let peer = Peer::behind_a_front(Some(s(30)));
    let start = tokio::time::Instant::now();
    let (_device, handle) = connected(&peer).await;
    to(start, s(10)).await;
    peer.front().to_device.send_replace(Some(1_024));
    peer.large.notify_one();
    to(start, s(900)).await;
    assert_eq!(peer.pings(), 0, "no Ping while bytes arrive");
    let status = handle.status();
    assert_eq!((status.losses, status.reconnects), (0, 0));
    assert!(handle.is_reachable());
    assert_eq!(peer.opened(), 1);
    handle.close();
}

/// The parts of a WebSocket to `peer`, with no connection on it.
async fn parts(peer: &Arc<Peer>) -> (server::Sink, super::Heard, impl Sized) {
    let socket = peer.open().await;
    let heard = socket.get_ref().heard();
    let (sink, http, tx, rx, ended) = server::over(socket, heard.clone(), ORIGIN).unwrap();
    (sink, heard, (http, tx, rx, ended))
}

/// A path that dies under a write larger than the socket's buffer: the
/// write fails once the transport has taken nothing of it, and nothing
/// has arrived, for a minute watched awake. A jump of the clock meanwhile,
/// as after a suspend, counts as two seconds of that minute.
#[tokio::test(start_paused = true)]
async fn a_write_a_dead_path_takes_nothing_of_fails_after_a_minute() {
    let peer = Peer::behind_a_front(None);
    let (mut sink, _heard, _kept) = parts(&peer).await;
    tokio::time::sleep(s(1)).await;
    peer.front().to_peer.send_replace(Some(0));
    peer.front().to_device.send_replace(Some(0));
    let start = tokio::time::Instant::now();
    let error = tokio::time::timeout(s(600), sink.send(&vec![0; LARGE]))
        .await
        .expect("the write ends")
        .unwrap_err();
    let after = start.elapsed();
    assert!(after >= s(60) && after <= s(61), "after {after:?}");
    assert!(error.to_string().contains("nothing arrived"), "{error}");

    let peer = Peer::behind_a_front(None);
    let (mut sink, _heard, _kept) = parts(&peer).await;
    tokio::time::sleep(s(1)).await;
    peer.front().to_peer.send_replace(Some(0));
    peer.front().to_device.send_replace(Some(0));
    let start = tokio::time::Instant::now();
    let jump = async {
        tokio::time::sleep(s(10)).await;
        tokio::time::advance(s(3_600)).await;
    };
    let message = vec![0; LARGE];
    let sending = tokio::time::timeout(s(4_200), sink.send(&message));
    let (sent, ()) = tokio::join!(sending, jump);
    assert!(sent.expect("the write ends").is_err());
    let after = start.elapsed().saturating_sub(s(3_600));
    assert!(after >= s(55) && after <= s(61), "after {after:?} awake");
}

/// A write that a slow path takes a little of at a time lasts as long as
/// it must and does not fail, though nothing arrives meanwhile.
#[tokio::test(start_paused = true)]
async fn a_write_a_slow_path_takes_slowly_does_not_fail() {
    let peer = Peer::behind_a_front(None);
    let (mut sink, _heard, _kept) = parts(&peer).await;
    tokio::time::sleep(s(1)).await;
    peer.front().to_peer.send_replace(Some(1_024));
    let start = tokio::time::Instant::now();
    sink.send(&vec![0; LARGE]).await.unwrap();
    assert!(start.elapsed() >= s(600), "after {:?}", start.elapsed());
}

fn silence(probe: u64, wait: u64) -> Silence {
    Silence::new(super::Heard::new(), (s(probe), s(wait)))
}

/// The check's steps, in milliseconds on the transport's clock.
#[tokio::test(start_paused = true)]
async fn the_silence_check_steps() {
    let mut check = silence(45, 15);
    // Heard at 30 s: look again at 75 s.
    assert_eq!(check.step(45_000, 30_000), Quiet::Again(30_000));
    assert_eq!(check.step(75_000, 30_000), Quiet::Ping);
    check.pinged(75_000);
    assert_eq!(check.step(80_000, 30_000), Quiet::Again(10_000));
    // The wait ends unanswered: the reader's last turn, then the verdict.
    assert_eq!(check.step(90_000, 30_000), Quiet::Again(1_000));
    assert_eq!(check.step(91_000, 30_000), Quiet::Lost);

    // Answered in the reader's last turn: kept, and the next Ping is due
    // 45 s after the answer.
    let mut check = silence(45, 15);
    assert_eq!(check.step(45_000, 0), Quiet::Ping);
    check.pinged(45_000);
    assert_eq!(check.step(60_000, 0), Quiet::Again(1_000));
    assert_eq!(check.step(61_000, 60_500), Quiet::Again(44_500));

    // A timer that fires long after the Ping's wait, as after a suspend:
    // another Ping, never a verdict.
    let mut check = silence(45, 15);
    assert_eq!(check.step(45_000, 0), Quiet::Ping);
    check.pinged(45_000);
    assert_eq!(check.step(3_645_000, 0), Quiet::Ping);
    check.pinged(3_645_000);
    assert_eq!(check.step(3_660_000, 0), Quiet::Again(1_000));
    assert_eq!(check.step(3_661_000, 3_661_000), Quiet::Again(45_000));

    // A timer that fires long after the silence began, as after a
    // suspend: a Ping first.
    let mut check = silence(45, 15);
    assert_eq!(check.step(7_200_000, 0), Quiet::Ping);

    // Waits shorter than the reader's last turn still end in a verdict.
    let mut check = silence(2, 1);
    assert_eq!(check.step(2_000, 0), Quiet::Ping);
    check.pinged(2_000);
    assert_eq!(check.step(3_000, 0), Quiet::Again(1_000));
    assert_eq!(check.step(4_002, 0), Quiet::Lost);
    // A last turn that ends a whole wait late is no verdict either.
    let mut check = silence(45, 15);
    assert_eq!(check.step(45_000, 0), Quiet::Ping);
    check.pinged(45_000);
    assert_eq!(check.step(60_000, 0), Quiet::Again(1_000));
    assert_eq!(check.step(76_000, 0), Quiet::Ping);
}
