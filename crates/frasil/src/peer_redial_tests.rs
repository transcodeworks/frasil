//! A device-to-peer connection whose transport is lost, against a peer this
//! test stands in for (transport.md, "Connecting again after a loss"): each
//! socket the device opens gets the peer's `PeerHello`, and the test grants,
//! drops a socket with no close code, closes it with a code, or answers the
//! next one with a `PeerHello` of another revision. Every test runs on
//! tokio's paused clock, so the waits are the driver's own and no test
//! waits for them in real time.

use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::peer::socket::{Cancel, ServerSocket, connect_socket};
use crate::peer::{CONNECTION_ENDED, MailboxAsk, PeerHandle};
use frasil_store::BoxFuture;
use frasil_transport::codes::{Right, Service};
use frasil_transport::messages::Granted;
use frasil_transport::peer::{Limits, PeerHello, REVISION};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

/// What one socket's reader gets next: a message, or the socket's end.
type FromPeer = Result<Vec<u8>, String>;

/// The way to a socket's reader, and the close code it ends with.
type Line = (mpsc::UnboundedSender<FromPeer>, Arc<Mutex<Option<u16>>>);

/// The peer's side of every socket the connection opens.
struct Peer {
    /// How many sockets were opened.
    opened: Mutex<usize>,
    /// The way to the newest socket's reader, and its close code.
    current: Mutex<Option<Line>>,
    /// Whether the next socket's `PeerHello` names another revision.
    other_revision: AtomicBool,
    /// Whether a socket can be opened again at all.
    reopens: bool,
    /// While false, an attempt to open a socket again waits.
    dials: watch::Sender<bool>,
    /// How many of the next attempts to open a socket again fail.
    failing: AtomicUsize,
    /// Every message the device sent, on any socket.
    sent: Mutex<Vec<Vec<u8>>>,
}

/// One socket of the connection.
struct Socket {
    peer: Arc<Peer>,
    from_peer: tokio::sync::Mutex<mpsc::UnboundedReceiver<FromPeer>>,
    code: Arc<Mutex<Option<u16>>>,
}

impl Peer {
    fn new(reopens: bool) -> Arc<Self> {
        Arc::new(Self {
            opened: Mutex::new(0),
            current: Mutex::new(None),
            other_revision: AtomicBool::new(false),
            reopens,
            dials: watch::channel(true).0,
            failing: AtomicUsize::new(0),
            sent: Mutex::new(Vec::new()),
        })
    }

    /// A fresh socket, whose first message is the peer's `PeerHello`.
    fn open(self: &Arc<Self>) -> Arc<Socket> {
        let (to_device, from_peer) = mpsc::unbounded_channel();
        let mut hello = PeerHello::encode(
            &[9; 32],
            &[
                Service::Relay,
                Service::Store,
                Service::Mailbox,
                Service::Library,
            ],
            &Limits::PROTOCOL,
        );
        if self.other_revision.load(Ordering::SeqCst) {
            let mut value = frasil_base::cbor::decode(&hello).unwrap();
            if let frasil_base::cbor::Value::Map(map) = &mut value {
                map.insert(5, frasil_base::cbor::Value::Unsigned(REVISION + 1));
            }
            hello = value.encode();
        }
        let _ = to_device.send(Ok(hello));
        let code = Arc::new(Mutex::new(None));
        *self.current.lock().unwrap() = Some((to_device, code.clone()));
        *self.opened.lock().unwrap() += 1;
        Arc::new(Socket {
            peer: self.clone(),
            from_peer: tokio::sync::Mutex::new(from_peer),
            code,
        })
    }

    fn opened(&self) -> usize {
        *self.opened.lock().unwrap()
    }

    /// Sends the newest socket a message.
    fn send(&self, message: FromPeer) {
        if let Some((to_device, _)) = self.current.lock().unwrap().as_ref() {
            let _ = to_device.send(message);
        }
    }

    /// A `Granted` on the newest socket: what makes a transport one that
    /// progressed.
    fn grant(&self) {
        self.send(Ok(Granted {
            request: 0,
            rights: vec![Right::Fetch],
            transfer_token: None,
        }
        .encode()));
    }

    /// The newest socket ends with no close code: it is lost.
    fn cut(&self) {
        self.send(Err("reset by the test".into()));
    }

    /// The newest socket ends with a WebSocket close code.
    fn close_with(&self, code: u16) {
        if let Some((_, slot)) = self.current.lock().unwrap().as_ref() {
            *slot.lock().unwrap() = Some(code);
        }
        self.send(Err(format!("closed with {code}")));
    }

    /// Whether any message the device sent carries `bytes`.
    fn carried(&self, bytes: &[u8]) -> bool {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .any(|message| message.windows(bytes.len()).any(|at| at == bytes))
    }
}

impl ServerSocket for Socket {
    fn send<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<(), String>> {
        self.peer.sent.lock().unwrap().push(message.to_vec());
        Box::pin(async { Ok(()) })
    }

    fn receive(&self) -> BoxFuture<'_, Result<Vec<u8>, String>> {
        Box::pin(async {
            self.from_peer
                .lock()
                .await
                .recv()
                .await
                .unwrap_or_else(|| Err("closed".to_owned()))
        })
    }

    fn close(&self) {}

    fn request<'a>(
        &'a self,
        _method: &'a str,
        _url: &'a str,
        _authorization: &'a str,
        _body: Option<&'a [u8]>,
        _abort: &'a Cancel,
    ) -> BoxFuture<'a, Result<(u16, Vec<u8>), String>> {
        Box::pin(async { Err("no HTTP here".to_owned()) })
    }

    fn spawn(&self, task: BoxFuture<'static, ()>) {
        tokio::spawn(task);
    }

    fn sleep(&self, duration: Duration) -> BoxFuture<'static, ()> {
        Box::pin(tokio::time::sleep(duration))
    }

    fn close_code(&self) -> Option<u16> {
        *self.code.lock().unwrap()
    }

    fn reopen(&self) -> Option<BoxFuture<'static, Result<Arc<dyn ServerSocket>, String>>> {
        if !self.peer.reopens {
            return None;
        }
        let peer = self.peer.clone();
        Some(Box::pin(async move {
            let mut dials = peer.dials.subscribe();
            let _ = dials.wait_for(|open| *open).await;
            let fails = peer
                .failing
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if fails {
                return Err("refused by the test".to_owned());
            }
            let socket: Arc<dyn ServerSocket> = peer.open();
            Ok(socket)
        }))
    }
}

async fn engine() -> Engine {
    Engine::create(
        Platform::memory(),
        &[83; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap()
    .0
}

/// A device connected to `peer`, presenting no space.
async fn connected(peer: &Arc<Peer>) -> (Engine, PeerHandle) {
    let device = engine().await;
    let handle = connect_socket(&device, "https://peer.example", peer.open(), Vec::new())
        .await
        .unwrap();
    (device, handle)
}

/// Waits, on the paused clock, until `check` holds: at most ten minutes of
/// it, far beyond every wait of the driver's.
async fn until(mut check: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(600), async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("within ten minutes of the paused clock");
}

/// The bound of the wait before the newest attempt.
fn bound(handle: &PeerHandle) -> u64 {
    handle
        .status()
        .reconnect_wait
        .expect("a wait was drawn")
        .0
        .as_secs()
}

/// A transport lost with no close code, or with a message that does not
/// read, is followed by another on the same connection: nothing ends it,
/// and the status says it was lost, then that it runs again.
#[tokio::test(start_paused = true)]
async fn a_lost_transport_is_followed_by_another_on_the_same_connection() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    peer.dials.send_replace(false);
    peer.cut();
    until(|| handle.status().reconnecting).await;
    let status = handle.status();
    assert_eq!(status.closed, None);
    assert_eq!(status.transport_lost.as_deref(), Some("reset by the test"));
    assert_eq!(status.losses, 1);
    assert!(status.granted.is_empty());
    assert!(!handle.is_reachable());
    peer.dials.send_replace(true);
    until(|| peer.opened() == 2 && !handle.status().reconnecting).await;
    let status = handle.status();
    assert_eq!((status.reconnects, status.losses), (1, 1));
    assert_eq!(status.transport_lost, None);
    assert_eq!(status.closed, None);
    assert!(handle.is_reachable());

    // A message that does not read is a loss too.
    peer.send(Ok(vec![0xff, 0x00]));
    until(|| peer.opened() == 3 && !handle.status().reconnecting).await;
    let status = handle.status();
    assert_eq!((status.reconnects, status.losses), (2, 2));
    assert_eq!(status.closed, None);
    handle.close();
    until(|| handle.is_closed()).await;
}

/// Transports the peer grants on and drops at once do not hold: the bound
/// doubles at each loss, from `reconnect_wait` to `reconnect_wait_cap`.
#[tokio::test(start_paused = true)]
async fn the_wait_grows_across_transports_granted_then_dropped() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    let mut bounds = Vec::new();
    for opened in 2..=7 {
        // The grant reaches the driver before the end, on the same reader.
        peer.grant();
        peer.cut();
        until(|| peer.opened() == opened && !handle.status().reconnecting).await;
        bounds.push(bound(&handle));
    }
    assert_eq!(bounds, [5, 10, 20, 40, 60, 60]);
    assert_eq!(handle.status().reconnect_attempts, 6, "no attempt failed");
    handle.close();
}

/// The bound starts over only after a transport the peer granted on served
/// for `reconnect_wait_cap`: one that served as long with no grant, or that
/// was granted and lost a second short of it, doubles it.
#[tokio::test(start_paused = true)]
async fn the_wait_starts_over_after_a_minute_of_service() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    let mut opened = 1;
    let mut lose = async |grant: bool, served: u64| {
        if grant {
            peer.grant();
        }
        tokio::time::sleep(Duration::from_secs(served)).await;
        peer.cut();
        opened += 1;
        let expected = opened;
        until(|| peer.opened() == expected && !handle.status().reconnecting).await;
        bound(&handle)
    };
    assert_eq!(lose(true, 0).await, 5);
    assert_eq!(lose(true, 0).await, 10);
    assert_eq!(lose(true, 0).await, 20);
    assert_eq!(lose(true, 61).await, 5, "granted, and served for a minute");
    assert_eq!(lose(true, 0).await, 10);
    assert_eq!(lose(false, 61).await, 20, "served a minute with no grant");
    assert_eq!(lose(true, 59).await, 40, "granted, lost before the minute");
    assert_eq!(lose(true, 61).await, 5);
    handle.close();
}

/// After a loss, a close code other than `reconnect` on the next transport
/// ends the connection, and nothing is dialed again.
#[tokio::test(start_paused = true)]
async fn another_close_code_after_a_loss_ends_the_connection() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    peer.cut();
    until(|| peer.opened() == 2 && !handle.status().reconnecting).await;
    peer.close_with(frasil_transport::Code::UnsupportedVersion.websocket());
    until(|| handle.is_closed()).await;
    let why = handle.status().closed.unwrap();
    assert!(why.contains("unsupported_version"), "{why}");
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(peer.opened(), 2);
    assert!(!handle.status().reconnecting);
}

/// After a loss, a `PeerHello` of another revision on the next transport
/// ends the connection as one of another revision.
#[tokio::test(start_paused = true)]
async fn a_refused_peer_hello_after_a_loss_ends_the_connection() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    peer.other_revision.store(true, Ordering::SeqCst);
    peer.cut();
    until(|| handle.is_closed()).await;
    let why = handle.status().closed.unwrap();
    assert!(crate::peer::is_other_revision(&why), "{why}");
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(peer.opened(), 2, "the first and the refused one");
}

/// The device's close while the connection waits to dial again ends it,
/// and the dial never comes.
#[tokio::test(start_paused = true)]
async fn closing_while_away_ends_the_connection() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    peer.dials.send_replace(false);
    peer.cut();
    until(|| handle.status().reconnecting).await;
    handle.close();
    until(|| handle.is_closed()).await;
    let status = handle.status();
    assert_eq!(status.closed.as_deref(), Some("closed by the device"));
    assert!(!status.reconnecting);
    assert_eq!(status.transport_lost, None, "ended, not connecting again");
    peer.dials.send_replace(true);
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(peer.opened(), 1);
}

/// The device's close while an attempt to open a transport again is under
/// way ends the connection too, and that attempt opens nothing.
#[tokio::test(start_paused = true)]
async fn closing_while_a_dial_is_under_way_ends_the_connection() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    peer.dials.send_replace(false);
    peer.cut();
    until(|| handle.status().reconnect_attempts == 1).await;
    assert!(handle.status().reconnecting);
    handle.close();
    until(|| handle.is_closed()).await;
    assert_eq!(
        handle.status().closed.as_deref(),
        Some("closed by the device")
    );
    peer.dials.send_replace(true);
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(peer.opened(), 1);
    assert_eq!(handle.status().reconnect_attempts, 1);
}

/// An attempt that fails doubles the bound and is followed by another, for
/// as long as it takes: nothing ends the connection, and a transport lost
/// right after goes on from the bound the attempts reached.
#[tokio::test(start_paused = true)]
async fn an_attempt_that_fails_doubles_the_wait_and_another_follows() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    peer.failing.store(3, Ordering::SeqCst);
    peer.cut();
    until(|| peer.opened() == 2 && !handle.status().reconnecting).await;
    let status = handle.status();
    assert_eq!(status.closed, None);
    assert_eq!(status.reconnect_attempts, 4, "three failed, one opened");
    assert_eq!((status.losses, status.reconnects), (1, 1));
    assert_eq!(bound(&handle), 40, "5, 10 and 20 before it");
    peer.grant();
    peer.cut();
    until(|| peer.opened() == 3 && !handle.status().reconnecting).await;
    assert_eq!(bound(&handle), 60);
    handle.close();
}

/// An attempt that opens nothing within its deadline is one that failed:
/// the next follows, and the connection goes on once one opens.
#[tokio::test(start_paused = true)]
async fn a_dial_that_does_not_complete_is_followed_by_another() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    peer.dials.send_replace(false);
    peer.cut();
    until(|| handle.status().reconnect_attempts == 3).await;
    let status = handle.status();
    assert!(status.reconnecting);
    assert_eq!(status.closed, None);
    assert_eq!(bound(&handle), 20, "two attempts gave up before it");
    assert_eq!(peer.opened(), 1);
    peer.dials.send_replace(true);
    until(|| peer.opened() == 2 && !handle.status().reconnecting).await;
    assert_eq!(handle.status().losses, 1);
    handle.close();
}

/// A `reconnect` close keeps its own rule after losses: the bound starts
/// over once the peer granted on the transport, however short it served,
/// doubles when it did not, and the connection is not counted lost
/// meanwhile.
#[tokio::test(start_paused = true)]
async fn a_reconnect_close_after_losses_follows_the_reconnect_rule() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    let reconnect = frasil_transport::Code::Reconnect.websocket();
    for (opened, expected) in [(2, 5), (3, 10)] {
        peer.grant();
        peer.cut();
        until(|| peer.opened() == opened && !handle.status().reconnecting).await;
        assert_eq!(bound(&handle), expected);
    }
    peer.grant();
    peer.dials.send_replace(false);
    peer.close_with(reconnect);
    until(|| handle.status().reconnecting).await;
    let status = handle.status();
    assert_eq!(status.transport_lost, None);
    assert_eq!(status.losses, 2);
    assert!(handle.is_reachable(), "back in a moment");
    peer.dials.send_replace(true);
    until(|| peer.opened() == 4 && !handle.status().reconnecting).await;
    assert_eq!(bound(&handle), 5, "granted, then asked to reconnect");
    peer.close_with(reconnect);
    until(|| peer.opened() == 5 && !handle.status().reconnecting).await;
    assert_eq!(bound(&handle), 10, "asked to reconnect before any grant");
    assert_eq!(handle.status().losses, 2);
    handle.close();
}

/// A connection over a socket that does not open again ends with the
/// loss, not with `reconnect`.
#[tokio::test(start_paused = true)]
async fn a_socket_that_does_not_open_again_ends_with_its_loss() {
    let peer = Peer::new(false);
    let (_device, handle) = connected(&peer).await;
    peer.cut();
    until(|| handle.is_closed()).await;
    assert_eq!(handle.status().closed.as_deref(), Some("reset by the test"));
    assert_eq!(peer.opened(), 1);
}

/// While the connection is away after a loss, a mailbox message is
/// answered at once that the connection ended, and a space attached
/// meanwhile is presented on the next transport.
#[tokio::test(start_paused = true)]
async fn commands_while_away_wait_for_the_next_transport_and_mailboxes_do_not() {
    let peer = Peer::new(true);
    let (device, handle) = connected(&peer).await;
    let space = device.create_space().await.unwrap();
    peer.dials.send_replace(false);
    peer.cut();
    until(|| handle.status().reconnecting).await;
    // No attempt opens a socket meanwhile, so only the connection itself
    // can answer.
    let answer = tokio::time::timeout(
        Duration::from_secs(1),
        handle.mailbox(MailboxAsk::Collect {
            address: [4; 32],
            after: None,
        }),
    )
    .await
    .expect("answered at once");
    assert_eq!(answer, Err(CONNECTION_ENDED.to_owned()));
    assert_eq!(peer.opened(), 1, "answered while away");
    for _ in 0..3 {
        handle.attach(space);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!peer.carried(&space.0), "nothing goes while away");
    peer.dials.send_replace(true);
    until(|| peer.opened() == 2 && peer.carried(&space.0)).await;
    handle.close();
}

/// A mailbox message that waits for its space's store right when the
/// transport is lost is answered that the connection ended: it does not
/// wait for a transport that may be long in coming.
#[cfg(feature = "ext-invite-links")]
#[tokio::test(start_paused = true)]
async fn a_mailbox_message_waiting_for_a_store_right_is_answered_at_a_loss() {
    let peer = Peer::new(true);
    let (device, handle) = connected(&peer).await;
    let handle = Arc::new(handle);
    let space = device.create_space().await.unwrap();
    let asking = handle.clone();
    let answer = tokio::spawn(async move {
        asking
            .mailbox(MailboxAsk::DropPut {
                space,
                address: [5; 32],
                drop: vec![1, 2, 3],
                lifetime: 60,
            })
            .await
    });
    // The space is presented for the message, and nothing grants it.
    until(|| peer.carried(&space.0)).await;
    assert!(!answer.is_finished());
    peer.dials.send_replace(false);
    peer.cut();
    let answer = tokio::time::timeout(Duration::from_secs(600), answer)
        .await
        .expect("answered while away")
        .unwrap();
    assert_eq!(answer, Err(CONNECTION_ENDED.to_owned()));
    assert_eq!(peer.opened(), 1);
    handle.close();
}

/// A connection the device closed stays open while a `LibraryAttach` is
/// under way (ext-libraries.md, 3.3 Attaching). A transport lost meanwhile
/// ends it as closed by the device: it is not opened again.
#[cfg(feature = "ext-libraries")]
#[tokio::test(start_paused = true)]
async fn a_loss_after_the_device_closed_ends_the_connection() {
    use frasil_libraries::{Issuer, LibraryId, Purpose};
    let peer = Peer::new(true);
    let (device, handle) = connected(&peer).await;
    let space = device.create_space().await.unwrap();
    let ticket = Issuer::from_seed(&[7; 32])
        .issue_with(
            &LibraryId::new("library").unwrap(),
            Purpose::Create,
            1_000,
            2_000,
            [6; 16],
        )
        .unwrap();
    let _answer = crate::peer::library::hold(device.device_id(), space, ticket.clone());
    handle.attach(space);
    handle.library(space);
    until(|| peer.carried(&ticket)).await;
    handle.close();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!handle.is_closed(), "open for the attach under way");
    peer.cut();
    until(|| handle.is_closed()).await;
    let status = handle.status();
    assert_eq!(status.closed.as_deref(), Some("closed by the device"));
    assert!(!status.reconnecting);
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(peer.opened(), 1);
}

/// The drawn wait before the newest attempt.
fn drawn(handle: &PeerHandle) -> Duration {
    handle.status().reconnect_wait.expect("a wait was drawn").1
}

/// Loses transports the peer granted on, each with no close code, or
/// closes them with `reconnect` when `reconnect`, until the wait drawn
/// after one is at least a second long; returns while the connection waits
/// it out.
async fn away_for_a_while(peer: &Arc<Peer>, handle: &PeerHandle, reconnect: bool) {
    loop {
        let (opened, attempts) = (peer.opened(), handle.status().reconnect_attempts);
        peer.grant();
        if reconnect {
            peer.close_with(frasil_transport::Code::Reconnect.websocket());
        } else {
            peer.cut();
        }
        until(|| handle.status().reconnecting || peer.opened() > opened).await;
        let status = handle.status();
        if status.reconnecting
            && status.reconnect_attempts == attempts
            && drawn(handle) >= Duration::from_secs(1)
        {
            return;
        }
        until(|| peer.opened() == opened + 1 && !handle.status().reconnecting).await;
    }
}

/// Every one of `futures`, polled together, and their outputs in order.
async fn together<F: std::future::Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut futures: Vec<_> = futures.into_iter().map(|f| Some(Box::pin(f))).collect();
    let mut outputs: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    std::future::poll_fn(|context| {
        let mut pending = false;
        for (slot, output) in futures.iter_mut().zip(outputs.iter_mut()) {
            if let Some(future) = slot {
                match future.as_mut().poll(context) {
                    std::task::Poll::Ready(out) => {
                        *output = Some(out);
                        *slot = None;
                    }
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    outputs.into_iter().map(Option::unwrap).collect()
}

/// An ask to dial now while a transport runs is answered at once, and
/// opens nothing.
#[tokio::test(start_paused = true)]
async fn dialing_now_while_connected_opens_nothing() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    for _ in 0..3 {
        assert_eq!(handle.dial_now().await, Ok(()));
    }
    assert_eq!(peer.opened(), 1);
    assert_eq!(handle.status().reconnect_attempts, 0);
    handle.close();
}

/// While the connection waits to connect again after a loss, an ask to
/// dial now ends the wait: the attempt starts at once, and the answer
/// comes once its transport runs.
#[tokio::test(start_paused = true)]
async fn dialing_now_after_a_loss_ends_the_wait() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    away_for_a_while(&peer, &handle, false).await;
    let (opened, wait) = (peer.opened(), drawn(&handle));
    let asked = tokio::time::Instant::now();
    assert_eq!(handle.dial_now().await, Ok(()));
    assert!(
        asked.elapsed() < Duration::from_millis(100),
        "{:?} of a {wait:?} wait",
        asked.elapsed()
    );
    assert_eq!(peer.opened(), opened + 1);
    assert!(!handle.status().reconnecting);
    handle.close();
}

/// While the connection waits after the peer's `reconnect`, an ask to
/// dial now does not shorten the wait the peer asked for: it is answered
/// once the attempt after that wait opened.
#[tokio::test(start_paused = true)]
async fn dialing_now_after_reconnect_waits_as_the_peer_asked() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    away_for_a_while(&peer, &handle, true).await;
    let (opened, wait) = (peer.opened(), drawn(&handle));
    let asked = tokio::time::Instant::now();
    assert_eq!(handle.dial_now().await, Ok(()));
    // The test saw the wait start at most one of its polls late.
    assert!(
        asked.elapsed() + Duration::from_millis(20) >= wait,
        "{:?} of a {wait:?} wait",
        asked.elapsed()
    );
    assert_eq!(peer.opened(), opened + 1);
    assert_eq!(handle.status().losses, 0);
    handle.close();
}

/// Asks to dial now made together go with one attempt, and one that fails
/// doubles the bound as any failed attempt does: an ask that comes after
/// it starts at most one attempt more, under the doubled bound, to at most
/// `reconnect_wait_cap`.
#[tokio::test(start_paused = true)]
async fn asks_to_dial_now_take_one_attempt_and_keep_the_bound_growing() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    peer.failing.store(usize::MAX, Ordering::SeqCst);
    peer.cut();
    until(|| handle.status().reconnecting).await;
    assert_eq!(bound(&handle), 5);
    let attempts = handle.status().reconnect_attempts;
    let answers = together((0..10).map(|_| handle.dial_now()).collect()).await;
    assert!(
        answers.iter().all(|answer| answer
            .as_ref()
            .is_err_and(|why| why.contains("refused by the test"))),
        "{answers:?}"
    );
    assert_eq!(
        handle.status().reconnect_attempts,
        attempts + 1,
        "one attempt"
    );
    let mut bounds = vec![bound(&handle)];
    for _ in 0..5 {
        let attempts = handle.status().reconnect_attempts;
        assert!(handle.dial_now().await.is_err());
        assert_eq!(handle.status().reconnect_attempts, attempts + 1);
        bounds.push(bound(&handle));
    }
    assert_eq!(bounds, [10, 20, 40, 60, 60, 60]);
    peer.failing.store(0, Ordering::SeqCst);
    assert_eq!(handle.dial_now().await, Ok(()));
    assert_eq!(peer.opened(), 2);
    assert_eq!(handle.status().closed, None);
    handle.close();
}

/// Asks to dial now that come as an attempt ends, and that the
/// connection takes only after it, go with that attempt too: they start
/// no other. Each round makes the attempt's end and the asks reach the
/// connection together.
#[tokio::test(start_paused = true)]
async fn asks_made_as_an_attempt_ends_go_with_it() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    peer.failing.store(usize::MAX, Ordering::SeqCst);
    peer.cut();
    until(|| handle.status().reconnecting).await;
    for _ in 0..20 {
        peer.dials.send_replace(false);
        let attempts = handle.status().reconnect_attempts;
        let late = async {
            until(|| handle.status().reconnect_attempts == attempts + 1).await;
            peer.dials.send_replace(true);
            together((0..9).map(|_| handle.dial_now()).collect()).await
        };
        let (first, late) = tokio::join!(handle.dial_now(), late);
        assert!(first.is_err());
        assert!(late.iter().all(Result::is_err));
        assert_eq!(handle.status().reconnect_attempts, attempts + 1);
    }
    handle.close();
}

/// A connector that opens each connection over a fresh socket of `peer`.
struct Scripted(Arc<Peer>);

impl crate::advanced::Connect for Scripted {
    fn connect(
        &self,
        engine: Engine,
        url: String,
        spaces: Vec<frasil_events::EventId>,
    ) -> BoxFuture<'static, crate::Result<PeerHandle>> {
        let socket = self.0.open();
        Box::pin(async move { connect_socket(&engine, &url, socket, spaces).await })
    }
}

/// A device whose connections reach `peer`.
async fn device(peer: &Arc<Peer>) -> crate::Device {
    let options = crate::Options::new().connect_with(Arc::new(Scripted(peer.clone())));
    // With a relay named, connecting asks the peer's URL for no discovery
    // document: nothing here goes to the network.
    #[cfg(feature = "iroh")]
    let options = options.relay("https://relay.example");
    crate::Device::open_with(crate::Storage::Memory, &[84; 32], options)
        .await
        .unwrap()
}

/// `Device::connect` keeps one connection per peer: called again, as
/// with a trailing `/`, or several times at once, it returns the same
/// `Peer` over the same transport.
#[tokio::test(start_paused = true)]
async fn connecting_again_to_a_connected_peer_returns_its_connection() {
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let (first, second) = tokio::join!(
        device.connect("https://peer.example"),
        device.connect("https://peer.example/"),
    );
    let (first, second) = (first.unwrap(), second.unwrap());
    assert!(first.is(&second));
    assert_eq!(peer.opened(), 1, "one opened while the other waited");
    let third = device.connect("https://peer.example").await.unwrap();
    assert!(third.is(&first));
    assert_eq!(peer.opened(), 1);
    assert!(third.status().connected);
    assert_eq!(device.peers().len(), 1);
    device.close().await.unwrap();
}

/// Called while its connection waits to connect again after a loss,
/// `Device::connect` dials now and returns the same `Peer`, connected.
#[tokio::test(start_paused = true)]
async fn connecting_again_after_a_loss_dials_now_on_the_same_connection() {
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let first = device.connect("https://peer.example").await.unwrap();
    away_for_a_while(&peer, first.handle(), false).await;
    let opened = peer.opened();
    let asked = tokio::time::Instant::now();
    let again = device.connect("https://peer.example").await.unwrap();
    assert!(asked.elapsed() < Duration::from_millis(100));
    assert!(again.is(&first));
    assert_eq!(peer.opened(), opened + 1, "one transport more, at once");
    let status = again.status();
    assert!(status.connected);
    assert!(status.losses >= 1);
    assert_eq!(device.peers().len(), 1);
    device.close().await.unwrap();
}

/// Once its connection was closed, `Device::connect` opens another, and
/// the closed one leaves `Device::peers`.
#[tokio::test(start_paused = true)]
async fn connecting_after_a_close_opens_another_and_drops_the_closed_one() {
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let first = device.connect("https://peer.example").await.unwrap();
    first.close();
    let second = device.connect("https://peer.example").await.unwrap();
    assert!(!second.is(&first));
    assert_eq!(peer.opened(), 2);
    let peers = device.peers();
    assert_eq!(peers.len(), 1);
    assert!(peers[0].is(&second));
    until(|| first.status().closed.is_some()).await;
    assert!(second.status().connected);
    device.close().await.unwrap();
}

/// Finishing an erasure, which the device's upkeep does at every pass,
/// asks for no dial while the device's connection to that peer waits to
/// connect again after a loss: the connection keeps its own waits, and the
/// device opens no other.
#[tokio::test(start_paused = true)]
async fn finishing_an_erasure_dials_no_connection_that_is_away() {
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let url = "https://peer.example";
    let link = device.connect(url).await.unwrap();
    let space = device.create_space().await.unwrap().id().event();
    device
        .engine()
        .keep_peer_hints(&space, &[url.to_owned()])
        .await
        .unwrap();
    device.engine().enrol(&space).await.unwrap();
    device.engine().request_erasure(space).await.unwrap();
    device.engine().drop_for_erasure(&space).await.unwrap();
    // The connection carries the dropped space no more.
    device.unpresent(&space);
    assert_eq!(device.engine().erasing().await, [space]);
    assert_eq!(device.engine().erasure_peers(&space).await.unwrap(), [url]);
    away_for_a_while(&peer, link.handle(), false).await;
    let asked = tokio::time::Instant::now();
    let (opened, attempts) = (peer.opened(), link.handle().status().reconnect_attempts);
    for _ in 0..5 {
        device.finish_erasure(space).await.unwrap();
    }
    assert_eq!(asked.elapsed(), Duration::ZERO, "no wait of the clock");
    assert_eq!(link.handle().status().reconnect_attempts, attempts);
    assert_eq!(peer.opened(), opened);
    assert!(link.handle().status().reconnecting);
    assert_eq!(device.peers().len(), 1);
    device.close().await.unwrap();
}

/// A socket the application supplies, such as a browser's, cannot send a
/// WebSocket Ping: the device sends none on it, and a peer that sends
/// nothing for ten minutes does not make its transport lost
/// (transport.md, 3.15, "Keep-alive and silent loss").
#[tokio::test(start_paused = true)]
async fn a_supplied_socket_is_never_probed_nor_lost_to_silence() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    let hello = peer.sent.lock().unwrap().len();
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(peer.sent.lock().unwrap().len(), hello, "nothing more sent");
    let status = handle.status();
    assert_eq!((status.losses, status.reconnects), (0, 0));
    assert_eq!(peer.opened(), 1);
    assert!(handle.is_reachable());
    handle.close();
}
