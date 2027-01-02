//! A device-to-peer connection whose transport is lost, against a peer this
//! test stands in for (transport.md, "Connecting again after a loss"): each
//! socket the device opens gets the peer's `PeerHello`, and the test grants,
//! drops a socket with no close code, closes it with a code, or answers the
//! next one with a `PeerHello` of another revision. Every test runs on
//! tokio's paused clock, so the waits are the driver's own and no test
//! waits for them in real time.

use crate::Error;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::peer::socket::{Cancel, ServerSocket, connect_socket};
use crate::peer::{CONNECTION_ENDED, MailboxAsk, NETWORK_LOST, PeerHandle};
use frasil_store::BoxFuture;
use frasil_transport::codes::{Right, Service};
use frasil_transport::messages::Granted;
use frasil_transport::peer::{Limits, PeerHello, REVISION};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

/// What one socket's reader gets next: a message, or the socket's end.
pub(crate) type FromPeer = Result<Vec<u8>, String>;

/// The way to a socket's reader, and the close code it ends with.
type Line = (mpsc::UnboundedSender<FromPeer>, Arc<Mutex<Option<u16>>>);

/// The peer's side of every socket the connection opens.
pub(crate) struct Peer {
    /// How many sockets were opened.
    opened: Mutex<usize>,
    /// The way to the newest socket's reader, and its close code.
    current: Mutex<Option<Line>>,
    /// The ways to the sockets opened before the newest, kept so that a
    /// socket is not lost because another was opened beside it.
    earlier: Mutex<Vec<Line>>,
    /// Whether the next socket's `PeerHello` names another revision.
    other_revision: AtomicBool,
    /// Whether the next socket is closed with `reconnect` before its
    /// `PeerHello`.
    reconnect_first: AtomicBool,
    /// Whether the next socket is lost just after its `PeerHello`.
    lost_at_once: AtomicBool,
    /// A close code the next socket is closed with before its
    /// `PeerHello`, if any.
    code_first: Mutex<Option<u16>>,
    /// Whether a socket can be opened again at all.
    reopens: bool,
    /// While false, an attempt to open a socket again waits.
    pub(crate) dials: watch::Sender<bool>,
    /// How many of the next attempts to open a socket again fail.
    failing: AtomicUsize,
    /// Every message the device sent, on any socket.
    sent: Mutex<Vec<Vec<u8>>>,
}

/// One socket of the connection.
pub(crate) struct Socket {
    peer: Arc<Peer>,
    from_peer: tokio::sync::Mutex<mpsc::UnboundedReceiver<FromPeer>>,
    code: Arc<Mutex<Option<u16>>>,
}

impl Peer {
    pub(crate) fn new(reopens: bool) -> Arc<Self> {
        Arc::new(Self {
            opened: Mutex::new(0),
            current: Mutex::new(None),
            earlier: Mutex::new(Vec::new()),
            other_revision: AtomicBool::new(false),
            reconnect_first: AtomicBool::new(false),
            lost_at_once: AtomicBool::new(false),
            code_first: Mutex::new(None),
            reopens,
            dials: watch::channel(true).0,
            failing: AtomicUsize::new(0),
            sent: Mutex::new(Vec::new()),
        })
    }

    /// A fresh socket, whose first message is the peer's `PeerHello`.
    pub(crate) fn open(self: &Arc<Self>) -> Arc<Socket> {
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
        let code = Arc::new(Mutex::new(None));
        let first = if self.reconnect_first.swap(false, Ordering::SeqCst) {
            Some(frasil_transport::Code::Reconnect.websocket())
        } else {
            self.code_first.lock().unwrap().take()
        };
        if let Some(first) = first {
            *code.lock().unwrap() = Some(first);
            let _ = to_device.send(Err(format!("closed with {first}")));
        } else {
            let _ = to_device.send(Ok(hello));
            if self.lost_at_once.swap(false, Ordering::SeqCst) {
                let _ = to_device.send(Err("reset at once by the test".into()));
            }
        }
        let before = self
            .current
            .lock()
            .unwrap()
            .replace((to_device, code.clone()));
        self.earlier.lock().unwrap().extend(before);
        *self.opened.lock().unwrap() += 1;
        Arc::new(Socket {
            peer: self.clone(),
            from_peer: tokio::sync::Mutex::new(from_peer),
            code,
        })
    }

    pub(crate) fn opened(&self) -> usize {
        *self.opened.lock().unwrap()
    }

    /// Opens a socket as a dial does: once dials are open, and unless the
    /// test makes it fail.
    async fn dial(self: Arc<Self>) -> Result<Arc<dyn ServerSocket>, String> {
        let mut dials = self.dials.subscribe();
        let _ = dials.wait_for(|open| *open).await;
        let fails = self
            .failing
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if fails {
            return Err("refused by the test".to_owned());
        }
        let socket: Arc<dyn ServerSocket> = self.open();
        Ok(socket)
    }

    /// The `Present`s the device sent, on any socket: each space and its
    /// request number.
    pub(crate) fn presents(&self) -> Vec<(frasil_events::EventId, u64)> {
        use frasil_transport::frame::{ConnectionKind, Extensions, StreamClass, read_message};
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter_map(|bytes| {
                let message = read_message(
                    bytes,
                    StreamClass::Control,
                    ConnectionKind::DeviceToPeer,
                    Extensions::NONE,
                )
                .ok()
                .flatten()?;
                let present = frasil_transport::messages::Present::read(&message).ok()?;
                Some((frasil_events::EventId(present.space), present.request))
            })
            .collect()
    }

    /// Grants, on the newest socket, the latest `Present` of `space`.
    fn grant_space(&self, space: frasil_events::EventId) {
        let request = self
            .presents()
            .into_iter()
            .rev()
            .find(|(of, _)| *of == space)
            .expect("a present of the space")
            .1;
        self.send(Ok(Granted {
            request,
            rights: vec![Right::Fetch],
            transfer_token: None,
        }
        .encode()));
    }

    /// Sends the newest socket a message.
    pub(crate) fn send(&self, message: FromPeer) {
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
    pub(crate) fn cut(&self) {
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
        Some(Box::pin(self.peer.clone().dial()))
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
pub(crate) async fn until(mut check: impl FnMut() -> bool) {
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
    assert_eq!(answer, Err(Error::Connection(CONNECTION_ENDED.to_owned())));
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
    assert_eq!(answer, Err(Error::Connection(CONNECTION_ENDED.to_owned())));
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
            .is_err_and(|why| why.text.contains("refused by the test"))),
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
pub(crate) struct Scripted(Arc<Peer>);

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

    fn connect_when_reachable(
        &self,
        engine: Engine,
        url: String,
        spaces: Vec<frasil_events::EventId>,
        tasks: Arc<dyn crate::advanced::Tasks>,
    ) -> crate::Result<PeerHandle> {
        crate::peer::connect_url(&url)?;
        let peer = self.0.clone();
        let open: crate::peer::socket::OpenSocket = Arc::new(move || Box::pin(peer.clone().dial()));
        Ok(crate::peer::socket::connect_socket_when_reachable(
            &engine, &url, open, tasks, spaces,
        ))
    }
}

/// A device whose connections reach `peer`.
pub(crate) async fn device(peer: &Arc<Peer>) -> crate::Device {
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

/// The peer-connection events `device` raises from now on, by peer, as
/// they come.
fn changes(device: &crate::Device) -> Arc<Mutex<Vec<(String, crate::PeerChange)>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut events = device.events();
    let into = seen.clone();
    tokio::spawn(async move {
        while let Some(event) = events.next().await {
            if let crate::Event::PeerConnection { peer, change } = event {
                into.lock().unwrap().push((peer, change));
            }
        }
    });
    seen
}

/// What `seen` holds, the changes alone.
fn seen(seen: &Mutex<Vec<(String, crate::PeerChange)>>) -> Vec<crate::PeerChange> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|(_, change)| change.clone())
        .collect()
}

/// A loss of a connection the application opened raises `Retrying` with
/// why, once, however many attempts fail after it, then `Back` once the
/// transport runs again. Connecting raises nothing, and the event names
/// the peer by the URL given to `connect`.
#[tokio::test(start_paused = true)]
async fn a_loss_raises_retrying_once_then_back_once() {
    use crate::PeerChange;
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let changes = changes(&device);
    let link = device.connect("https://peer.example/").await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(seen(&changes), [], "connecting raises nothing");
    peer.failing.store(6, Ordering::SeqCst);
    peer.cut();
    until(|| !seen(&changes).is_empty()).await;
    assert_eq!(
        seen(&changes),
        [PeerChange::Retrying {
            lost: Some("reset by the test".into())
        }]
    );
    assert_eq!(changes.lock().unwrap()[0].0, "https://peer.example/");
    until(|| peer.opened() == 2 && link.status().connected).await;
    assert!(link.status().reconnects >= 1);
    assert_eq!(link.handle().status().reconnect_attempts, 7, "six failed");
    until(|| seen(&changes).len() == 2).await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(
        seen(&changes),
        [
            PeerChange::Retrying {
                lost: Some("reset by the test".into())
            },
            PeerChange::Back,
        ]
    );
    device.close().await.unwrap();
}

/// The peer's `reconnect` raises `Retrying` with no loss, then `Back`.
#[tokio::test(start_paused = true)]
async fn a_reconnect_close_raises_retrying_with_no_loss() {
    use crate::PeerChange;
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let changes = changes(&device);
    let link = device.connect("https://peer.example").await.unwrap();
    peer.dials.send_replace(false);
    peer.close_with(frasil_transport::Code::Reconnect.websocket());
    until(|| !seen(&changes).is_empty()).await;
    assert_eq!(seen(&changes), [PeerChange::Retrying { lost: None }]);
    peer.dials.send_replace(true);
    until(|| seen(&changes).len() == 2).await;
    assert_eq!(seen(&changes)[1], PeerChange::Back);
    assert!(link.status().connected);
    device.close().await.unwrap();
}

/// A first transport the peer closes with `reconnect` before its
/// `PeerHello`: `connect` returns a connection that does not carry yet, and
/// `Retrying` with no loss says so, then `Back` once it carries.
#[tokio::test(start_paused = true)]
async fn a_first_transport_closed_with_reconnect_raises_retrying_then_back() {
    use crate::PeerChange;
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let changes = changes(&device);
    peer.reconnect_first.store(true, Ordering::SeqCst);
    peer.dials.send_replace(false);
    let link = device.connect("https://peer.example").await.unwrap();
    assert!(link.status().reconnecting);
    until(|| !seen(&changes).is_empty()).await;
    assert_eq!(seen(&changes), [PeerChange::Retrying { lost: None }]);
    peer.dials.send_replace(true);
    until(|| seen(&changes).len() == 2).await;
    assert_eq!(seen(&changes)[1], PeerChange::Back);
    assert!(link.status().connected);
    device.close().await.unwrap();
}

/// A close code other than `reconnect` raises `Ended` with why the
/// connection ended, and nothing comes after it.
#[tokio::test(start_paused = true)]
async fn a_close_code_that_ends_the_connection_raises_ended_and_nothing_after() {
    use crate::PeerChange;
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let changes = changes(&device);
    let link = device.connect("https://peer.example").await.unwrap();
    peer.cut();
    until(|| seen(&changes).len() == 2).await;
    peer.close_with(frasil_transport::Code::UnsupportedVersion.websocket());
    until(|| seen(&changes).len() == 3).await;
    let why = link.status().closed.expect("ended");
    assert!(why.contains("unsupported_version"), "{why}");
    assert_eq!(seen(&changes)[2], PeerChange::Ended { why });
    link.close();
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(seen(&changes).len(), 3);
    device.close().await.unwrap();
}

/// Closing a connection raises nothing: `Peer::close`, or `Device::close`
/// while the connection is away.
#[tokio::test(start_paused = true)]
async fn a_closed_connection_raises_no_end() {
    use crate::PeerChange;
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let changes = changes(&device);
    let link = device.connect("https://peer.example").await.unwrap();
    link.close();
    until(|| link.status().closed.is_some()).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(seen(&changes), []);

    let link = device.connect("https://peer.example").await.unwrap();
    peer.dials.send_replace(false);
    peer.cut();
    until(|| !seen(&changes).is_empty()).await;
    device.close().await.unwrap();
    until(|| link.status().closed.is_some()).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(
        seen(&changes),
        [PeerChange::Retrying {
            lost: Some("reset by the test".into())
        }]
    );
}

/// A connection the device opens on its own, as to follow a space to
/// another peer, raises nothing, lost or ended.
#[tokio::test(start_paused = true)]
async fn a_connection_the_device_opens_for_itself_raises_nothing() {
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let changes = changes(&device);
    let own = device
        .open_connection("https://peer.example", Vec::new())
        .await
        .unwrap();
    peer.cut();
    until(|| peer.opened() == 2 && own.status().connected).await;
    peer.close_with(frasil_transport::Code::UnsupportedVersion.websocket());
    until(|| own.status().closed.is_some()).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(seen(&changes), []);
    device.close().await.unwrap();
}

/// `Device::connect` called again for a peer it has a connection to, at
/// once and later, starts no second report: one loss raises one
/// `Retrying` and one `Back`, and the end one `Ended`.
#[tokio::test(start_paused = true)]
async fn connecting_again_doubles_no_event() {
    use crate::PeerChange;
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let changes = changes(&device);
    let (first, second) = tokio::join!(
        device.connect("https://peer.example"),
        device.connect("https://peer.example/"),
    );
    assert!(first.unwrap().is(&second.unwrap()));
    let link = device.connect("https://peer.example").await.unwrap();
    peer.cut();
    until(|| seen(&changes).len() == 2).await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert!(link.status().connected);
    assert_eq!(seen(&changes).len(), 2, "{:?}", seen(&changes));
    assert_eq!(seen(&changes)[1], PeerChange::Back);
    peer.close_with(frasil_transport::Code::UnsupportedVersion.websocket());
    until(|| link.status().closed.is_some()).await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    let why = link.status().closed.expect("ended");
    assert_eq!(
        seen(&changes),
        [
            PeerChange::Retrying {
                lost: Some("reset by the test".into())
            },
            PeerChange::Back,
            PeerChange::Ended { why },
        ]
    );
    device.close().await.unwrap();
}

/// A connection back and lost again before the device looks is still
/// away to the application: no second `Retrying` is raised, and whatever
/// the device saw of it, no `Retrying` follows a `Retrying` and no `Back`
/// a `Back`.
#[tokio::test(start_paused = true)]
async fn a_connection_back_and_lost_again_at_once_raises_no_second_retrying() {
    use crate::PeerChange;
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let changes = changes(&device);
    let link = device.connect("https://peer.example").await.unwrap();
    peer.lost_at_once.store(true, Ordering::SeqCst);
    peer.cut();
    until(|| peer.opened() == 3 && link.status().connected).await;
    assert_eq!(link.status().losses, 2);
    tokio::time::sleep(Duration::from_secs(600)).await;
    let seen = seen(&changes);
    assert_eq!(
        seen.first(),
        Some(&PeerChange::Retrying {
            lost: Some("reset by the test".into())
        })
    );
    assert_eq!(seen.last(), Some(&PeerChange::Back));
    for pair in seen.windows(2) {
        assert_ne!(
            std::mem::discriminant(&pair[0]),
            std::mem::discriminant(&pair[1]),
            "{seen:?}"
        );
    }
    device.close().await.unwrap();
}

/// A connection that takes another's place to collect a welcome reports
/// from where that one left the application, under the URL that one was
/// given: nothing when it carried, `Back` when the application was told
/// it was away, and no end of the one replaced. It then reports its own
/// losses and its end.
#[tokio::test(start_paused = true)]
async fn a_connection_that_takes_anothers_place_reports_from_where_that_one_left() {
    use crate::PeerChange;
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let changes = changes(&device);
    let first = device.connect("https://peer.example").await.unwrap();

    // The one replaced carried: nothing is raised.
    device
        .reconnect_for_welcome("https://peer.example/")
        .await
        .unwrap();
    until(|| first.status().closed.is_some()).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(device.peers().len(), 1);
    let second = device.peers().remove(0);
    assert!(!second.is(&first));
    assert!(second.status().connected);
    assert_eq!(second.url(), "https://peer.example");
    assert_eq!(seen(&changes), []);

    // The one replaced was away, and the application told so: `Back`
    // once the fresh one carries, and nothing of the one replaced.
    peer.dials.send_replace(false);
    peer.cut();
    until(|| !seen(&changes).is_empty()).await;
    device
        .reconnect_for_welcome("https://peer.example/")
        .await
        .unwrap();
    until(|| second.status().closed.is_some()).await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    let lost = PeerChange::Retrying {
        lost: Some("reset by the test".into()),
    };
    assert_eq!(seen(&changes), [lost.clone(), PeerChange::Back]);
    assert_eq!(device.peers().len(), 1);
    let third = device.peers().remove(0);
    assert!(third.status().connected);

    // The fresh one reports its own loss and its end.
    peer.dials.send_replace(true);
    peer.cut();
    until(|| seen(&changes).len() == 4).await;
    peer.close_with(frasil_transport::Code::UnsupportedVersion.websocket());
    until(|| third.status().closed.is_some()).await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    let why = third.status().closed.expect("ended");
    assert_eq!(
        seen(&changes),
        [
            lost.clone(),
            PeerChange::Back,
            lost,
            PeerChange::Back,
            PeerChange::Ended { why },
        ]
    );
    assert!(
        changes
            .lock()
            .unwrap()
            .iter()
            .all(|(url, _)| url == "https://peer.example")
    );
    device.close().await.unwrap();
}

/// The URL every connection of these tests names.
const URL: &str = "https://peer.example";

/// Waits, on the paused clock, until `link`'s connection has made
/// `attempts` attempts at its first transport, each of which fails at
/// once, and returns the bound of the wait after the last of them.
async fn attempts(link: &crate::Peer, attempts: u64) -> u64 {
    until(|| {
        let status = link.handle().status();
        status.reconnect_attempts == attempts && status.reconnect_wait.is_some()
    })
    .await;
    bound(link.handle())
}

/// `Device::connect_when_reachable` returns at once while the peer refuses
/// every dial, with a `Peer` that does not carry, and says so with
/// `Retrying` and no loss. It dials at once, then under the waits of a
/// connection that was lost, whose bound doubles from 5 seconds to a
/// minute, for as long as it takes; no attempt raises anything.
#[tokio::test(start_paused = true)]
async fn connecting_when_reachable_returns_at_once_while_every_dial_is_refused() {
    use crate::PeerChange;
    let peer = Peer::new(true);
    peer.failing.store(usize::MAX, Ordering::SeqCst);
    peer.dials.send_replace(false);
    let device = device(&peer).await;
    let changes = changes(&device);
    let asked = tokio::time::Instant::now();
    let link = device.connect_when_reachable(URL).await.unwrap();
    assert_eq!(asked.elapsed(), Duration::ZERO, "no wait of the clock");
    let status = link.status();
    assert!(!status.connected);
    assert!(status.reconnecting);
    assert_eq!(status.closed, None);
    assert_eq!(status.lost, None, "no transport was lost");
    assert!(link.handle().status().opening);
    assert!(!link.handle().is_reachable());
    assert!(device.peers()[0].is(&link));
    until(|| !seen(&changes).is_empty()).await;
    assert_eq!(seen(&changes), [PeerChange::Retrying { lost: None }]);
    // The first attempt goes at once, with no wait drawn.
    until(|| link.handle().status().reconnect_attempts == 1).await;
    assert_eq!(link.handle().status().reconnect_wait, None);
    peer.dials.send_replace(true);
    let mut bounds = Vec::new();
    for attempt in 1..=6 {
        bounds.push(attempts(&link, attempt).await);
    }
    assert_eq!(bounds, [5, 10, 20, 40, 60, 60]);
    let status = link.status();
    assert!(status.reconnecting);
    assert_eq!((status.reconnects, status.losses), (0, 0));
    assert_eq!(peer.opened(), 0);
    assert_eq!(seen(&changes).len(), 1, "no attempt raises anything");
    device.close().await.unwrap();
}

/// The first transport that runs makes the same `Peer` connected: it
/// presents the device's spaces there, the peer's grant shows, and `Back`
/// follows the `Retrying`. It counts as no connecting again.
#[tokio::test(start_paused = true)]
async fn the_first_transport_makes_the_same_peer_connected_with_its_spaces_granted() {
    use crate::PeerChange;
    let peer = Peer::new(true);
    peer.failing.store(2, Ordering::SeqCst);
    let device = device(&peer).await;
    let space = device.create_space().await.unwrap().id();
    let changes = changes(&device);
    let link = device.connect_when_reachable(URL).await.unwrap();
    until(|| link.status().connected).await;
    assert_eq!(link.handle().status().reconnect_attempts, 3, "two failed");
    assert!(!link.handle().status().opening);
    assert!(link.handle().is_reachable());
    let peers = device.peers();
    assert_eq!(peers.len(), 1);
    assert!(peers[0].is(&link));
    until(|| peer.presents().iter().any(|(of, _)| *of == space.event())).await;
    peer.grant_space(space.event());
    until(|| link.status().spaces.contains(&space)).await;
    let status = link.status();
    assert_eq!((status.reconnects, status.losses), (0, 0));
    until(|| seen(&changes).len() == 2).await;
    assert_eq!(
        seen(&changes),
        [PeerChange::Retrying { lost: None }, PeerChange::Back]
    );
    device.close().await.unwrap();
}

/// The device's tasks, each started a second late: what the device runs
/// in the background looks only after a connection's own tasks, which run
/// on tokio's runtime at once, have moved on.
struct Late;

impl crate::advanced::Tasks for Late {
    fn spawn(&self, task: BoxFuture<'static, ()>) {
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            task.await;
        });
    }

    fn sleep(&self, duration: Duration) -> BoxFuture<'static, ()> {
        Box::pin(tokio::time::sleep(duration))
    }
}

/// A connector whose connections run their tasks on tokio's runtime at
/// once, whatever the device's tasks are.
struct Prompt(Arc<Peer>);

impl crate::advanced::Connect for Prompt {
    fn connect(
        &self,
        _engine: Engine,
        _url: String,
        _spaces: Vec<frasil_events::EventId>,
    ) -> BoxFuture<'static, crate::Result<PeerHandle>> {
        Box::pin(async { Err(crate::Error::Unsupported("not in this test")) })
    }

    fn connect_when_reachable(
        &self,
        engine: Engine,
        url: String,
        spaces: Vec<frasil_events::EventId>,
        _tasks: Arc<dyn crate::advanced::Tasks>,
    ) -> crate::Result<PeerHandle> {
        let peer = self.0.clone();
        let open: crate::peer::socket::OpenSocket = Arc::new(move || Box::pin(peer.clone().dial()));
        Ok(crate::peer::socket::connect_socket_when_reachable(
            &engine,
            &url,
            open,
            Arc::new(crate::tasks::Tokio::current()),
            spaces,
        ))
    }
}

/// A first transport that runs before the device looks at the connection
/// still raises `Retrying` as the call returns, then `Back`: the call
/// returned a `Peer` that did not carry yet, and the application is told
/// when it does.
#[tokio::test(start_paused = true)]
async fn a_first_transport_that_runs_before_the_device_looks_raises_retrying_then_back() {
    use crate::PeerChange;
    let peer = Peer::new(true);
    let options = crate::Options::new()
        .connect_with(Arc::new(Prompt(peer.clone())))
        .tasks(Arc::new(Late));
    #[cfg(feature = "iroh")]
    let options = options.relay("https://relay.example");
    let device = crate::Device::open_with(crate::Storage::Memory, &[86; 32], options)
        .await
        .unwrap();
    let changes = changes(&device);
    let asked = tokio::time::Instant::now();
    let link = device.connect_when_reachable(URL).await.unwrap();
    until(|| link.status().connected).await;
    assert!(
        asked.elapsed() < Duration::from_secs(1),
        "connected before the device's tasks start"
    );
    until(|| seen(&changes).len() == 2).await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(
        seen(&changes),
        [PeerChange::Retrying { lost: None }, PeerChange::Back]
    );
    assert_eq!(peer.opened(), 1);
    device.close().await.unwrap();
}

/// A `PeerHello` of another revision on the first transport ends the
/// connection as one of another revision, and a close code other than
/// `reconnect` before the `PeerHello` ends it with that code, each with
/// `Ended` and nothing dialed after, as such a close ends a connection
/// that had been open.
#[tokio::test(start_paused = true)]
async fn a_refused_first_handshake_or_a_close_code_ends_the_connection() {
    use crate::PeerChange;
    let peer = Peer::new(true);
    peer.failing.store(1, Ordering::SeqCst);
    peer.other_revision.store(true, Ordering::SeqCst);
    let device = device(&peer).await;
    let changes = changes(&device);
    let link = device.connect_when_reachable(URL).await.unwrap();
    until(|| link.status().closed.is_some()).await;
    let status = link.status();
    assert!(status.other_revision, "{:?}", status.closed);
    assert!(!status.reconnecting);
    assert!(!link.handle().status().opening);
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(peer.opened(), 1, "the refused one, after one that failed");
    let why = status.closed.unwrap();
    assert_eq!(
        seen(&changes),
        [
            PeerChange::Retrying { lost: None },
            PeerChange::Ended { why }
        ]
    );

    peer.other_revision.store(false, Ordering::SeqCst);
    *peer.code_first.lock().unwrap() = Some(frasil_transport::Code::UnsupportedVersion.websocket());
    let again = device.connect_when_reachable(URL).await.unwrap();
    assert!(!again.is(&link), "the ended one gives way");
    assert_eq!(device.peers().len(), 1);
    until(|| again.status().closed.is_some()).await;
    let why = again.status().closed.unwrap();
    assert!(why.contains("unsupported_version"), "{why}");
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(peer.opened(), 2);
    assert_eq!(seen(&changes)[3], PeerChange::Ended { why });
    device.close().await.unwrap();
}

/// One connection per peer: `connect_when_reachable` called again returns
/// the same `Peer` and dials nothing now, and `connect` called while the
/// first transport has not run dials now, fails with that attempt's error
/// while the connection goes on trying, and once an attempt opens returns
/// the same `Peer`, connected.
#[tokio::test(start_paused = true)]
async fn connecting_while_the_first_attempts_go_on_dials_now_on_the_same_peer() {
    let peer = Peer::new(true);
    peer.failing.store(usize::MAX, Ordering::SeqCst);
    let device = device(&peer).await;
    let link = device.connect_when_reachable(URL).await.unwrap();
    // Until the connection waits a second at least before its next attempt.
    loop {
        let attempts = link.handle().status().reconnect_attempts;
        until(|| {
            let status = link.handle().status();
            status.reconnect_attempts > attempts || status.reconnect_wait.is_some()
        })
        .await;
        let status = link.handle().status();
        if status.reconnect_attempts == attempts && drawn(link.handle()) >= Duration::from_secs(1) {
            break;
        }
        until(|| link.handle().status().reconnect_attempts > attempts).await;
    }
    let attempts = link.handle().status().reconnect_attempts;
    let again = device.connect_when_reachable(URL).await.unwrap();
    assert!(again.is(&link));
    assert_eq!(link.handle().status().reconnect_attempts, attempts);

    let asked = tokio::time::Instant::now();
    let refused = device.connect(URL).await.unwrap_err();
    assert!(asked.elapsed() < Duration::from_millis(100));
    assert!(
        refused.to_string().contains("refused by the test"),
        "{refused}"
    );
    assert_eq!(link.handle().status().reconnect_attempts, attempts + 1);
    assert_eq!(link.status().closed, None, "it goes on trying");

    peer.failing.store(0, Ordering::SeqCst);
    let asked = tokio::time::Instant::now();
    let connected = device.connect(URL).await.unwrap();
    assert!(asked.elapsed() < Duration::from_millis(100));
    assert!(connected.is(&link));
    assert!(link.status().connected);
    assert_eq!(peer.opened(), 1);
    assert_eq!(device.peers().len(), 1);
    device.close().await.unwrap();
}

/// `connect_when_reachable` for a peer the device is connected to returns
/// that `Peer`, as it carries.
#[tokio::test(start_paused = true)]
async fn connecting_when_reachable_to_a_connected_peer_returns_its_connection() {
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let link = device.connect(URL).await.unwrap();
    let again = device
        .connect_when_reachable("https://peer.example/")
        .await
        .unwrap();
    assert!(again.is(&link));
    assert!(again.status().connected);
    assert_eq!(peer.opened(), 1);
    assert_eq!(device.peers().len(), 1);
    device.close().await.unwrap();
}

/// Only a URL the device may not use fails, at once: one that is not
/// HTTPS, as `connect` refuses it before it dials.
#[tokio::test(start_paused = true)]
async fn connecting_when_reachable_fails_only_for_a_url_the_device_may_not_use() {
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let refused = device
        .connect_when_reachable("http://peer.example")
        .await
        .unwrap_err();
    assert!(matches!(refused, crate::Error::NotAllowed(_)), "{refused}");
    assert!(device.peers().is_empty());
    assert_eq!(peer.opened(), 0);
    device.close().await.unwrap();

    // So does the device's own connector, over the server binding.
    #[cfg(feature = "server")]
    {
        let options = crate::Options::new();
        #[cfg(feature = "iroh")]
        let options = options.relay("https://relay.example");
        let device = crate::Device::open_with(crate::Storage::Memory, &[85; 32], options)
            .await
            .unwrap();
        for url in [
            "http://peer.example",
            "ftp://peer.example",
            "https://peer.example/path",
        ] {
            let refused = device.connect_when_reachable(url).await.unwrap_err();
            assert!(
                matches!(refused, crate::Error::NotAllowed(_)),
                "{url}: {refused}"
            );
        }
        assert!(device.peers().is_empty());
        device.close().await.unwrap();
    }
}

/// `Peer::close` during the wait before an attempt, or `Device::close`,
/// stops the attempts: nothing is dialed after, nothing is raised after
/// the first `Retrying`, and nothing of the connection is left running,
/// its connector's dialer included.
#[tokio::test(start_paused = true)]
async fn closing_before_the_first_transport_stops_the_attempts_and_leaves_nothing() {
    let peer = Peer::new(true);
    peer.failing.store(usize::MAX, Ordering::SeqCst);
    let device = device(&peer).await;
    let changes = changes(&device);
    let held = Arc::strong_count(&peer);
    let link = device.connect_when_reachable(URL).await.unwrap();
    until(|| link.handle().status().reconnect_wait.is_some()).await;
    assert!(Arc::strong_count(&peer) > held, "the dialer holds the peer");
    let attempts = link.handle().status().reconnect_attempts;
    link.close();
    until(|| link.status().closed.is_some()).await;
    assert_eq!(
        link.status().closed.as_deref(),
        Some("closed by the device")
    );
    assert!(!link.status().reconnecting);
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(link.handle().status().reconnect_attempts, attempts);
    assert_eq!(Arc::strong_count(&peer), held, "the driver ended");
    assert_eq!(peer.opened(), 0);

    let link = device.connect_when_reachable(URL).await.unwrap();
    assert!(device.peers()[0].is(&link));
    until(|| link.handle().status().reconnect_wait.is_some()).await;
    let attempts = link.handle().status().reconnect_attempts;
    device.close().await.unwrap();
    until(|| link.status().closed.is_some()).await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(link.handle().status().reconnect_attempts, attempts);
    assert_eq!(Arc::strong_count(&peer), held);
    assert_eq!(
        seen(&changes),
        [
            crate::PeerChange::Retrying { lost: None },
            crate::PeerChange::Retrying { lost: None },
        ],
        "one for each connection, and no end"
    );
}

/// A space the device creates before the first transport runs, with the
/// spaces it held at the call, is presented on it once it runs; a mailbox
/// message meanwhile is answered at once that the connection ended, as
/// while a connection is away after a loss.
#[tokio::test(start_paused = true)]
async fn spaces_given_before_the_first_transport_are_presented_once_it_runs() {
    let peer = Peer::new(true);
    peer.failing.store(usize::MAX, Ordering::SeqCst);
    let device = device(&peer).await;
    let before = device.create_space().await.unwrap().id().event();
    let link = device.connect_when_reachable(URL).await.unwrap();
    let after = device.create_space().await.unwrap().id().event();
    let answer = tokio::time::timeout(
        Duration::from_secs(1),
        link.handle().mailbox(MailboxAsk::Collect {
            address: [4; 32],
            after: None,
        }),
    )
    .await
    .expect("answered at once");
    assert_eq!(answer, Err(Error::Connection(CONNECTION_ENDED.into())));
    until(|| link.handle().status().reconnect_attempts >= 2).await;
    assert!(peer.presents().is_empty());
    peer.failing.store(0, Ordering::SeqCst);
    until(|| link.status().connected).await;
    until(|| {
        let presented: Vec<_> = peer
            .presents()
            .into_iter()
            .map(|(space, _)| space)
            .collect();
        presented.contains(&before) && presented.contains(&after)
    })
    .await;
    device.close().await.unwrap();
}

/// `Peer::close` or `Device::close` while the first attempt is under way,
/// its socket still opening, ends the connection at once: the attempt is
/// dropped, nothing is dialed after, and nothing is raised after the
/// first `Retrying`.
#[tokio::test(start_paused = true)]
async fn closing_while_the_first_attempt_is_under_way_drops_it() {
    let peer = Peer::new(true);
    peer.dials.send_replace(false);
    let device = device(&peer).await;
    let changes = changes(&device);
    let held = Arc::strong_count(&peer);
    for by_device in [false, true] {
        let link = device.connect_when_reachable(URL).await.unwrap();
        until(|| link.handle().status().reconnect_attempts == 1).await;
        assert_eq!(link.handle().status().reconnect_wait, None, "no wait yet");
        if by_device {
            device.close().await.unwrap();
        } else {
            link.close();
        }
        until(|| link.status().closed.is_some()).await;
        assert_eq!(
            link.status().closed.as_deref(),
            Some("closed by the device")
        );
        assert!(!link.status().reconnecting);
        peer.dials.send_replace(true);
        tokio::time::sleep(Duration::from_secs(600)).await;
        peer.dials.send_replace(false);
        assert_eq!(link.handle().status().reconnect_attempts, 1);
        assert_eq!(Arc::strong_count(&peer), held, "the attempt was dropped");
        assert_eq!(peer.opened(), 0);
    }
    assert_eq!(
        seen(&changes),
        [
            crate::PeerChange::Retrying { lost: None },
            crate::PeerChange::Retrying { lost: None },
        ]
    );
}

/// A closed device connects no more: `connect_when_reachable` after
/// `Device::close` fails, starts no connection and raises nothing.
#[tokio::test(start_paused = true)]
async fn connecting_when_reachable_on_a_closed_device_starts_nothing() {
    let peer = Peer::new(true);
    peer.failing.store(usize::MAX, Ordering::SeqCst);
    let device = device(&peer).await;
    let changes = changes(&device);
    let held = Arc::strong_count(&peer);
    device.close().await.unwrap();
    let refused = device.connect_when_reachable(URL).await.unwrap_err();
    assert!(matches!(refused, crate::Error::NotAllowed(_)), "{refused}");
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert!(device.peers().is_empty());
    assert_eq!(Arc::strong_count(&peer), held, "nothing dials");
    assert!(seen(&changes).is_empty());
}

/// `connect` and `connect_when_reachable` called together, in either
/// order, end with one connection over one socket, the same `Peer` from
/// both; `connect` made while the first attempt is under way waits for
/// that attempt and starts no other.
#[tokio::test(start_paused = true)]
async fn connecting_both_ways_together_opens_one_connection() {
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let (first, second) = tokio::join!(device.connect(URL), device.connect_when_reachable(URL));
    let (first, second) = (first.unwrap(), second.unwrap());
    assert!(first.is(&second));
    assert_eq!((peer.opened(), device.peers().len()), (1, 1));
    first.close();
    until(|| first.status().closed.is_some()).await;

    let (first, second) = tokio::join!(device.connect_when_reachable(URL), device.connect(URL));
    let (first, second) = (first.unwrap(), second.unwrap());
    assert!(first.is(&second));
    assert!(first.status().connected);
    assert_eq!((peer.opened(), device.peers().len()), (2, 1));
    first.close();
    until(|| first.status().closed.is_some()).await;

    peer.dials.send_replace(false);
    let link = device.connect_when_reachable(URL).await.unwrap();
    until(|| link.handle().status().reconnect_attempts == 1).await;
    let connecting = device.connect(URL);
    let release = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        peer.dials.send_replace(true);
    };
    let (connected, ()) = tokio::join!(connecting, release);
    assert!(connected.unwrap().is(&link));
    assert_eq!(link.handle().status().reconnect_attempts, 1);
    assert_eq!((peer.opened(), device.peers().len()), (3, 1));
    device.close().await.unwrap();
}

/// `connect` on a connection whose first transport the peer refuses fails
/// with the refusal, as it does on a connection it opens itself.
#[tokio::test(start_paused = true)]
async fn connecting_to_a_first_transport_the_peer_refuses_fails_with_the_refusal() {
    let peer = Peer::new(true);
    peer.dials.send_replace(false);
    peer.other_revision.store(true, Ordering::SeqCst);
    let device = device(&peer).await;
    let link = device.connect_when_reachable(URL).await.unwrap();
    until(|| link.handle().status().reconnect_attempts == 1).await;
    let release = async { peer.dials.send_replace(true) };
    let (refused, _) = tokio::join!(device.connect(URL), release);
    assert!(
        matches!(refused, Err(crate::Error::OtherRevision)),
        "{refused:?}"
    );
    assert!(link.status().other_revision);
    device.close().await.unwrap();
}

/// A connector that only connects while the peer can be reached.
struct Plain(Arc<Peer>);

impl crate::advanced::Connect for Plain {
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

/// A connector without `connect_when_reachable` answers `Unsupported` at
/// once: the device opens nothing through its `connect`, keeps no
/// connection and raises nothing.
#[tokio::test(start_paused = true)]
async fn a_connector_without_the_method_is_unsupported_and_opens_nothing() {
    let peer = Peer::new(true);
    let options = crate::Options::new().connect_with(Arc::new(Plain(peer.clone())));
    #[cfg(feature = "iroh")]
    let options = options.relay("https://relay.example");
    let device = crate::Device::open_with(crate::Storage::Memory, &[87; 32], options)
        .await
        .unwrap();
    let changes = changes(&device);
    let refused = device.connect_when_reachable(URL).await.unwrap_err();
    assert!(matches!(refused, crate::Error::Unsupported(_)), "{refused}");
    assert_eq!(peer.opened(), 0);
    assert!(device.peers().is_empty());
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert!(seen(&changes).is_empty());
    device.close().await.unwrap();
}

/// Loses `count` transports the peer never granted on, each dialed again
/// as soon as its wait allows: the bound then stands at its cap, so that a
/// wait drawn after the next loss is almost surely long.
async fn at_the_cap(peer: &Arc<Peer>, handle: &PeerHandle) {
    for _ in 0..5 {
        let opened = peer.opened();
        peer.cut();
        until(|| peer.opened() == opened + 1 && !handle.status().reconnecting).await;
    }
    assert_eq!(bound(handle), 60);
}

/// The device's network goes offline: nothing changes for a transport
/// that runs, however long it stays so. At the `online` after it, that
/// transport is lost, for the network, and the connection dials again at
/// once, with no wait, under the bound a loss gives; the next transport
/// runs, one loss counted.
#[tokio::test(start_paused = true)]
async fn a_transport_open_before_offline_is_lost_at_online_and_dialed_at_once() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    at_the_cap(&peer, &handle).await;
    handle.offline();
    tokio::time::sleep(Duration::from_secs(600)).await;
    let status = handle.status();
    assert_eq!(peer.opened(), 6);
    assert!(!status.reconnecting);
    assert_eq!(status.losses, 5);

    peer.dials.send_replace(false);
    let attempts = status.reconnect_attempts;
    let asked = tokio::time::Instant::now();
    handle.online();
    until(|| handle.status().reconnect_attempts == attempts + 1).await;
    assert!(
        asked.elapsed() < Duration::from_millis(100),
        "{:?} of a {:?} wait",
        asked.elapsed(),
        drawn(&handle)
    );
    let status = handle.status();
    assert!(status.reconnecting);
    assert_eq!(status.transport_lost.as_deref(), Some(NETWORK_LOST));
    assert_eq!(status.losses, 6);
    assert_eq!(bound(&handle), 60, "the bound a loss gives");
    assert_eq!(status.closed, None);
    peer.dials.send_replace(true);
    until(|| peer.opened() == 7 && !handle.status().reconnecting).await;
    let status = handle.status();
    assert_eq!((status.reconnects, status.losses), (6, 6));
    assert_eq!(status.transport_lost, None);
    handle.close();
}

/// An `online` with no `offline` before it leaves a transport that runs
/// as it is.
#[tokio::test(start_paused = true)]
async fn online_with_no_offline_before_it_leaves_a_transport_running() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    handle.online();
    handle.redial_soon();
    tokio::time::sleep(Duration::from_secs(600)).await;
    let status = handle.status();
    assert_eq!(peer.opened(), 1);
    assert_eq!((status.losses, status.reconnect_attempts), (0, 0));
    assert!(!status.reconnecting);
    handle.close();
}

/// A transport opened after the network went offline runs on at the
/// `online`: whether the one before it was lost while it ran, or while
/// the connection was away.
#[tokio::test(start_paused = true)]
async fn a_transport_opened_since_offline_runs_on_at_online() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    // Offline while the first transport runs, which is then lost.
    handle.offline();
    peer.cut();
    until(|| peer.opened() == 2 && !handle.status().reconnecting).await;
    handle.online();
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(peer.opened(), 2);
    assert_eq!(handle.status().losses, 1);

    // Offline while the connection is away.
    peer.dials.send_replace(false);
    peer.cut();
    until(|| handle.status().reconnecting).await;
    handle.offline();
    peer.dials.send_replace(true);
    until(|| peer.opened() == 3 && !handle.status().reconnecting).await;
    handle.online();
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(peer.opened(), 3);
    assert_eq!(handle.status().losses, 2);
    handle.close();
}

/// While the connection waits to connect again after a loss, the network
/// coming back, or the page shown, ends the wait: the attempt starts at
/// once.
#[tokio::test(start_paused = true)]
async fn online_or_shown_ends_the_wait_after_a_loss() {
    for shown in [false, true] {
        let peer = Peer::new(true);
        let (_device, handle) = connected(&peer).await;
        away_for_a_while(&peer, &handle, false).await;
        let (opened, wait) = (peer.opened(), drawn(&handle));
        let asked = tokio::time::Instant::now();
        if shown {
            handle.redial_soon();
        } else {
            handle.offline();
            handle.online();
        }
        until(|| peer.opened() == opened + 1 && !handle.status().reconnecting).await;
        assert!(
            asked.elapsed() < Duration::from_millis(100),
            "{:?} of a {wait:?} wait",
            asked.elapsed()
        );
        handle.close();
    }
}

/// While the connection waits after the peer's `reconnect`, neither the
/// network coming back nor the page shown shortens the wait the peer
/// asked for.
#[tokio::test(start_paused = true)]
async fn online_or_shown_leaves_the_wait_after_reconnect() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    away_for_a_while(&peer, &handle, true).await;
    let (opened, wait) = (peer.opened(), drawn(&handle));
    let asked = tokio::time::Instant::now();
    handle.offline();
    handle.online();
    handle.redial_soon();
    until(|| peer.opened() == opened + 1 && !handle.status().reconnecting).await;
    assert!(
        asked.elapsed() + Duration::from_millis(20) >= wait,
        "{:?} of a {wait:?} wait",
        asked.elapsed()
    );
    assert_eq!(handle.status().losses, 0);
    handle.close();
}

/// The network coming back, the page shown and asks to dial now, made
/// together, go with one attempt, after a transport found lost at the
/// `online` as while the connection waits; one that fails doubles the
/// bound as any does.
#[tokio::test(start_paused = true)]
async fn the_network_and_asks_to_dial_now_together_take_one_attempt() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    peer.failing.store(usize::MAX, Ordering::SeqCst);
    handle.offline();
    handle.online();
    handle.redial_soon();
    let answers = together((0..3).map(|_| handle.dial_now()).collect()).await;
    assert!(answers.iter().all(Result::is_err), "{answers:?}");
    let status = handle.status();
    assert_eq!(status.reconnect_attempts, 1, "one attempt");
    assert_eq!(status.losses, 1);
    // The attempt went under the bound the loss gave, 5 seconds; the wait
    // after it is drawn under twice that.
    assert_eq!(bound(&handle), 10);

    handle.offline();
    handle.online();
    handle.redial_soon();
    handle.online();
    let answers = together((0..3).map(|_| handle.dial_now()).collect()).await;
    assert!(answers.iter().all(Result::is_err), "{answers:?}");
    let status = handle.status();
    assert_eq!(status.reconnect_attempts, 2, "one attempt");
    assert_eq!(bound(&handle), 20);
    peer.failing.store(0, Ordering::SeqCst);
    assert_eq!(handle.dial_now().await, Ok(()));
    assert_eq!(handle.status().losses, 1);
    handle.close();
}

/// A transport lost at the `online` raises `Retrying` with the network as
/// why, then `Back` once the next runs, on the same `Peer`.
#[tokio::test(start_paused = true)]
async fn a_transport_lost_at_online_raises_retrying_then_back() {
    use crate::PeerChange;
    let peer = Peer::new(true);
    let device = device(&peer).await;
    let changes = changes(&device);
    let link = device.connect(URL).await.unwrap();
    link.handle().offline();
    link.handle().online();
    until(|| seen(&changes).len() == 2).await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(
        seen(&changes),
        [
            PeerChange::Retrying {
                lost: Some(NETWORK_LOST.into())
            },
            PeerChange::Back,
        ]
    );
    let status = link.status();
    assert!(status.connected);
    assert_eq!((status.reconnects, status.losses), (1, 1));
    assert!(device.peers()[0].is(&link));
    device.close().await.unwrap();
}

/// `offline` and `online` told again and again, before the connection
/// takes any of them, lose the transport that ran at the first `offline`
/// once, with one attempt: the transport opened for it ran at none of
/// them, and stays. A loss that comes later by itself waits as any does.
#[tokio::test(start_paused = true)]
async fn offline_and_online_told_again_and_again_lose_one_transport_once() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    for _ in 0..3 {
        handle.offline();
        handle.online();
    }
    tokio::time::sleep(Duration::from_secs(600)).await;
    let status = handle.status();
    assert!(!status.reconnecting);
    assert_eq!(
        (peer.opened(), status.losses, status.reconnect_attempts),
        (2, 1, 1)
    );

    peer.dials.send_replace(false);
    let asked = tokio::time::Instant::now();
    peer.cut();
    until(|| handle.status().reconnect_attempts == 2).await;
    assert!(
        asked.elapsed() + Duration::from_millis(20) >= drawn(&handle),
        "{:?} of a {:?} wait",
        asked.elapsed(),
        drawn(&handle)
    );
    peer.dials.send_replace(true);
    until(|| peer.opened() == 3 && !handle.status().reconnecting).await;
    assert_eq!(handle.status().losses, 2);
    handle.close();
}

/// A transport the peer closes with `reconnect` after an `offline` takes
/// the mark with it: the one opened in its place runs on at the `online`.
#[tokio::test(start_paused = true)]
async fn a_transport_opened_after_a_reconnect_close_runs_on_at_online() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    handle.offline();
    tokio::time::sleep(Duration::from_secs(1)).await;
    peer.grant();
    peer.close_with(frasil_transport::Code::Reconnect.websocket());
    until(|| peer.opened() == 2 && !handle.status().reconnecting).await;
    handle.online();
    tokio::time::sleep(Duration::from_secs(600)).await;
    let status = handle.status();
    assert_eq!(peer.opened(), 2);
    assert_eq!((status.reconnects, status.losses), (1, 0));
    assert!(!status.reconnecting);
    handle.close();
}

/// A connection that still dials for its first transport, as one made
/// while the device's network was gone, ends its wait at an `online`,
/// with no `offline` told before it, and when the page is shown: the
/// attempt starts at once, and counts as no loss.
#[tokio::test(start_paused = true)]
async fn online_or_shown_ends_the_wait_before_a_first_transport() {
    for shown in [false, true] {
        let peer = Peer::new(true);
        peer.failing.store(usize::MAX, Ordering::SeqCst);
        let device = device(&peer).await;
        let link = device.connect_when_reachable(URL).await.unwrap();
        // Until the connection waits a second at least before its next
        // attempt.
        loop {
            let attempts = link.handle().status().reconnect_attempts;
            until(|| {
                let status = link.handle().status();
                status.reconnect_attempts > attempts || status.reconnect_wait.is_some()
            })
            .await;
            let status = link.handle().status();
            if status.reconnect_attempts == attempts
                && drawn(link.handle()) >= Duration::from_secs(1)
            {
                break;
            }
            until(|| link.handle().status().reconnect_attempts > attempts).await;
        }
        let attempts = link.handle().status().reconnect_attempts;
        peer.failing.store(0, Ordering::SeqCst);
        let asked = tokio::time::Instant::now();
        if shown {
            link.handle().redial_soon();
        } else {
            link.handle().online();
        }
        until(|| link.status().connected).await;
        assert!(
            asked.elapsed() < Duration::from_millis(100),
            "{:?} of a {:?} wait",
            asked.elapsed(),
            drawn(link.handle())
        );
        let status = link.handle().status();
        assert_eq!(status.reconnect_attempts, attempts + 1);
        assert_eq!((status.reconnects, status.losses), (0, 0));
        device.close().await.unwrap();
    }
}

/// The request number of the newest control message of type `kind` the
/// device sent, on any socket.
fn last_request(peer: &Peer, kind: frasil_transport::frame::MessageType) -> u64 {
    use frasil_transport::frame::{ConnectionKind, Extensions, StreamClass, read_message};
    peer.sent
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find_map(|bytes| {
            let message = read_message(
                bytes,
                StreamClass::Control,
                ConnectionKind::DeviceToPeer,
                Extensions::NONE,
            )
            .ok()
            .flatten()?;
            (message.kind == kind).then(|| message.get(1)?.as_unsigned().ok())?
        })
        .expect("a message of that type")
}

/// A mailbox message the peer refuses with a reason code is answered with
/// the peer's refusal and its code, not as a connection that failed.
#[tokio::test(start_paused = true)]
async fn a_mailbox_message_the_peer_refuses_is_answered_with_its_code() {
    let peer = Peer::new(true);
    let (_device, handle) = connected(&peer).await;
    let handle = Arc::new(handle);
    let asking = handle.clone();
    let answer = tokio::spawn(async move {
        asking
            .mailbox(MailboxAsk::Collect {
                address: [6; 32],
                after: None,
            })
            .await
    });
    until(|| peer.sent.lock().unwrap().len() > 1 && !answer.is_finished()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let request = last_request(&peer, frasil_transport::frame::MessageType::MailboxGet);
    peer.send(Ok(frasil_transport::messages::Refused {
        request,
        code: crate::refusal::RATE_LIMITED.into(),
    }
    .encode()));
    let error = answer.await.unwrap().unwrap_err();
    assert_eq!(error.code(), "peer_refused", "{error}");
    assert_eq!(error.peer_code(), Some(crate::refusal::RATE_LIMITED));
    assert_eq!(error.peer_status(), None);
    assert!(!handle.is_closed(), "a refused message ends nothing");
    handle.close();
}

/// A first transport the peer closes with a code other than `reconnect`
/// fails `Device::connect` with the peer's refusal and its code; a peer
/// that closes a running connection so ends it, with the code in its
/// status, and a call on it hears the refusal.
#[tokio::test(start_paused = true)]
async fn a_close_code_is_a_refusal_with_its_code() {
    let peer = Peer::new(true);
    let device = device(&peer).await;
    *peer.code_first.lock().unwrap() = Some(frasil_transport::Code::Busy.websocket());
    let error = device.connect(URL).await.unwrap_err();
    assert_eq!(error.code(), "peer_refused", "{error}");
    assert_eq!(error.peer_code(), Some(crate::refusal::BUSY));
    assert!(
        error.to_string().contains("closed by the peer: busy"),
        "{error}"
    );

    let link = device.connect(URL).await.unwrap();
    assert_eq!(link.status().closed_code, None);
    peer.close_with(frasil_transport::Code::CredentialRefused.websocket());
    until(|| link.handle().is_closed()).await;
    let status = link.status();
    assert_eq!(
        status.closed_code.as_deref(),
        Some(crate::refusal::CREDENTIAL_REFUSED)
    );
    assert_eq!(
        status.closed.as_deref(),
        Some("closed by the peer: credential_refused")
    );
    let ended = status.ended().expect("ended");
    assert_eq!(ended.peer_code(), Some(crate::refusal::CREDENTIAL_REFUSED));

    // A loss ends nothing and names no code; the device's own close ends
    // it with none.
    let again = device.connect(URL).await.unwrap();
    peer.cut();
    until(|| again.status().reconnecting || again.status().connected).await;
    assert_eq!(again.status().closed_code, None);
    again.close();
    until(|| again.handle().is_closed()).await;
    assert_eq!(again.status().closed_code, None);
    assert!(matches!(again.status().ended(), Some(Error::Connection(_))));

    // A normal close of the peer's ends it with its code, `done`, and is
    // no refusal: nor is a first transport closed so.
    let done = frasil_transport::Code::Done;
    let normal = device.connect(URL).await.unwrap();
    peer.close_with(done.websocket());
    until(|| normal.handle().is_closed()).await;
    assert_eq!(normal.status().closed_code.as_deref(), Some(done.name()));
    assert_eq!(
        normal.status().ended(),
        Some(Error::Connection("closed by the peer: done".into()))
    );
    *peer.code_first.lock().unwrap() = Some(done.websocket());
    assert_eq!(
        device.connect(URL).await.unwrap_err(),
        Error::Connection("closed by the peer: done".into())
    );
    device.close().await.unwrap();
}

/// A close with `revision_mismatch` stays the error of another revision.
#[tokio::test(start_paused = true)]
async fn a_close_for_another_revision_stays_other_revision() {
    let peer = Peer::new(true);
    let device = device(&peer).await;
    *peer.code_first.lock().unwrap() = Some(frasil_transport::Code::RevisionMismatch.websocket());
    assert_eq!(device.connect(URL).await.unwrap_err(), Error::OtherRevision);
    device.close().await.unwrap();
}
