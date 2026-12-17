//! An administrator's device that never closes its administration
//! connections, as a client may leave them open, goes on storing its
//! changes past the peer's limit of administration connections per space,
//! and an administrator beside it does too: each pseudonym holds one place,
//! and the peer closes the older connections itself (peers.md,
//! "Administration connections", "One place per pseudonym").

use frasil::advanced::peer::socket::{Cancel, ServerSocket, administer_socket};
use frasil::advanced::peer::{Bare, PeerHandle, bare_server, connect_server, connect_url};
use frasil::advanced::{Connect, Engine};
use frasil::{Device, Level, MemberId, Options, Space, Storage};
use frasil_events::EventId;
use frasil_relay::testing::spawn_with;
use frasil_store::BoxFuture;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message as WsMessage;

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// The peer's limit of administration connections per space here.
const LIMIT: usize = 3;
/// How many changes of who administers the device that leaves its
/// connections open makes: each opens one or more administration
/// connections.
const CHANGES: usize = 4 * LIMIT;
/// How long one change may take to be durable.
const DURABLE: Duration = Duration::from_secs(20);

/// What the connector's sockets saw, over all of them.
#[derive(Default)]
struct Seen {
    opened: AtomicUsize,
    /// Closed by the peer with `reconnect`.
    replaced: AtomicUsize,
}

/// A WebSocket whose `close` does nothing: its reader goes on reading,
/// and answering the peer's pings, until the peer ends it.
struct LeftOpen {
    sink: tokio::sync::Mutex<SplitSink<Socket, WsMessage>>,
    stream: tokio::sync::Mutex<SplitStream<Socket>>,
    code: std::sync::Mutex<Option<u16>>,
    seen: Arc<Seen>,
}

impl LeftOpen {
    async fn open(origin: &str, seen: Arc<Seen>) -> Result<Arc<dyn ServerSocket>, String> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let url = connect_url(origin).map_err(|error| error.to_string())?;
        let mut request = url
            .into_client_request()
            .map_err(|error| error.to_string())?;
        request.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            frasil_transport::labels::WEBSOCKET_SUBPROTOCOL
                .parse()
                .expect("a header"),
        );
        let (socket, _) = tokio_tungstenite::connect_async(request)
            .await
            .map_err(|error| error.to_string())?;
        seen.opened.fetch_add(1, Ordering::SeqCst);
        let (sink, stream) = socket.split();
        Ok(Arc::new(Self {
            sink: tokio::sync::Mutex::new(sink),
            stream: tokio::sync::Mutex::new(stream),
            code: std::sync::Mutex::new(None),
            seen,
        }))
    }
}

impl ServerSocket for LeftOpen {
    fn send<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.sink
                .lock()
                .await
                .send(WsMessage::Binary(message.to_vec().into()))
                .await
                .map_err(|error| error.to_string())
        })
    }

    fn receive(&self) -> BoxFuture<'_, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let mut stream = self.stream.lock().await;
            loop {
                match stream.next().await {
                    Some(Ok(WsMessage::Binary(bytes))) => return Ok(bytes.to_vec()),
                    Some(Ok(WsMessage::Close(frame))) => {
                        let code = frame.map_or(1005, |frame| u16::from(frame.code));
                        if code == 4017 {
                            self.seen.replaced.fetch_add(1, Ordering::SeqCst);
                        }
                        *self.code.lock().unwrap() = Some(code);
                        return Err(format!("closed by the peer: {code}"));
                    }
                    Some(Ok(WsMessage::Text(_))) => return Err("a text message".into()),
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return Err(error.to_string()),
                    None => return Err("the WebSocket ended".into()),
                }
            }
        })
    }

    /// Leaves the connection open.
    fn close(&self) {}

    fn request<'a>(
        &'a self,
        _method: &'a str,
        _url: &'a str,
        _authorization: &'a str,
        _body: Option<&'a [u8]>,
        _abort: &'a Cancel,
    ) -> BoxFuture<'a, Result<(u16, Vec<u8>), String>> {
        Box::pin(async { Err("no HTTP on an administration connection".to_owned()) })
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
}

/// The server binding for the device's spaces and its own connections,
/// and administration connections over [`LeftOpen`] sockets.
struct LeavesThemOpen(Arc<Seen>);

impl Connect for LeavesThemOpen {
    fn connect(
        &self,
        engine: Engine,
        url: String,
        spaces: Vec<EventId>,
    ) -> BoxFuture<'static, frasil::Result<PeerHandle>> {
        Box::pin(async move { connect_server(&engine, &url, spaces).await })
    }

    fn administer(
        &self,
        engine: Engine,
        url: String,
        space: EventId,
    ) -> BoxFuture<'static, frasil::Result<bool>> {
        let seen = self.0.clone();
        Box::pin(async move {
            let socket = LeftOpen::open(&url, seen)
                .await
                .map_err(frasil::Error::Connection)?;
            administer_socket(&engine, &url, socket, space).await
        })
    }

    fn bare(&self, engine: Engine, url: String) -> BoxFuture<'static, frasil::Result<Bare>> {
        Box::pin(async move { bare_server(&engine, &url).await })
    }
}

async fn device(key: u8, options: Options) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], options.loopback())
        .await
        .expect("a device")
}

fn member(device: &Device) -> MemberId {
    MemberId::from_bytes(device.engine().device_id().0)
}

/// `device` joins `space` through the peer at `origin`, admitted by
/// `by`, its administrator.
async fn join(device: &Device, name: &str, by: &Space, origin: &str) -> Space {
    let joining = device
        .join_via_peer(origin, name, |_, _| async { true })
        .await
        .expect("a join through the peer");
    by.admit(joining.text(), Level::Write, "Alice", |_, _| async { true })
        .await
        .expect("admitted");
    tokio::time::timeout(Duration::from_secs(60), joining.joined())
        .await
        .expect("joined within the deadline")
        .expect("joined")
}

/// Carol's device leaves every administration connection open. She
/// changes Dave's level again and again, each change durable before the
/// next, well past the peer's limit; then Alice, another administrator,
/// changes it too. Each pseudonym holds one place, so none is refused
/// `busy`, and the peer closed Carol's older connections with
/// `reconnect` itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn administrators_go_on_beside_a_device_that_leaves_its_connections_open() {
    let mut options = frasil_conformance::options();
    options.settings.connections.admin_connections_per_space = LIMIT;
    let peer = spawn_with(options).await.expect("a peer");
    let seen = Arc::new(Seen::default());
    let alice = device(51, Options::new()).await;
    let carol = device(
        53,
        Options::new().connect_with(Arc::new(LeavesThemOpen(seen.clone()))),
    )
    .await;
    let dave = device(54, Options::new()).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let carols = join(&carol, "Carol", &space, &peer.origin).await;
    let _daves = join(&dave, "Dave", &space, &peer.origin).await;
    space.raise(member(&carol), 100).await.unwrap();
    space.wait_durable(DURABLE).await.expect("Carol raised");
    tokio::time::timeout(Duration::from_secs(60), async {
        while carols.level().await != Some(Level::Administer) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("Carol administers");
    for n in 0..CHANGES {
        if n % 2 == 0 {
            carols.raise(member(&dave), 50).await.unwrap();
        } else {
            carols.set_level(member(&dave), Level::Write).await.unwrap();
        }
        carols.wait_durable(DURABLE).await.unwrap_or_else(|error| {
            panic!(
                "Carol's change {} of {CHANGES} not durable, {} connections opened: {error}",
                n + 1,
                seen.opened.load(Ordering::SeqCst)
            )
        });
    }
    let opened = seen.opened.load(Ordering::SeqCst);
    assert!(opened > LIMIT, "only {opened} connections opened");
    assert!(
        seen.replaced.load(Ordering::SeqCst) > 0,
        "the peer closed Carol's older connections"
    );
    space.set_level(member(&dave), Level::Read).await.unwrap();
    space
        .wait_durable(DURABLE)
        .await
        .expect("Alice's change beside Carol's open connections");
    for device in [&alice, &carol, &dave] {
        let _ = device.close().await;
    }
    peer.shutdown().await;
}
