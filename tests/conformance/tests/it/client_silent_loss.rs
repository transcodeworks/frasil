//! A WebSocket whose path stops carrying data with no error, at the device
//! (transport.md, 3.15, "Keep-alive and silent loss"): the device reaches
//! the peer on loopback through a TCP front that, on demand, stops passing
//! bytes both ways and closes nothing, as a router that loses its uplink
//! does. The peer's own keep-alive is set to an hour, so only the device's
//! Pings, which the peer answers, keep the connection heard. The device's
//! waits are shortened to 2 and 1 seconds. Every wait has a deadline, and
//! nothing leaves the host.

use frasil::{Device, Options, Peer, Storage};
use frasil_relay::testing::{TestPeer, spawn_with};
use std::future::Future;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// The shortened silence before the device's Ping.
const SILENCE: Duration = Duration::from_secs(2);
/// The shortened wait after that Ping.
const WAIT: Duration = Duration::from_secs(1);
/// A generous bound on every wait for the transport.
const DEADLINE: Duration = Duration::from_secs(45);

async fn until<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    tokio::time::timeout(DEADLINE, async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what} within the deadline"));
}

/// A TCP front of the peer on loopback, at an origin of its own. It passes
/// every byte both ways, except while it is stalled: it then passes none,
/// either way, and keeps every connection open.
struct Front {
    origin: String,
    stalled: watch::Sender<bool>,
}

impl Front {
    async fn start(peer: &TestPeer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (stalled, _) = watch::channel(false);
        let upstream = peer.http;
        let stall = stalled.subscribe();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                tokio::spawn(pass(client, upstream, stall.clone()));
            }
        });
        Self { origin, stalled }
    }

    fn stall(&self, stalled: bool) {
        self.stalled.send_replace(stalled);
    }
}

async fn pass(client: TcpStream, upstream: SocketAddr, stall: watch::Receiver<bool>) {
    let Ok(server) = TcpStream::connect(upstream).await else {
        return;
    };
    let (mut from_device, mut to_device) = client.into_split();
    let (mut from_peer, mut to_peer) = server.into_split();
    let carry = async |from: &mut tokio::net::tcp::OwnedReadHalf,
                       to: &mut tokio::net::tcp::OwnedWriteHalf,
                       mut stall: watch::Receiver<bool>| {
        let mut buffer = vec![0; 16 * 1024];
        loop {
            let read = match from.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(read) => read,
            };
            if stall.wait_for(|stalled| !*stalled).await.is_err()
                || to.write_all(&buffer[..read]).await.is_err()
            {
                return;
            }
        }
    };
    tokio::select! {
        () = carry(&mut from_device, &mut to_peer, stall.clone()) => {}
        () = carry(&mut from_peer, &mut to_device, stall) => {}
    }
}

/// Waits until the peer has granted every space the device presents.
async fn granted(peer: &Peer, space: frasil::SpaceId) {
    until("the space granted", || async {
        let status = peer.status();
        status.connected && status.spaces.contains(&space)
    })
    .await;
}

/// The front stops passing bytes and closes nothing: the device's Ping
/// goes unanswered, the transport is lost after the silence, the wait
/// after the Ping and the reader's last second, and once the front passes
/// bytes again the same connection is back, with its space granted.
#[tokio::test]
async fn a_path_that_stops_carrying_data_is_found_lost_and_connected_again() {
    let mut options = frasil_conformance::options();
    options.settings.connections.keepalive_interval = 3_600;
    let relay = spawn_with(options).await.unwrap();
    let front = Front::start(&relay).await;
    let device = Device::open_with(Storage::Memory, &[1; 32], Options::new().loopback())
        .await
        .unwrap();
    device.engine().shorten_probe_waits(SILENCE, WAIT);
    let space = device.create_space().await.unwrap();
    let peer = device.connect(&front.origin).await.unwrap();
    granted(&peer, space.id()).await;

    // Several silences in a row, each ended by the device's Ping and the
    // peer's Pong: nothing is lost.
    tokio::time::sleep(SILENCE * 4).await;
    let status = peer.status();
    assert_eq!((status.losses, status.reconnects), (0, 0), "{status:?}");
    assert!(status.connected);

    front.stall(true);
    let stalled = Instant::now();
    until("the transport lost", || async { peer.status().losses == 1 }).await;
    let noticed = stalled.elapsed();
    // The silence, the wait and the reader's last second make four
    // seconds. A step of the check that runs a second late on a loaded
    // machine sends another Ping first, which adds two.
    assert!(
        noticed <= SILENCE + WAIT + Duration::from_secs(9),
        "noticed after {noticed:?}"
    );
    let status = peer.status();
    assert!(!status.connected);
    assert_eq!(status.closed, None);
    let why = status.lost.clone().unwrap_or_default();
    assert!(why.contains("after a Ping"), "{status:?}");

    front.stall(false);
    granted(&peer, space.id()).await;
    let status = peer.status();
    assert_eq!(status.losses, 1, "{status:?}");
    assert!(status.reconnects >= 1);
    assert_eq!(status.lost, None);
    assert_eq!(device.peers().len(), 1, "the same connection");
    device.close().await.unwrap();
}
