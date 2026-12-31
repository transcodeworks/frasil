//! A live value after a device's connection to the peer is lost and the
//! device opens it again by itself (ext-ephemeral.md, 3.2 "Open again
//! after a close", and 3.7 "Relaying"): the device holds the other
//! device's value again from the copy the peer sends to a connection that
//! joins, with no newer frame of the other device.
//!
//! Each device reaches the peer on loopback through a TCP front of its own.
//! Bob's front cuts his socket with no close, and his device opens the
//! connection again as the same `Peer`; Alice's front holds back everything
//! she sends from then on, her keep-alives included, while her connection
//! stays open, so only the peer's copy can bring her value back. Every wait
//! has a deadline, and nothing leaves the host.
#![cfg(feature = "ephemeral")]

use frasil::advanced::ephemeral::{ChangeCause, EphemeralChange};
use frasil::{Device, Options, SpaceId, Storage};
use frasil_conformance::spawn_loopback;
use frasil_relay::testing::TestPeer;
use frasil_space::{HistoryMode, Level, Via};
use std::future::Future;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};

/// Twice the keep-alive and more: a wait this long that ends with the
/// value shown did not end by a newer frame of the sender, which the front
/// holds back.
const DEADLINE: Duration = Duration::from_secs(40);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
        .await
        .expect("a device")
}

/// A TCP front of the peer on loopback, at an origin of its own. It
/// passes every byte both ways until it cuts its connections, which drops
/// both sockets with no WebSocket close, or holds back what the device
/// sends.
struct Front {
    origin: String,
    cuts: watch::Sender<u64>,
    hold: watch::Sender<bool>,
}

impl Front {
    async fn start(peer: &TestPeer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (cuts, _) = watch::channel(0);
        let (hold, _) = watch::channel(false);
        let upstream = peer.http;
        let (cut, held) = (cuts.subscribe(), hold.subscribe());
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                tokio::spawn(pass(client, upstream, cut.clone(), held.clone()));
            }
        });
        Self { origin, cuts, hold }
    }

    /// Drops every connection open now, both sockets, with no close.
    fn cut(&self) {
        self.cuts.send_modify(|count| *count += 1);
    }

    /// Holds back, or lets through again, every byte the device sends.
    fn hold(&self, hold: bool) {
        self.hold.send_replace(hold);
    }
}

async fn pass(
    client: TcpStream,
    upstream: SocketAddr,
    mut cuts: watch::Receiver<u64>,
    mut hold: watch::Receiver<bool>,
) {
    let Ok(server) = TcpStream::connect(upstream).await else {
        return;
    };
    let opened = *cuts.borrow_and_update();
    let (mut from_device, mut to_device) = client.into_split();
    let (mut from_peer, mut to_peer) = server.into_split();
    let up = async {
        let mut buffer = vec![0; 16 * 1024];
        loop {
            let read = match from_device.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(read) => read,
            };
            if hold.wait_for(|held| !*held).await.is_err()
                || to_peer.write_all(&buffer[..read]).await.is_err()
            {
                return;
            }
        }
    };
    let down = tokio::io::copy(&mut from_peer, &mut to_device);
    tokio::select! {
        () = up => {}
        _ = down => {}
        _ = cuts.wait_for(|count| *count != opened) => {}
    }
}

/// The changes to the `cursor` value of `of` among `changes`, in order:
/// for each, what caused it, whether it set the value, and whether it took
/// it again from the frame held before (ext-ephemeral.md, 3.2 "Open again
/// after a close").
fn cursor_changes(
    changes: &mut broadcast::Receiver<EphemeralChange>,
    of: frasil::MemberId,
) -> Vec<(ChangeCause, bool, bool)> {
    let mut seen = Vec::new();
    loop {
        let change = match changes.try_recv() {
            Ok(change) => change,
            Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
            Err(_) => return seen,
        };
        let names = |slots: &[frasil::advanced::ephemeral::EphemeralSlot]| {
            slots
                .iter()
                .any(|slot| slot.name == "cursor" && slot.sender.0 == *of.as_bytes())
        };
        if names(&change.set) || names(&change.dropped) {
            seen.push((change.cause, names(&change.set), names(&change.retaken)));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_cut_the_connection_opened_again_holds_the_others_value_from_the_peers_copy() {
    let peer = spawn_loopback().await.unwrap();
    let alice_front = Front::start(&peer).await;
    let bob_front = Front::start(&peer).await;
    let alice = device(1).await;
    let bob = device(2).await;
    let space = alice.engine().create_space().await.unwrap();
    // A direct grant: the devices meet only at the peer.
    alice
        .engine()
        .grant_device(
            space,
            bob.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.engine().follow(space).await;
    bob.engine()
        .ingest(space, alice.engine().events(&space).await)
        .await
        .unwrap();
    let alice_link = alice.connect(&alice_front.origin).await.unwrap();
    let link = bob.connect(&bob_front.origin).await.unwrap();
    let id = SpaceId::from_bytes(space.0);
    let cursor = alice
        .space(id)
        .await
        .unwrap()
        .channel::<u32>("cursor")
        .unwrap();
    let theirs = bob
        .space(id)
        .await
        .unwrap()
        .channel::<u32>("cursor")
        .unwrap();

    // The connections join the channel when granted: Alice sets her value
    // until Bob shows it through the peer, and sends nothing more.
    within(async {
        loop {
            cursor.set(&7).await.unwrap();
            for _ in 0..4 {
                if !theirs.values().await.is_empty() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    })
    .await;
    let shown = Instant::now();
    alice_front.hold(true);
    // A frame of hers already on its way lands at Bob too, so that the
    // peer's copy is the frame Bob holds.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let values = theirs.values().await;
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].data, 7);
    assert_eq!(values[0].from.device, alice.id());
    let mut changes = bob.engine().subscribe_held().await.unwrap();

    // Bob's socket is cut with no close, and nothing he sends reaches the
    // peer meanwhile, so the connection his device opens again does not
    // get through yet: with one path, the value goes at once.
    bob_front.hold(true);
    bob_front.cut();
    within(async {
        while link.status().losses != 1 || !theirs.values().await.is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(link.status().closed.is_none());

    // Two seconds later his bytes pass again, and his device is granted
    // the space again on the same `Peer`, with no call of the application.
    // Alice's connection is open and holds back every frame of hers, so
    // the peer's copy, the frame Bob held, is the only one that can show
    // her value.
    tokio::time::sleep(Duration::from_secs(2)).await;
    bob_front.hold(false);
    within(async {
        loop {
            let status = link.status();
            if status.connected && status.spaces.contains(&id) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert_eq!(bob.peers().len(), 1);
    let values = within(async {
        loop {
            let values = theirs.values().await;
            if !values.is_empty() {
                return values;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].data, 7);
    assert_eq!(values[0].from.device, alice.id());
    // It went with the connection and came back as the same frame, taken
    // again, and by nothing else.
    assert_eq!(
        cursor_changes(&mut changes, alice.id()),
        vec![
            (ChangeCause::Closed, false, false),
            (ChangeCause::Frame, true, true),
        ]
    );
    // As old as the frame: heard about when it was first shown, not when
    // it was taken again. The hub notes a value heard when it takes the
    // change, a moment after a read may show it.
    let before = shown.elapsed();
    let age = theirs.values().await[0].age;
    assert!(
        age + Duration::from_millis(500) >= before,
        "{age:?} for a frame first shown {before:?} ago"
    );
    assert!(alice_link.status().connected);

    link.close();
    alice_link.close();
    peer.shutdown().await;
}
