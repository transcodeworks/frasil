//! Presence through an always-on peer (ext-ephemeral.md, 3.7 Relaying):
//! each device has its own engine and its own connection to the peer, and
//! no member connection joins any two of them, so every value, clear and
//! `Gone` goes through the peer, which holds no key.
//!
//! Alice and Bob each reach the peer through a TCP front of their own,
//! which can cut the socket without a WebSocket close and hold back what
//! the device sends.
//! Every wait has a deadline, and nothing leaves the host.

use frasil::advanced::ephemeral::{ChangeCause, EphemeralChange};
use frasil::{Device, Level, MemberId, Options, Peer, PersonId, Presence, Space, Storage};
use frasil_conformance::spawn_loopback;
use frasil_relay::testing::{Options as PeerOptions, TestPeer, spawn_with};
use frasil_space::{HistoryMode, Via};
use std::future::Future;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};

/// A generous bound on every wait for the transport.
const DEADLINE: Duration = Duration::from_secs(60);
/// How long a value whose connection was lost may still be shown, while
/// another path may carry its sender; a drop sooner than this is the
/// peer's `Gone` or a clear, not a timer.
const LINGER: Duration = Duration::from_secs(17);

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("{what} within the deadline"))
}

/// Waits until `check` holds, polling.
async fn until<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    within(what, async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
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

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
        .await
        .expect("a device")
}

/// Bob's space, administered by him: Alice's person is granted `write`,
/// Carol's device `read`. Each copy is carried by hand, and none of the
/// three is connected to anything yet.
struct Scene {
    alice: Device,
    bob: Device,
    carol: Device,
    person: PersonId,
    spaces: [Space; 3],
}

impl Scene {
    async fn new() -> Self {
        let alice = device(1).await;
        let bob = device(2).await;
        let carol = device(3).await;
        let person = alice.make_person(&[11; 32]).await.unwrap();
        let space = bob.create_space().await.unwrap();
        let id = space.id();
        let event = frasil_events::EventId(*id.as_bytes());
        bob.engine()
            .receive_list(alice.engine().list_events(person.as_bytes()).await)
            .await
            .unwrap();
        space.grant_person(person, Level::Write).await.unwrap();
        bob.engine()
            .grant_device(
                event,
                carol.engine().public_keys().clone(),
                Level::Read,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        for other in [&alice, &carol] {
            other.engine().follow(event).await;
            other
                .engine()
                .ingest(event, bob.engine().events(&event).await)
                .await
                .unwrap();
        }
        let spaces = [
            alice.space(id).await.unwrap(),
            space,
            carol.space(id).await.unwrap(),
        ];
        Self {
            alice,
            bob,
            carol,
            person,
            spaces,
        }
    }

    fn presence(&self, at: usize) -> Presence<String> {
        self.spaces[at].presence()
    }

    async fn close(self) {
        for device in [self.alice, self.bob, self.carol] {
            device.close().await.unwrap();
        }
    }
}

/// Connects `device` to the peer at `origin`, and waits until the peer
/// has granted it `space`.
async fn connect(device: &Device, origin: &str, space: &Space) -> Peer {
    let peer = device.connect(origin).await.unwrap();
    until("the space granted", || async {
        peer.status().spaces.contains(&space.id())
    })
    .await;
    peer
}

/// Who `presence` lists now, with each value.
async fn here(presence: &Presence<String>) -> Vec<(MemberId, String)> {
    presence
        .list()
        .await
        .into_iter()
        .map(|entry| (entry.from.device, entry.data))
        .collect()
}

/// Waits until `presence` lists exactly `devices`, in device ID order.
async fn lists(presence: &Presence<String>, devices: &[MemberId]) {
    let mut devices = devices.to_vec();
    devices.sort();
    until("the list", || async {
        let now: Vec<MemberId> = here(presence).await.into_iter().map(|(of, _)| of).collect();
        now == devices
    })
    .await;
}

/// The changes to the values `device` holds, from now on.
async fn changes(device: &Device) -> broadcast::Receiver<EphemeralChange> {
    device.engine().subscribe_held().await.unwrap()
}

/// Whether a change among `changes` took `of`'s presence again from the
/// frame held before its connection closed (ext-ephemeral.md, 3.2 "Open
/// again after a close").
fn taken_again(changes: &mut broadcast::Receiver<EphemeralChange>, of: MemberId) -> bool {
    loop {
        match changes.try_recv() {
            Ok(change)
                if change
                    .retaken
                    .iter()
                    .any(|slot| slot.name == "presence" && slot.sender.0 == *of.as_bytes()) =>
            {
                return true;
            }
            Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) => {}
            Err(_) => return false,
        }
    }
}

/// What caused the change among `changes` that dropped `of`'s presence.
fn dropped_by(changes: &mut broadcast::Receiver<EphemeralChange>, of: MemberId) -> ChangeCause {
    loop {
        match changes.try_recv() {
            Ok(change)
                if change
                    .dropped
                    .iter()
                    .any(|slot| slot.name == "presence" && slot.sender.0 == *of.as_bytes()) =>
            {
                return change.cause;
            }
            Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) => {}
            Err(error) => panic!("no change dropped the presence: {error}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn presence_through_a_peer_follows_entering_reconnects_leaving_and_removal() {
    let peer = spawn_loopback().await.unwrap();
    assert!(peer.peer.extensions().ephemeral);
    let front = Front::start(&peer).await;
    let bobs_front = Front::start(&peer).await;
    let scene = Scene::new().await;
    let [alice, bob] = [scene.alice.id(), scene.bob.id()];
    let (at_alice, at_bob, at_carol) = (scene.presence(0), scene.presence(1), scene.presence(2));

    // Alice and Bob enter; each lists the other, with the right value,
    // person and level.
    let alices = connect(&scene.alice, &front.origin, &scene.spaces[0]).await;
    connect(&scene.bob, &bobs_front.origin, &scene.spaces[1]).await;
    at_alice.enter(&"Alice".to_owned()).await.unwrap();
    at_bob.enter(&"Bob".to_owned()).await.unwrap();
    lists(&at_alice, &[bob]).await;
    lists(&at_bob, &[alice]).await;
    let seen_by_bob = at_bob.list().await;
    assert_eq!(seen_by_bob[0].data, "Alice");
    assert_eq!(seen_by_bob[0].from.person, Some(scene.person));
    assert_eq!(seen_by_bob[0].from.level, Level::Write);
    let seen_by_alice = at_alice.list().await;
    assert_eq!(seen_by_alice[0].data, "Bob");
    assert_eq!(seen_by_alice[0].from.person, None);
    assert_eq!(seen_by_alice[0].from.level, Level::Administer);

    // Each has its own entry at hand, as the other lists it.
    let me = at_alice.me().await.expect("Alice entered");
    assert_eq!(me.from, seen_by_bob[0].from);
    assert_eq!(me.data, "Alice");

    // Carol connects later, while nothing Alice sends reaches the peer:
    // Alice's value reaches Carol from what the peer holds, not from Alice
    // sending it again.
    front.hold(true);
    connect(&scene.carol, &peer.origin, &scene.spaces[2]).await;
    lists(&at_carol, &[alice, bob]).await;
    front.hold(false);
    let seen_by_carol = at_carol.list().await;
    let of_alice = seen_by_carol
        .iter()
        .find(|entry| entry.from.device == alice)
        .unwrap();
    assert_eq!(of_alice.data, "Alice");
    assert_eq!(of_alice.from.person, Some(scene.person));
    assert_eq!(of_alice.from.level, Level::Write);
    assert!(at_carol.mine().is_none(), "Carol never entered");
    lists(&at_alice, &[bob]).await;

    // From here until Alice lists Bob again, nothing Bob sends reaches the
    // peer, his keep-alive included: the frame of his the peer keeps stays
    // the one Alice holds. One of his on its way lands first.
    bobs_front.hold(true);
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Alice's socket is cut with no close, and nothing she sends reaches
    // the peer meanwhile, so the connection she opens again does not get
    // through yet: the peer says `Gone`, and Bob and Carol drop her, with
    // no other path to wait for.
    let (mut at_bobs, mut at_carols) = (changes(&scene.bob).await, changes(&scene.carol).await);
    let mut at_alices = changes(&scene.alice).await;
    let cut = Instant::now();
    front.hold(true);
    front.cut();
    lists(&at_bob, &[]).await;
    lists(&at_carol, &[bob]).await;
    let gone = cut.elapsed();
    assert!(gone < LINGER, "Alice dropped after {gone:?}");
    assert_eq!(dropped_by(&mut at_bobs, alice), ChangeCause::Gone);
    assert_eq!(dropped_by(&mut at_carols, alice), ChangeCause::Gone);

    // Alice's device opens the lost connection again by itself, on the
    // same `Peer`, and her application makes no call: she is listed again,
    // with her value.
    until("the loss shown", || async { alices.status().losses == 1 }).await;
    assert!(alices.status().closed.is_none());
    assert_eq!(at_alice.mine().as_deref(), Some("Alice"));
    // Bob's value went with her only connection.
    lists(&at_alice, &[]).await;
    assert_eq!(dropped_by(&mut at_alices, bob), ChangeCause::Closed);
    front.hold(false);
    until("the space granted again", || async {
        let status = alices.status();
        status.connected && status.spaces.contains(&scene.spaces[0].id())
    })
    .await;
    assert_eq!(scene.alice.peers().len(), 1);
    lists(&at_bob, &[alice]).await;
    lists(&at_carol, &[alice, bob]).await;
    assert_eq!(here(&at_bob).await, vec![(alice, "Alice".to_owned())]);
    // Alice holds Bob's value again at once, from the frame the peer
    // keeps, which is the one she held: nothing Bob sent since has reached
    // the peer.
    lists(&at_alice, &[bob]).await;
    assert!(taken_again(&mut at_alices, bob));
    assert_eq!(here(&at_alice).await, vec![(bob, "Bob".to_owned())]);
    bobs_front.hold(false);

    // Alice leaves: Bob and Carol drop her at once.
    let (mut at_bobs, mut at_carols) = (changes(&scene.bob).await, changes(&scene.carol).await);
    let left = Instant::now();
    at_alice.leave().await.unwrap();
    lists(&at_bob, &[]).await;
    lists(&at_carol, &[bob]).await;
    let leaving = left.elapsed();
    assert!(leaving < LINGER, "Alice dropped after {leaving:?}");
    assert_eq!(dropped_by(&mut at_bobs, alice), ChangeCause::Frame);
    assert_eq!(dropped_by(&mut at_carols, alice), ChangeCause::Frame);

    // Alice enters again. Then nothing she sends reaches the peer any more,
    // and Bob removes her person: Bob drops her at once, and Carol once the
    // removal reaches her through the peer, with no frame from Alice.
    at_alice.enter(&"Alice again".to_owned()).await.unwrap();
    until("Alice listed again", || async {
        here(&at_bob).await == vec![(alice, "Alice again".to_owned())]
    })
    .await;
    lists(&at_carol, &[alice, bob]).await;
    front.hold(true);
    let (mut at_bobs, mut at_carols) = (changes(&scene.bob).await, changes(&scene.carol).await);
    let removed = Instant::now();
    scene.spaces[1].remove(scene.person).await.unwrap();
    lists(&at_bob, &[]).await;
    lists(&at_carol, &[bob]).await;
    let removal = removed.elapsed();
    assert!(removal < LINGER, "Alice dropped after {removal:?}");
    // The roster dropped her, not her connection: it is still open.
    assert_eq!(dropped_by(&mut at_bobs, alice), ChangeCause::Roster);
    assert_eq!(dropped_by(&mut at_carols, alice), ChangeCause::Roster);
    assert_eq!(here(&at_carol).await, vec![(bob, "Bob".to_owned())]);
    front.hold(false);

    scene.close().await;
    peer.shutdown().await;
}

/// The same scene, with a peer whose `ephemeral` extension is off, as by
/// default: entering succeeds, nothing reports that the peer relays
/// nothing, and nobody is ever listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_the_peers_extension_off_entering_succeeds_and_nobody_is_ever_listed() {
    let peer = spawn_with(PeerOptions {
        settings: frasil_relay::Settings::open_core(),
        ..PeerOptions::default()
    })
    .await
    .unwrap();
    assert!(!peer.peer.extensions().ephemeral);
    let scene = Scene::new().await;
    let presences: Vec<Presence<String>> = (0..3).map(|at| scene.presence(at)).collect();
    for (device, space) in [&scene.alice, &scene.bob, &scene.carol]
        .into_iter()
        .zip(&scene.spaces)
    {
        connect(device, &peer.origin, space).await;
    }
    presences[0].enter(&"Alice".to_owned()).await.unwrap();
    presences[1].enter(&"Bob".to_owned()).await.unwrap();
    assert_eq!(presences[0].mine().as_deref(), Some("Alice"));
    // Every connection is granted the space; its live channel is not
    // relayed, and nothing says so.
    for _ in 0..25 {
        for presence in &presences {
            assert!(presence.list().await.is_empty());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    scene.close().await;
    peer.shutdown().await;
}
