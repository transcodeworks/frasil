//! Leave requests end to end, through a peer on loopback (admission.md,
//! 3.17 Leave requests), in a build with no extension: a member that does
//! not administer leaves by request and its administrator removes it; a
//! device in the space only through its person leaves by a request for its
//! person, which removes the person's other device too; and an
//! administering device that restarts during its rank delay still acts on
//! the request, which it collects again from its device mailbox at the
//! peer. The leaver keeps its request for every peer of the space it
//! knows, from the commit that records that it left: a request made while
//! the peer is down reaches the administrator once the peer is back, one
//! made just before the leaver stops goes after it opens again, one made
//! after a restart goes to the peer its `peers` record names, and a leaver
//! that left asks again, keeps one set of deposits however often it asks,
//! and is removed once. A leaver whose only peer does not hold the space
//! keeps its request for a member connection, and writes nothing more
//! there. The administering device's acknowledgement reaches the leaver
//! through the peer, and the leaver is told once that its leave was acted
//! on, then of its removal.

use frasil::advanced::ManualClock;
use frasil::{Device, Error, Event, Level, Options, Space, Storage};
use frasil_conformance::spawn_loopback;
use frasil_events::EventId;
use frasil_transport::peer::mailbox_path;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

/// Waits until `check` holds, polling.
async fn until<F, Fut>(mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    within(async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
}

fn options() -> Options {
    Options::new().loopback().never_restored()
}

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], options())
        .await
        .expect("a device")
}

/// A directory of its own for a device's store, removed when dropped.
struct Directory(PathBuf);

impl Directory {
    fn new(name: &str) -> Self {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Self(std::env::temp_dir().join(format!(
            "frasil-leave-{name}-{}-{unique}",
            std::process::id()
        )))
    }

    async fn open(&self, key: u8) -> Device {
        self.open_with(key, options()).await
    }

    async fn open_with(&self, key: u8, options: Options) -> Device {
        Device::open_with(Storage::directory(&self.0), &[key; 32], options)
            .await
            .expect("a device")
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn event(space: &Space) -> EventId {
    EventId(*space.id().as_bytes())
}

/// Admits `newcomer` to `space` at `write` by an invitation, and returns
/// its view of the space.
async fn admit(space: &Space, newcomer: &Device) -> Space {
    let invitation = space
        .invite(Level::Write, "Alice's laptop", |_, _| async { true })
        .await
        .unwrap();
    let joined = within(newcomer.join(invitation.text(), "Newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();
    joined
}

async fn is_member(space: &Space, device: &Device) -> bool {
    space
        .members()
        .await
        .unwrap()
        .iter()
        .any(|member| member.id == device.id())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_leaves_by_request_through_the_peer() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let bob = device(2).await;
    let space = alice.create_space().await.unwrap();
    let link = alice.connect(&peer.origin).await.unwrap();
    let bobs = admit(&space, &bob).await;
    bob.connect(&peer.origin).await.unwrap();
    until(|| async { bobs.members().await.unwrap().len() == 2 }).await;

    // Alice is away until Bob has tried to write: once her removal of Bob
    // reached it, the write would be refused for that instead.
    link.close();
    until(|| async { link.status().closed.is_some() }).await;

    // Bob does not administer: it sends its request to Alice's device
    // mailbox at the peer, and from then on writes nothing there.
    within(bobs.leave()).await.unwrap();
    let note = bobs.create_document().unwrap();
    assert_eq!(
        note.edit(|doc| doc.get_text("body").insert(0, "after"))
            .await
            .unwrap_err(),
        Error::Class("Left")
    );
    // Alice, back, collects it and, after her rank delay, none for the only
    // administering device, removes Bob; Bob hears of it.
    alice.connect(&peer.origin).await.unwrap();
    until(|| async { !is_member(&space, &bob).await }).await;
    until(|| async { bobs.level().await.is_none() }).await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// A device in the space only through its person leaves by a request
/// naming its person, signed by the device. The administering device holds
/// the person's list, takes the request and removes the person: the
/// person's other device, which never asked, is not `Left` and writes after
/// the request, and reads the removal as any removal of its person.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_in_the_space_through_its_person_leaves_by_request_through_the_peer() {
    let peer = spawn_loopback().await.unwrap();
    let origin = peer.origin.clone();
    let alice = device(1).await;
    alice.connect(&origin).await.unwrap();
    let bob = device(2).await;
    let person = bob.make_person(&[2; 32]).await.unwrap();
    bob.connect(&origin).await.unwrap();
    let phone = device(3).await;
    phone.connect(&origin).await.unwrap();
    let joining = within(phone.join_person_via_peer(
        &origin,
        person,
        "Bob's phone",
        &[3; 32],
        |_, _| async { true },
    ))
    .await
    .unwrap();
    within(bob.admit_device(joining.text(), "Bob's laptop", |_, _| async { true }))
        .await
        .unwrap();
    within(joining.joined()).await.unwrap();

    // Alice holds Bob's list and grants his person `write`.
    alice
        .engine()
        .receive_list(bob.engine().list_events(person.as_bytes()).await)
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    space.grant_person(person, Level::Write).await.unwrap();
    within(space.wait_durable(Duration::from_secs(60)))
        .await
        .unwrap();
    let held = async |device: &Device| {
        within(async {
            loop {
                if let Ok(held) = device.space(space.id()).await
                    && held.level().await == Some(Level::Write)
                {
                    return held;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
    };
    let bobs = held(&bob).await;
    let phones = held(&phone).await;

    // Bob's laptop asks for his person, and writes nothing more there.
    within(bobs.leave()).await.unwrap();
    let note = bobs.create_document().unwrap();
    assert_eq!(
        note.edit(|doc| doc.get_text("body").insert(0, "after"))
            .await
            .unwrap_err(),
        Error::Class("Left")
    );
    // The phone never asked: it still writes.
    phones
        .create_document()
        .unwrap()
        .edit(|doc| doc.get_text("body").insert(0, "from the phone"))
        .await
        .unwrap();
    // Alice collects the request and removes the person; each of Bob's
    // devices hears of it.
    until(|| async { bobs.level().await.is_none() }).await;
    until(|| async { phones.level().await.is_none() }).await;
    until(|| async { !is_member(&space, &phone).await && !is_member(&space, &bob).await }).await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    phone.close().await.unwrap();
    peer.shutdown().await;
}

/// The request waits in an administering device's memory only, for its
/// rank delay; the device mailbox at the peer keeps the item after a
/// collection, and a device collects again from the start once it opens
/// again, so a restart during the rank delay loses nothing: the delay
/// starts again from the request's new first sight. The administering
/// device's clock moves only when the test moves it, so no delay passes
/// unless the test says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_that_restarts_during_its_rank_delay_still_removes_the_member() {
    let peer = spawn_loopback().await.unwrap();
    let alice_store = Directory::new("alice");
    let kim_store = Directory::new("kim");
    let alice = alice_store.open(1).await;
    let bob = device(2).await;
    let kim = kim_store.open(3).await;
    let space = alice.create_space().await.unwrap();
    let (sid, id) = (space.id(), event(&space));
    alice.connect(&peer.origin).await.unwrap();
    let bobs = admit(&space, &bob).await;
    bob.connect(&peer.origin).await.unwrap();
    let kims = admit(&space, &kim).await;
    kim.connect(&peer.origin).await.unwrap();
    space.raise(kim.id(), 255).await.unwrap();
    until(|| async { kims.level().await == Some(Level::Administer) }).await;
    until(|| async { bobs.members().await.unwrap().len() == 3 }).await;
    until(|| async { space.is_durable().await && kims.is_durable().await }).await;
    let admins = [alice.engine().device_id().0, kim.engine().device_id().0];
    alice.close().await.unwrap();
    kim.close().await.unwrap();
    drop((space, kims));

    // Bob signs its request, and each item goes to its administering
    // device's mailbox at the peer while both are closed.
    let leaving = bob.engine().leave(id).await.unwrap();
    assert_eq!(leaving.deposits.len(), 2);
    for (address, item) in &leaving.deposits {
        let status = frasil_conformance::http_client()
            .post(format!("{}{}", peer.origin, mailbox_path(3, address)))
            .body(item.clone())
            .send()
            .await
            .unwrap()
            .status();
        assert!(status.is_success(), "{status}");
    }
    // The administering device ranked second waits one rotation step; the
    // one ranked first, which would act at once, stays closed.
    let trigger = frasil_admission::leave::leave_trigger(&leaving.signed[0]);
    let rank = |device: &[u8; 32]| {
        frasil_space::leave::rank_delay(&id, &trigger, &admins, device, 1)
            .unwrap()
            .0
    };
    let (store, key) = if rank(&admins[0]) == 1 {
        (&alice_store, 1)
    } else {
        assert_eq!(rank(&admins[1]), 1);
        (&kim_store, 3)
    };
    drop((alice, kim));
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let late_device =
        async |clock: &Arc<ManualClock>| store.open_with(key, options().clock(clock.clone())).await;

    // It collects the request, and closes inside its rank delay, which
    // has not begun to pass.
    let clock = Arc::new(ManualClock::new(1_000, Some(wall)));
    let late = late_device(&clock).await;
    let lates = late.space(sid).await.unwrap();
    late.connect(&peer.origin).await.unwrap();
    until(|| async {
        late.mailbox_upkeep().await;
        late.engine().leave_requests_waiting(id).await == 1
    })
    .await;
    assert_eq!(late.engine().act_on_leave_requests(id).await.unwrap(), None);
    assert!(is_member(&lates, &bob).await);
    late.close().await.unwrap();
    drop((lates, late));

    // Opened again, it holds no request and Bob is still in, at rest.
    let clock = Arc::new(ManualClock::new(1_000, Some(wall)));
    let late = late_device(&clock).await;
    let lates = late.space(sid).await.unwrap();
    assert!(
        is_member(&lates, &bob).await,
        "the device removed Bob before it closed, so its restart proves nothing"
    );
    assert_eq!(late.engine().leave_requests_waiting(id).await, 0);
    // It collects the request once more, and removes Bob once its rank
    // delay has passed from that sight.
    late.connect(&peer.origin).await.unwrap();
    until(|| async {
        late.mailbox_upkeep().await;
        late.engine().leave_requests_waiting(id).await == 1
    })
    .await;
    assert_eq!(late.engine().act_on_leave_requests(id).await.unwrap(), None);
    assert!(is_member(&lates, &bob).await);
    clock.advance(
        frasil_base::time::Timer::RotationStep
            .spec()
            .maximum
            .unwrap(),
    );
    until(|| async { !is_member(&lates, &bob).await }).await;
    until(|| async { bobs.level().await.is_none() }).await;
    assert_eq!(late.engine().leave_requests_waiting(id).await, 0);

    late.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// The most a test moves a leaver's clock: short of the 30 days after which
/// a kept deposit is given up, so that a deposit that goes is delivered,
/// not expired.
const MOVED_AT_MOST: u64 = 29 * 24 * 3_600;

/// A leaver's manual clock, moved an hour at a time to bring what it keeps
/// due again.
struct Hours {
    clock: Arc<ManualClock>,
    moved: std::sync::atomic::AtomicU64,
}

impl Hours {
    fn new() -> Self {
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Self {
            clock: Arc::new(ManualClock::new(1_000, Some(wall))),
            moved: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn options(&self) -> Options {
        options().clock(self.clock.clone())
    }

    /// Moves the clock past any wait before a kept deposit goes again,
    /// attempts what is due, and says whether `device` still keeps any.
    async fn deposits_left(&self, device: &Device) -> bool {
        let moved = self
            .moved
            .fetch_add(3_601, std::sync::atomic::Ordering::SeqCst)
            + 3_601;
        assert!(
            moved < MOVED_AT_MOST,
            "the leaver's clock moved {moved} s and its deposits still wait: they would be given up, not delivered"
        );
        self.clock.advance(3_601);
        device.deposit_upkeep().await;
        device.waiting_deposits().await > 0
    }
}

/// How many deposits were delivered and given up, among the events that
/// came so far.
async fn deposits_reported(events: &mut frasil::Events) -> (usize, usize) {
    let (mut delivered, mut undelivered) = (0, 0);
    while let Ok(Some(event)) =
        tokio::time::timeout(Duration::from_millis(300), events.next()).await
    {
        match event {
            Event::Delivered { .. } => delivered += 1,
            Event::Undelivered { .. } => undelivered += 1,
            _ => {}
        }
    }
    (delivered, undelivered)
}

/// A peer that stops, and runs again on the same address with the same
/// records.
struct Restartable {
    store: Arc<frasil_store::MemoryStore>,
    blobs: Arc<frasil_relay::blobs::MemoryBlobs>,
}

impl Restartable {
    fn new() -> Self {
        Self {
            store: Arc::new(frasil_store::MemoryStore::new()),
            blobs: Arc::new(frasil_relay::blobs::MemoryBlobs::new()),
        }
    }

    fn options(
        &self,
        clock: Option<Arc<frasil_relay::clock::ManualClock>>,
        listen: Option<std::net::SocketAddr>,
    ) -> frasil_relay::testing::Options {
        let defaults = frasil_conformance::options();
        frasil_relay::testing::Options {
            store: Some(self.store.clone()),
            blobs: Some(self.blobs.clone()),
            clock,
            listen: listen.unwrap_or(defaults.listen),
            ..defaults
        }
    }

    async fn start(&self) -> frasil_relay::testing::TestPeer {
        frasil_relay::testing::spawn_with(self.options(None, None))
            .await
            .unwrap()
    }

    /// Runs `stopped` again on its address. Another process may hold the
    /// port for a moment after it was freed, so the bind is tried again
    /// for at most the deadline.
    async fn restart(&self, stopped: Stopped) -> frasil_relay::testing::TestPeer {
        within(async {
            loop {
                match frasil_relay::testing::spawn_with(
                    self.options(Some(stopped.clock.clone()), Some(stopped.listen)),
                )
                .await
                {
                    Ok(peer) => return peer,
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                }
            }
        })
        .await
    }
}

/// What a stopped peer runs again with.
struct Stopped {
    listen: std::net::SocketAddr,
    clock: Arc<frasil_relay::clock::ManualClock>,
}

/// Stops `peer`, and waits until `device` knows its connection is down.
async fn stop(peer: frasil_relay::testing::TestPeer, device: &Device) -> Stopped {
    let stopped = Stopped {
        listen: peer.http,
        clock: peer.clock.clone(),
    };
    peer.shutdown().await;
    until(|| async { device.peers().iter().all(|p| !p.status().connected) }).await;
    stopped
}

/// A member asks to leave while its peer is down and its administering
/// device away: its request is kept for the peer, at rest with its `Left`,
/// and goes once the peer runs again, where the administering device,
/// back, collects it and removes the member. The administering device is
/// away so that no member connection carries the request meanwhile. The
/// leaver's clock moves only when the test moves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_requested_while_the_peer_is_down_is_delivered_when_it_is_back() {
    let records = Restartable::new();
    let peer = records.start().await;
    let origin = peer.origin.clone();
    let alice_store = Directory::new("alice-down");
    let alice = alice_store.open(31).await;
    let hours = Hours::new();
    let bob = Device::open_with(Storage::Memory, &[32; 32], hours.options())
        .await
        .unwrap();
    let mut events = bob.events();
    let space = alice.create_space().await.unwrap();
    let sid = space.id();
    alice.connect(&origin).await.unwrap();
    let bobs = admit(&space, &bob).await;
    let link = bob.connect(&origin).await.unwrap();
    until(|| async { bobs.members().await.unwrap().len() == 2 }).await;
    // The peer grants Bob the space: it is a peer of the space.
    until(|| async { link.status().spaces.contains(&sid) }).await;
    until(|| async { space.is_durable().await }).await;
    alice.close().await.unwrap();
    drop((space, alice));

    // The peer stops; Bob asks to leave with no peer connected.
    let stopped = stop(peer, &bob).await;
    within(bobs.leave()).await.unwrap();
    assert_eq!(
        bobs.create_document()
            .unwrap()
            .edit(|doc| doc.get_text("body").insert(0, "after"))
            .await
            .unwrap_err(),
        Error::Class("Left")
    );
    assert!(
        bob.waiting_deposits().await > 0,
        "the request is kept to go"
    );
    // Attempts while the peer is down keep it.
    let set = bob.waiting_deposits().await;
    assert!(hours.deposits_left(&bob).await);
    let _ = deposits_reported(&mut events).await;

    // The peer runs again: the request goes there.
    let peer = records.restart(stopped).await;
    until(|| async { !hours.deposits_left(&bob).await }).await;
    assert_eq!(
        deposits_reported(&mut events).await,
        (set, 0),
        "the request was delivered to the peer, none given up"
    );

    // Alice, back, collects it and removes Bob.
    let alice = alice_store.open(31).await;
    let space = alice.space(sid).await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    until(|| async {
        alice.mailbox_upkeep().await;
        !is_member(&space, &bob).await
    })
    .await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// A member asks to leave with its peer connection closed, and its device
/// stops before any attempt: opened again, it still keeps the request,
/// and sends it, and the administering device removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_requested_just_before_the_device_stops_is_delivered_after_it_opens_again() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(33).await;
    let bob_store = Directory::new("bob-stops");
    let hours = Hours::new();
    let bob = bob_store.open_with(34, hours.options()).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let bobs = admit(&space, &bob).await;
    let sid = bobs.id();
    let link = bob.connect(&peer.origin).await.unwrap();
    until(|| async { bobs.members().await.unwrap().len() == 2 }).await;
    until(|| async { link.status().spaces.contains(&sid) }).await;

    // Bob closes its connection, asks to leave, and stops at once.
    link.close();
    until(|| async { !link.status().connected }).await;
    within(bobs.leave()).await.unwrap();
    bob.close().await.unwrap();
    drop((bobs, link, bob));

    // Opened again, Bob is still `Left`, still keeps the request, and
    // sends it once connected.
    let hours = Hours::new();
    let bob = bob_store.open_with(34, hours.options()).await;
    let bobs = bob.space(sid).await.unwrap();
    assert!(
        bob.waiting_deposits().await > 0,
        "the request outlasts a restart"
    );
    assert_eq!(
        bobs.create_document()
            .unwrap()
            .edit(|doc| doc.get_text("body").insert(0, "after"))
            .await
            .unwrap_err(),
        Error::Class("Left")
    );
    bob.connect(&peer.origin).await.unwrap();
    until(|| async { !hours.deposits_left(&bob).await }).await;
    until(|| async {
        alice.mailbox_upkeep().await;
        !is_member(&space, &bob).await
    })
    .await;
    until(|| async { bobs.level().await.is_none() }).await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// A member that has restarted and connected to no peer yet asks to leave:
/// its request is kept for the peer its `peers` record names, goes once it
/// connects there, and its administering device removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_is_kept_for_a_peer_known_only_from_the_peers_record() {
    let peer = spawn_loopback().await.unwrap();
    let alice_store = Directory::new("alice-record");
    let alice = alice_store.open(37).await;
    let bob_store = Directory::new("bob-record");
    let bob = bob_store.open(38).await;
    let space = alice.create_space().await.unwrap();
    let sid = space.id();
    alice.connect(&peer.origin).await.unwrap();
    let bobs = admit(&space, &bob).await;
    bob.connect(&peer.origin).await.unwrap();
    until(|| async { bobs.members().await.unwrap().len() == 2 }).await;
    until(|| async { bobs.is_durable().await }).await;
    // The peer that granted Bob the space is kept as one of its peers.
    until(|| async { !bobs.known_peers().await.unwrap().is_empty() }).await;
    until(|| async { space.is_durable().await }).await;
    bob.close().await.unwrap();
    alice.close().await.unwrap();
    drop((bobs, bob, space, alice));

    // Opened again, Bob has no connection: the peer is known only from
    // the space's `peers` record.
    let hours = Hours::new();
    let bob = bob_store.open_with(38, hours.options()).await;
    let bobs = bob.space(sid).await.unwrap();
    assert!(bob.peers().is_empty());
    assert_eq!(
        bobs.known_peers().await.unwrap(),
        [peer.origin.trim_end_matches('/').to_owned()]
    );
    within(bobs.leave()).await.unwrap();
    assert!(
        bob.waiting_deposits().await > 0,
        "the request is kept for the peer the record names"
    );
    bob.connect(&peer.origin).await.unwrap();
    until(|| async { !hours.deposits_left(&bob).await }).await;

    let alice = alice_store.open(37).await;
    let space = alice.space(sid).await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    until(|| async {
        alice.mailbox_upkeep().await;
        !is_member(&space, &bob).await
    })
    .await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// A member whose only peer connection is to a peer that does not hold
/// the space, with no administering device connected, deposits nothing:
/// it keeps its request sealed to the administering device for the next
/// member connection with it, and writes nothing more there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_whose_only_peer_does_not_hold_the_space_keeps_its_request_for_a_member_connection()
 {
    // A closed peer: it hosts no space it was not given.
    let peer = frasil_relay::testing::spawn_with(frasil_relay::testing::Options {
        settings: frasil_relay::Settings {
            hosting: frasil_relay::Hosting::Closed,
            ..frasil_conformance::settings()
        },
        ..frasil_conformance::options()
    })
    .await
    .unwrap();
    let alice = device(39).await;
    let bob = device(40).await;
    // A hosted space, joined over a nearby connection: Alice connects to
    // no peer, so the welcome names none.
    let space = alice.create_space().await.unwrap();
    let bobs = admit(&space, &bob).await;
    until(|| async { bobs.level().await == Some(Level::Write) }).await;
    let link = bob.connect(&peer.origin).await.unwrap();
    // The peer stores no event of a space it does not host.
    until(|| async { link.status().refused_changes > 0 }).await;
    assert!(link.status().connected);
    assert!(link.status().spaces.is_empty());
    alice.close().await.unwrap();
    until(|| async { bobs.connected_members().is_empty() }).await;
    assert!(bobs.known_peers().await.unwrap().is_empty());

    within(bobs.leave()).await.unwrap();
    assert_eq!(bob.waiting_deposits().await, 0, "no deposit at that peer");
    assert_eq!(bobs.level().await, Some(Level::Write));
    let after = bobs
        .create_document()
        .unwrap()
        .edit(|doc| doc.get_text("body").insert(0, "after"))
        .await;
    assert_eq!(after.unwrap_err(), Error::Class("Left"));
    assert!(!bobs.leave_acted_on().await);

    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// A member that left asks again while its peer is down and its
/// administering device away: each request is signed and kept anew, and
/// replaces the deposits of the one before, so that one set waits however
/// often it asks. Back, the peer takes it, and the administering device
/// keeps one waiting request for the member and removes it once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_left_asks_again_and_is_removed_once() {
    let records = Restartable::new();
    let peer = records.start().await;
    let origin = peer.origin.clone();
    let alice_store = Directory::new("alice-again");
    let alice = alice_store.open(35).await;
    let hours = Hours::new();
    let bob = Device::open_with(Storage::Memory, &[36; 32], hours.options())
        .await
        .unwrap();
    let mut events = bob.events();
    let space = alice.create_space().await.unwrap();
    let (sid, id) = (space.id(), event(&space));
    alice.connect(&origin).await.unwrap();
    let bobs = admit(&space, &bob).await;
    let link = bob.connect(&origin).await.unwrap();
    until(|| async { bobs.members().await.unwrap().len() == 2 }).await;
    until(|| async { link.status().spaces.contains(&sid) }).await;
    until(|| async { space.is_durable().await }).await;
    alice.close().await.unwrap();
    drop((space, alice));

    // The first request goes at once.
    within(bobs.leave()).await.unwrap();
    assert_eq!(
        bobs.create_document()
            .unwrap()
            .edit(|doc| doc.get_text("body").insert(0, "after"))
            .await
            .unwrap_err(),
        Error::Class("Left")
    );
    assert_eq!(
        bob.waiting_deposits().await,
        0,
        "the first request is at the peer"
    );

    // Left, with the peer down, Bob asks again three times: each request
    // is kept anew, in place of the one before.
    let stopped = stop(peer, &bob).await;
    within(bobs.leave()).await.unwrap();
    let set = bob.waiting_deposits().await;
    assert!(set > 0, "asking again signs and keeps a new request");
    for _ in 0..2 {
        within(bobs.leave()).await.unwrap();
        assert_eq!(bob.waiting_deposits().await, set, "one set is kept");
    }
    assert!(hours.deposits_left(&bob).await);
    let _ = deposits_reported(&mut events).await;

    // The peer, back, takes the last request.
    let peer = records.restart(stopped).await;
    until(|| async { !hours.deposits_left(&bob).await }).await;
    assert_eq!(
        deposits_reported(&mut events).await,
        (set, 0),
        "the request asked again was delivered, none given up"
    );

    // Alice, back, holds one waiting request for Bob, and removes him once.
    let alice = alice_store.open(35).await;
    let space = alice.space(sid).await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    until(|| async {
        alice.mailbox_upkeep().await;
        !is_member(&space, &bob).await
    })
    .await;
    until(|| async { bobs.level().await.is_none() }).await;
    alice.mailbox_upkeep().await;
    assert_eq!(alice.engine().leave_requests_waiting(id).await, 0);
    assert_eq!(
        alice.engine().act_on_leave_requests(id).await.unwrap(),
        None
    );
    assert!(!is_member(&space, &bob).await);

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// The next of `space`'s leave events among `events`: that its leave was
/// acted on, or its removal.
async fn next_leave_event(events: &mut frasil::Events, space: frasil::SpaceId) -> Event {
    within(async {
        loop {
            match events.next().await.expect("the device is open") {
                event @ (Event::LeaveActedOn { space: s } | Event::Removed { space: s })
                    if s == space =>
                {
                    return event;
                }
                _ => {}
            }
        }
    })
    .await
}

/// A member leaves through the peer while its administering device is
/// away, and closes. The administering device, back, collects the request,
/// removes the member, and deposits its acknowledgement in the member's
/// device mailbox at the peer. The member, back with no member
/// connection and its space's sync paused so that its removal cannot reach
/// it first, collects the
/// acknowledgement and is told that its leave was acted on; once the sync
/// resumes, it is told of its removal, and not again of its leave.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_acknowledgement_reaches_the_leaver_through_the_peer() {
    let peer = spawn_loopback().await.unwrap();
    let alice_store = Directory::new("ack-alice");
    let bob_store = Directory::new("ack-bob");
    let alice = alice_store.open(41).await;
    let bob = bob_store.open(42).await;
    let bob_id = bob.id();
    let space = alice.create_space().await.unwrap();
    let sid = space.id();
    alice.connect(&peer.origin).await.unwrap();
    let bobs = admit(&space, &bob).await;
    let link = bob.connect(&peer.origin).await.unwrap();
    until(|| async { bobs.members().await.unwrap().len() == 2 }).await;
    until(|| async { link.status().spaces.contains(&sid) }).await;
    until(|| async { space.is_durable().await }).await;
    alice.close().await.unwrap();
    drop((space, alice));
    until(|| async { bobs.connected_members().is_empty() }).await;

    within(bobs.leave()).await.unwrap();
    assert_eq!(
        bob.waiting_deposits().await,
        0,
        "the request is at the peer"
    );
    assert!(!bobs.leave_acted_on().await);
    bob.close().await.unwrap();
    drop((bobs, link, bob));

    // Back, on a clock that moves past any wait before a deposit goes
    // again, as the device's own upkeep may be attempting it too.
    let hours = Hours::new();
    let alice = alice_store.open_with(41, hours.options()).await;
    let space = alice.space(sid).await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    until(|| async {
        alice.mailbox_upkeep().await;
        space
            .members()
            .await
            .unwrap()
            .iter()
            .all(|member| member.id != bob_id)
    })
    .await;

    // Bob opens again with no socket of its own for member connections,
    // so that only the peer carries the answer to it.
    let bob = bob_store.open_with(42, options().relay_only()).await;
    bob.pause_sync([sid]);
    let mut events = bob.events();
    let bobs = bob.space(sid).await.unwrap();
    bob.connect(&peer.origin).await.unwrap();
    until(|| async {
        hours.deposits_left(&alice).await;
        bob.mailbox_upkeep().await;
        bobs.leave_acted_on().await
    })
    .await;
    assert!(bobs.connected_members().is_empty());
    assert_eq!(
        next_leave_event(&mut events, sid).await,
        Event::LeaveActedOn { space: sid }
    );
    assert_eq!(bobs.level().await, Some(Level::Write), "not removed yet");
    bob.resume_sync([sid]);
    assert_eq!(
        next_leave_event(&mut events, sid).await,
        Event::Removed { space: sid }
    );
    assert!(bobs.leave_acted_on().await);

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}
