//! Administration connections (transport.md, section 3.10; peers.md,
//! "Administration connections"): a device stores its administrator
//! pseudonym's skeleton events at a peer only on a fresh connection that
//! presents that pseudonym, never on its space-traffic connection. Every
//! wait has a deadline, and nothing leaves the host.

use frasil::advanced::peer::{
    PeerHandle, administer_iroh, administer_server, connect_iroh_origin, connect_server,
};
use frasil::advanced::{AdapterRegistry, Connect, Engine, Platform};
use frasil::{Device, Level, MemberId, Options, SpaceId, Storage};
use frasil_conformance::spawn_loopback;
use frasil_events::EventId;
use frasil_peers::body::StorageBody;
use frasil_relay::blobs::{BlobError, Blobs};
use frasil_relay::testing::{refuse_events, spawn_with};
use frasil_space::{HistoryMode, Via};
use frasil_store::BoxFuture;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
        .await
        .expect("a device")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enrolment_is_stored_on_an_administration_connection() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let bob = device(2).await;
    let space = alice.engine().create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    // Alice grants Bob's device `administer`: Bob enrols a fresh
    // pseudonym in the administrator slot, a skeleton event of his own.
    alice
        .engine()
        .grant_administrator(
            space,
            bob.engine().public_keys().clone(),
            255,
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
    let enrolment = bob.engine().enrol(&space).await.unwrap();
    assert!(enrolment.is_some() || !bob.engine().outbox(&space).await.is_empty());
    bob.connect(&peer.origin).await.unwrap();
    // His space-traffic connection withholds it; the upkeep stores it on an
    // administration connection, and the peer acknowledges it.
    tokio::time::timeout(Duration::from_secs(30), async {
        while !bob.engine().outbox(&space).await.is_empty() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("every change of Bob durable at the peer");
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erased_space_leaves_no_local_stream() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "Hello"))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(60), async {
        while !space.is_durable().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("durable within the deadline");
    assert_eq!(space.streams().await.unwrap().len(), 1);

    tokio::time::timeout(Duration::from_secs(60), space.erase())
        .await
        .expect("within the deadline")
        .unwrap();
    // The peer holds the erasure; the device holds nothing of the space.
    let event = frasil_events::EventId(*space.id().as_bytes());
    assert!(!alice.engine().spaces().await.contains(&event));
    assert!(alice.space(space.id()).await.is_err());
    assert!(space.streams().await.is_err());
    assert!(alice.engine().outbox(&event).await.is_empty());

    alice.close().await.unwrap();
    peer.shutdown().await;
}

/// A peer that executes the erasure before the device reads its
/// acknowledgement, as when another administration connection stored it,
/// refuses the device's next present `erased`: the peer erased the space,
/// and the device then drops it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erasure_executed_before_its_acknowledgement_is_read_leaves_the_device() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(3).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "Hello"))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(60), async {
        while !space.is_durable().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("durable within the deadline");

    let id = *space.id().as_bytes();
    let withholding = frasil_relay::testing::withhold_acknowledgements(id);
    tokio::time::timeout(Duration::from_secs(60), space.erase())
        .await
        .expect("within the deadline")
        .unwrap();
    // No acknowledgement reached the device; the peer erased the space.
    assert!(withholding.withheld() > 0);
    assert!(peer.peer.erased(&id));
    let event = frasil_events::EventId(id);
    assert!(!alice.engine().spaces().await.contains(&event));
    assert!(alice.space(space.id()).await.is_err());
    assert!(space.streams().await.is_err());
    assert!(alice.engine().outbox(&event).await.is_empty());

    alice.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wait_durable_returns_at_acknowledgement_or_at_its_deadline() {
    let alice = device(5).await;
    let bob = device(6).await;
    let space = alice.create_space().await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "Hello"))
        .await
        .unwrap();
    // No peer: the wait ends at its deadline, and the changes stay.
    let started = tokio::time::Instant::now();
    let refused = space.wait_durable(Duration::from_millis(200)).await;
    assert!(
        matches!(refused, Err(frasil::Error::Connection(_))),
        "{refused:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!space.is_durable().await);

    // With a peer, it returns once the peer acknowledged every change, a
    // change of who administers included.
    let peer = spawn_loopback().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    space.wait_durable(Duration::from_secs(30)).await.unwrap();
    assert!(space.is_durable().await);
    alice
        .engine()
        .grant_administrator(
            frasil_events::EventId(*space.id().as_bytes()),
            bob.engine().public_keys().clone(),
            255,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    space.wait_durable(Duration::from_secs(30)).await.unwrap();
    assert!(space.is_durable().await);
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wait_durable_alone_delivers_newly_created_spaces() {
    // Each new space needs its administrator skeleton at the peer before the
    // peer acknowledges its genesis, so only an administration connection
    // makes it durable; `wait_durable` drives that connection itself, with
    // no `flush` beside it.
    let peer = spawn_loopback().await.unwrap();
    let alice = device(7).await;
    alice.connect(&peer.origin).await.unwrap();
    for round in 0..12 {
        let space = alice.create_space().await.unwrap();
        let note = space.create_document().unwrap();
        note.edit(|doc| doc.get_text("body").insert(0, "Recovery sheet"))
            .await
            .unwrap();
        assert!(!space.is_durable().await, "round {round}");
        space
            .wait_durable(Duration::from_secs(15))
            .await
            .unwrap_or_else(|error| panic!("round {round}: {error}"));
        assert!(space.is_durable().await, "round {round}");
    }
    alice.close().await.unwrap();
    peer.shutdown().await;
}

async fn engine(key: u8) -> Engine {
    Engine::create(
        Platform::memory(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device")
    .0
}

async fn until<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    tokio::time::timeout(Duration::from_secs(30), async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what} within the deadline"));
}

fn granted(link: &PeerHandle, space: &EventId) -> bool {
    link.status().granted.contains_key(space)
}

/// The device's own skeleton cut of `space` that no peer acknowledged,
/// and the record object it names.
async fn pending_cut(device: &Engine, space: &EventId) -> (EventId, [u8; 64]) {
    let pending = device.outbox(space).await;
    device
        .events(space)
        .await
        .into_iter()
        .find_map(|signed| {
            let event = frasil_events::decode(&signed).ok()?;
            if !pending.contains(&event.id()) {
                return None;
            }
            let body = StorageBody::read(event.unverified_body()).ok()?;
            Some((event.id(), body.cut()?.record))
        })
        .expect("a pending cut")
}

/// A skeleton cut goes on an administration connection once the peer
/// answered an upload of its record object on the space's connection, and
/// not before (roster.md, "The record object"; peers.md,
/// "Administration connections").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_goes_once_the_peer_answered_its_record_upload() {
    let peer = spawn_loopback().await.unwrap();
    let alice = engine(31).await;
    let space = alice.create_space().await.unwrap();
    let link = connect_server(&alice, &peer.origin, vec![space])
        .await
        .unwrap();
    until("granted", || async { granted(&link, &space) }).await;
    alice.propose_checkpoint(space).await.unwrap();
    let (cut, record) = pending_cut(&alice, &space).await;

    administer_server(&alice, &peer.origin, space)
        .await
        .expect("the administration connection runs");
    assert!(alice.outbox(&space).await.contains(&cut), "the cut waits");

    assert!(
        link.upload(space, record).await.unwrap(),
        "the peer holds it"
    );
    until("the cut acknowledged", || async {
        let _ = administer_server(&alice, &peer.origin, space).await;
        !alice.outbox(&space).await.contains(&cut)
    })
    .await;
    link.close();
    peer.shutdown().await;
}

/// A device reaches a peer over iroh by its origin and the endpoint keys
/// its discovery lists, and opens an administration connection by one of
/// those keys: the record object uploaded on the first lets the cut go on
/// the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn over_iroh_by_origin_a_cut_goes_to_one_of_the_origins_keys() {
    let peer = spawn_loopback().await.unwrap();
    let iroh = peer.iroh.clone().expect("iroh");
    let alice = engine(32).await;
    let space = alice.create_space().await.unwrap();
    let link = connect_iroh_origin(
        &alice,
        &peer.origin,
        &[(iroh.endpoint, iroh.addresses.clone())],
        &[],
        frasil_iroh::Config::loopback,
        vec![space],
    )
    .await
    .unwrap();
    until("granted", || async { granted(&link, &space) }).await;
    alice.propose_checkpoint(space).await.unwrap();
    let (cut, record) = pending_cut(&alice, &space).await;
    assert!(
        link.upload(space, record).await.unwrap(),
        "the peer holds it"
    );
    until("the cut acknowledged", || async {
        let _ = administer_iroh(
            &alice,
            iroh.endpoint,
            &iroh.addresses,
            &[],
            frasil_iroh::Config::loopback,
            space,
        )
        .await;
        !alice.outbox(&space).await.contains(&cut)
    })
    .await;
    link.close();
    peer.shutdown().await;
}

/// Connects over the server binding, and holds the first administration
/// connection back until the test lets it go, when it opens none: the
/// device's own administration round waits behind it meanwhile.
struct Gated {
    gate: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    entered: Arc<AtomicBool>,
}

impl Connect for Gated {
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
        let gate = self.gate.lock().unwrap().take();
        let entered = self.entered.clone();
        Box::pin(async move {
            if let Some(gate) = gate {
                entered.store(true, Ordering::Release);
                let _ = gate.await;
                return Ok(false);
            }
            administer_server(&engine, &url, space).await
        })
    }
}

/// An erasure signed after a skeleton cut whose record object the peer
/// has not taken, before the device's own administration round uploaded
/// it: the erasure uploads it, the cut and the erasure go, and the space
/// leaves the device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erasure_after_a_cut_uploads_the_cuts_record() {
    let peer = spawn_loopback().await.unwrap();
    let (open, gate) = tokio::sync::oneshot::channel();
    let entered = Arc::new(AtomicBool::new(false));
    let connector = Gated {
        gate: Mutex::new(Some(gate)),
        entered: entered.clone(),
    };
    let alice = Device::open_with(
        Storage::Memory,
        &[33; 32],
        Options::new().loopback().connect_with(Arc::new(connector)),
    )
    .await
    .unwrap();
    let bob = engine(34).await;
    let id = alice.engine().create_space().await.unwrap();
    let space = alice.space(SpaceId::from_bytes(id.0)).await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    // A skeleton event of Alice's own: the device's administration round
    // opens a connection for it, which the connector holds.
    alice
        .engine()
        .grant_administrator(
            id,
            bob.public_keys().clone(),
            200,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    until("the round held", || async {
        entered.load(Ordering::Acquire)
    })
    .await;
    alice.engine().propose_checkpoint(id).await.unwrap();
    let (cut, _) = pending_cut(alice.engine(), &id).await;
    // The held round ends once the cut went: when the erasure drops the
    // space, it waits for the round.
    let release = tokio::spawn({
        let engine = alice.engine().clone();
        async move {
            while engine.outbox(&id).await.contains(&cut) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            drop(open);
        }
    });
    // Once a peer acknowledged the erasure, the space goes from the
    // device; its end, presenting the residue at each peer, is not what
    // this test waits for.
    let erasing = tokio::spawn({
        let space = space.clone();
        async move { space.erase().await }
    });
    let sid = SpaceId::from_bytes(id.0);
    until("the erasure acknowledged and the space gone", || async {
        erasing.is_finished() || alice.space(sid).await.is_err()
    })
    .await;
    if erasing.is_finished() {
        erasing.await.unwrap().expect("the erasure acknowledged");
    } else {
        erasing.abort();
    }
    release.await.unwrap();
    peer.shutdown().await;
}

/// A peer's piece store that refuses every piece: the peer answers each
/// object upload `busy`, the record object of a checkpoint among them.
#[derive(Default)]
struct NoPieces {
    refused: std::sync::atomic::AtomicUsize,
}

impl Blobs for NoPieces {
    fn put<'a>(
        &'a self,
        _key: &'a str,
        _bytes: Vec<u8>,
    ) -> futures_util::future::BoxFuture<'a, Result<(), BlobError>> {
        self.refused.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(BlobError("no room".into())) })
    }

    fn get<'a>(
        &'a self,
        _key: &'a str,
    ) -> futures_util::future::BoxFuture<'a, Result<Option<Vec<u8>>, BlobError>> {
        Box::pin(async { Ok(None) })
    }

    fn delete<'a>(
        &'a self,
        _key: &'a str,
    ) -> futures_util::future::BoxFuture<'a, Result<(), BlobError>> {
        Box::pin(async { Ok(()) })
    }
}

/// A peer whose piece store refuses every piece, and Alice's device
/// connected to it, founder of a space with a checkpoint proposed whose
/// record object the peer refused on her own administration round: the
/// skeleton cut waits.
async fn a_refused_record() -> (frasil_relay::testing::TestPeer, Device, EventId, EventId) {
    let blobs = Arc::new(NoPieces::default());
    let peer = spawn_with(frasil_relay::testing::Options {
        blobs: Some(blobs.clone()),
        ..frasil_conformance::options()
    })
    .await
    .unwrap();
    let alice = Device::open_with(Storage::Memory, &[35; 32], Options::new().loopback())
        .await
        .unwrap();
    let id = alice.engine().create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    until("the space at the peer", || async {
        peer.peer.usage(&id.0).is_some()
    })
    .await;
    alice.engine().propose_checkpoint(id).await.unwrap();
    let (cut, _) = pending_cut(alice.engine(), &id).await;
    until("the record refused", || async {
        blobs.refused.load(Ordering::SeqCst) > 0
    })
    .await;
    // With no erasure pending, the refused record holds the cut back.
    administer_server(alice.engine(), &peer.origin, id)
        .await
        .expect("the administration connection runs");
    assert!(
        alice.engine().outbox(&id).await.contains(&cut),
        "the cut waits for its record"
    );
    (peer, alice, id, cut)
}

/// A peer that refuses a skeleton cut's record object keeps the cut from
/// it, but not an erasure signed after the cut: the erasure takes the
/// cut along, the peer acknowledges it, and the space leaves the device
/// (peers.md, "Administration connections").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erasure_goes_with_a_cut_whose_record_the_peer_refused() {
    let (peer, alice, id, _) = a_refused_record().await;
    let sid = SpaceId::from_bytes(id.0);
    let space = alice.space(sid).await.unwrap();
    // Once a peer acknowledged the erasure, the space goes from the
    // device; its end, presenting the residue at each peer, is not what
    // this test waits for.
    let erasing = tokio::spawn({
        let space = space.clone();
        async move { space.erase().await }
    });
    until("the erasure acknowledged and the space gone", || async {
        erasing.is_finished() || alice.space(sid).await.is_err()
    })
    .await;
    if erasing.is_finished() {
        erasing.await.unwrap().expect("the erasure acknowledged");
    } else {
        erasing.abort();
    }
    assert!(alice.space(sid).await.is_err(), "the space left the device");
    peer.shutdown().await;
}

/// The device's own administration round takes the same cut along with
/// an erasure signed after it, though the peer refused the cut's record
/// again: the erasure reaches the peer without `Space::erase` asking.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_devices_round_sends_an_erasure_after_a_cut_whose_record_the_peer_refused() {
    let (peer, alice, id, cut) = a_refused_record().await;
    let erasure = alice.engine().request_erasure(id).await.unwrap();
    until("the cut and the erasure acknowledged", || async {
        let outbox = alice.engine().outbox(&id).await;
        !outbox.contains(&cut) && !outbox.contains(&erasure)
    })
    .await;
    alice.close().await.unwrap();
    peer.shutdown().await;
}

/// A device closes each administration connection when done with it, so an
/// administrator who changes who administers more often than the peer
/// allows the space administration connections at once has each change
/// stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn administration_goes_on_past_the_peers_bound_on_open_connections() {
    let mut options = frasil_conformance::options();
    options.settings.connections.admin_connections_per_space = 2;
    let peer = spawn_with(options).await.unwrap();
    let (alice, carol) = (device(1).await, device(2).await);
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let joining = carol
        .join_via_peer(&peer.origin, "Carol", |_, _| async { true })
        .await
        .unwrap();
    space
        .admit(joining.text(), Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(60), joining.joined())
        .await
        .expect("within the deadline")
        .unwrap();
    let member = MemberId::from_bytes(carol.engine().device_id().0);
    for change in 1..=8 {
        if change % 2 == 1 {
            space.raise(member, 100).await.unwrap();
        } else {
            space.set_level(member, Level::Write).await.unwrap();
        }
        space
            .wait_durable(Duration::from_secs(30))
            .await
            .unwrap_or_else(|error| panic!("change {change}: {error}"));
    }
}

/// A peer that refuses a device's skeleton event for good each time it is
/// sent (peers.md, 2.8 Refusal codes) is not asked again as fast as the
/// device asks for administration connections, here at each wait for
/// durability: after a connection that stored nothing, the next one for
/// the same events waits, longer each time, to at most the longest a
/// connection runs. Nothing is dropped meanwhile: once the peer stores
/// again, the event becomes durable with nothing asked of the
/// application.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_skeleton_event_refused_for_good_is_offered_again_at_a_bounded_rate() {
    let peer = spawn_loopback().await.unwrap();
    let (alice, bob) = (device(31).await, device(32).await);
    let space = alice.create_space().await.unwrap();
    let id = EventId(*space.id().as_bytes());
    alice.connect(&peer.origin).await.unwrap();
    alice
        .engine()
        .grant_administrator(
            id,
            bob.engine().public_keys().clone(),
            255,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    space.wait_durable(Duration::from_secs(30)).await.unwrap();
    // Bob's enrolment, the one skeleton event of his that waits.
    bob.engine().follow(id).await;
    bob.engine()
        .ingest(id, alice.engine().events(&id).await)
        .await
        .unwrap();
    bob.engine().enrol(&id).await.unwrap();
    let outbox = bob.engine().outbox(&id).await;
    let enrolment = bob
        .engine()
        .events(&id)
        .await
        .into_iter()
        .filter_map(|signed| frasil_events::decode(&signed).ok())
        .find(|event| {
            outbox.contains(&event.id()) && StorageBody::read(event.unverified_body()).is_ok()
        })
        .expect("the enrolment waits")
        .id();
    let refusals = refuse_events(id.0, "not_authorized", usize::MAX);
    bob.connect(&peer.origin).await.unwrap();
    let theirs = bob.space(space.id()).await.unwrap();
    // Each wait asks for an administration connection.
    let started = std::time::Instant::now();
    let mut asked = 0;
    while started.elapsed() < Duration::from_secs(2) {
        let _ = theirs.wait_durable(Duration::from_millis(25)).await;
        asked += 1;
    }
    let tries = refusals
        .refused()
        .iter()
        .filter(|event| **event == enrolment.0)
        .count();
    assert!(asked > 5, "asked {asked} times");
    assert!(
        (1..=3).contains(&tries),
        "the enrolment was sent {tries} times in 2 seconds"
    );

    refusals.set_remaining(0);
    until("the enrolment acknowledged", || async {
        !bob.engine().outbox(&id).await.contains(&enrolment)
    })
    .await;
    bob.close().await.unwrap();
    alice.close().await.unwrap();
    peer.shutdown().await;
}
