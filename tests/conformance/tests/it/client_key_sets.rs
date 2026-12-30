//! Key-set statements end to end through a peer (crypto.md, 2.7 "Key
//! sets", 3.11 "Checking a key-set statement" and 3.12 "Key-set pins").
//!
//! - Two devices share a space through a peer. Each writes its statement,
//!   a unit of type `frasil:key-set` in the system stream, just before its
//!   first unit there, once; each pins the other's; both pins survive both
//!   devices opening again, and neither writes a second statement there.
//! - A second statement of one device's, at `seq` 1 with another
//!   continuity key, signed by that device's own keys and carried by a
//!   unit it writes, is reported to the other as `KeySetConflict`: its pin
//!   stays, the unit is valid, nobody is forked, and the space carries on.
//! - With ext-unhosted-spaces, two members of an unhosted space pin each
//!   other's statements over their member connection alone.
//!
//! The peer opens no unit: it stores and serves a statement unit as any
//! unit of the system stream. Nothing leaves the host, and every wait has
//! a deadline.

use frasil::advanced::peer::{PeerHandle, connect_server};
use frasil::advanced::{
    AdapterRegistry, Engine, KeySetNews, MemorySlot, MemoryStore, OsRandom, Platform, Random,
};
use frasil_conformance::spawn_loopback;
use frasil_crypto::continuity::ContinuityKey;
use frasil_crypto::key_set::{self, Pin, Statement};
use frasil_crypto::primitives::ed25519_public;
use frasil_crypto::schemes::Signer;
use frasil_crypto::wrap::xwing_public;
use frasil_events::{EventId, kind};
use frasil_relay::testing::TestPeer;
use frasil_space::{HistoryMode, Level, Via};
use frasil_store::{DeviceBoundSlot, Store};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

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

/// The system's random source, keeping every draw of 32 bytes, so that the
/// test can sign as the device it made.
#[derive(Default)]
struct Recorded(Mutex<Vec<[u8; 32]>>);

impl Random for Recorded {
    fn fill(&self, out: &mut [u8]) -> frasil::Result<()> {
        OsRandom.fill(out)?;
        if let Ok(draw) = <[u8; 32]>::try_from(&*out) {
            self.0.lock().unwrap().push(draw);
        }
        Ok(())
    }
}

/// A device whose store and slot outlive its engine, so that it opens
/// again as after a restart.
struct Held {
    key: u8,
    store: Arc<MemoryStore>,
    slot: Arc<MemorySlot>,
    sealed: Vec<u8>,
    random: Arc<Recorded>,
}

impl Held {
    fn platform(&self) -> Platform {
        Platform::new(
            Arc::clone(&self.store) as Arc<dyn Store>,
            Arc::clone(&self.slot) as Arc<dyn DeviceBoundSlot>,
        )
    }

    async fn create(key: u8) -> (Engine, Self) {
        let mut held = Self {
            key,
            store: Arc::new(MemoryStore::new()),
            slot: Arc::new(MemorySlot::new()),
            sealed: Vec::new(),
            random: Arc::new(Recorded::default()),
        };
        let (engine, sealed) = Engine::create(
            held.platform().with_random(held.random.clone()),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("a device");
        held.sealed = sealed.to_vec();
        (engine, held)
    }

    async fn open(&self) -> Engine {
        Engine::open(
            self.platform(),
            &self.sealed,
            &[self.key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("opened again")
    }

    /// The device's signer, from the draws that made its keys: its
    /// identity, X-Wing and ML-DSA-65 seeds, drawn in that order.
    fn signer(&self, engine: &Engine) -> Signer {
        let draws = self.random.0.lock().unwrap().clone();
        let ed = engine.public_keys().ed;
        let at = draws
            .iter()
            .position(|draw| ed25519_public(draw) == ed.0)
            .expect("the identity seed was drawn");
        let signer = Signer::from_seeds(
            &draws[at],
            &draws[at + 2],
            Some(&xwing_public(&draws[at + 1])),
        );
        assert_eq!(*signer.device_id(), engine.device_id());
        signer
    }
}

async fn server(engine: &Engine, peer: &TestPeer, space: EventId) -> PeerHandle {
    connect_server(engine, &peer.origin, vec![space])
        .await
        .expect("a WebSocket connection")
}

/// What `engine` holds of `author`'s chain in `space`, by `seq`: each
/// event's ID, `prev`, and whether it is a unit of the system stream.
async fn chain(
    engine: &Engine,
    space: EventId,
    author: frasil_crypto::device::DeviceId,
) -> Vec<(u64, EventId, Option<EventId>, bool)> {
    let system = engine
        .read(&space, |r| r.system_stream())
        .await
        .unwrap()
        .expect("the system stream");
    let mut out: Vec<_> = engine
        .events(&space)
        .await
        .iter()
        .filter_map(|bytes| {
            let event = frasil_events::decode(bytes).unwrap();
            (*event.author() == author).then(|| {
                let in_system = event.kind() == kind::UNIT
                    && frasil_units::unit::Unit::check_at_peer(bytes)
                        .is_ok_and(|unit| unit.body.stream == system);
                (event.seq(), event.id(), event.prev(), in_system)
            })
        })
        .collect();
    out.sort_unstable_by_key(|(seq, ..)| *seq);
    out
}

/// `author`'s statement units that `engine` holds in `space`: its units of
/// the system stream, none of other types in these scenes, its key-set
/// statement unit and then its feature statement unit (units.md, 3.11
/// "Feature statements"), each with the author's unit just after it, which
/// names it as its `prev`.
async fn statements(
    engine: &Engine,
    space: EventId,
    author: frasil_crypto::device::DeviceId,
) -> Vec<EventId> {
    let chain = chain(engine, space, author).await;
    let mut out = Vec::new();
    for (at, (_, id, _, in_system)) in chain.iter().enumerate() {
        if *in_system {
            if let Some((_, _, prev, _)) = chain.get(at + 1) {
                assert_eq!(*prev, Some(*id), "the next unit follows the statement");
            }
            out.push(*id);
        }
    }
    out
}

async fn pin(engine: &Engine, device: &frasil_crypto::device::DeviceId) -> Option<Pin> {
    engine.key_set_pin(device).await.unwrap()
}

async fn edit(engine: &Engine, space: EventId, text: &str) {
    let doc = engine.new_document().unwrap();
    engine
        .edit_document(space, &doc, |d| {
            let _ = d.get_text("body").insert(0, text);
        })
        .await
        .unwrap();
}

/// Alice's space granting Bob write, both connected to the peer.
async fn scene(peer: &TestPeer, alice: &Engine, bob: &Engine) -> (EventId, Vec<PeerHandle>) {
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let links = vec![
        server(alice, peer, space).await,
        server(bob, peer, space).await,
    ];
    (space, links)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devices_pin_each_others_statements_through_a_peer_and_after_a_restart() {
    let peer = spawn_loopback().await.unwrap();
    let (alice, held_alice) = Held::create(1).await;
    let (bob, held_bob) = Held::create(2).await;
    let (alice_id, bob_id) = (alice.device_id(), bob.device_id());
    let (space, links) = scene(&peer, &alice, &bob).await;

    // Neither has written a unit, so neither has written a statement: the
    // grant has none before it. Each comes with its writer's first unit.
    assert_eq!(
        pin(&alice, &alice_id).await,
        None,
        "Alice has written no unit"
    );
    assert_eq!(pin(&bob, &bob_id).await, None, "Bob has not written");
    assert!(statements(&alice, space, alice_id).await.is_empty());
    edit(&bob, space, "Bob").await;
    edit(&alice, space, "Alice").await;
    until(|| async {
        pin(&alice, &bob_id).await.is_some() && pin(&bob, &alice_id).await.is_some()
    })
    .await;
    // One key-set statement and one feature statement of each.
    for engine in [&alice, &bob] {
        for device in [alice_id, bob_id] {
            until(|| async { statements(engine, space, device).await.len() == 2 }).await;
        }
    }
    let pins = (pin(&alice, &bob_id).await, pin(&bob, &alice_id).await);
    assert_eq!(pins.0, pin(&bob, &bob_id).await, "Alice pins Bob's own");
    assert_eq!(pins.1, pin(&alice, &alice_id).await, "Bob pins Alice's own");
    for pinned in [pins.0.unwrap(), pins.1.unwrap()] {
        assert_eq!((pinned.seq, pinned.prev), (1, None));
    }
    // Each statement unit is valid at both.
    let carried: Vec<EventId> = [
        statements(&alice, space, alice_id).await,
        statements(&alice, space, bob_id).await,
    ]
    .concat();
    for engine in [&alice, &bob] {
        for id in &carried {
            assert!(
                engine
                    .read(&space, |r| r.status(id).is_some_and(|s| s.is_valid()))
                    .await
                    .unwrap()
            );
        }
    }

    // Both restart.
    drop(links);
    drop(alice);
    drop(bob);
    let alice = held_alice.open().await;
    let bob = held_bob.open().await;
    assert_eq!(
        pin(&alice, &bob_id).await,
        pins.0,
        "Alice's pin of Bob is at rest"
    );
    assert_eq!(
        pin(&bob, &alice_id).await,
        pins.1,
        "Bob's pin of Alice is at rest"
    );
    let _links = [
        server(&alice, &peer, space).await,
        server(&bob, &peer, space).await,
    ];
    edit(&alice, space, "Alice again").await;
    edit(&bob, space, "Bob again").await;
    let (alices_len, bobs_len) = (
        chain(&alice, space, alice_id).await.len(),
        chain(&bob, space, bob_id).await.len(),
    );
    until(|| async {
        chain(&alice, space, bob_id).await.len() == bobs_len
            && chain(&bob, space, alice_id).await.len() == alices_len
    })
    .await;
    // Their next units carry no second statement of either kind.
    for engine in [&alice, &bob] {
        for device in [alice_id, bob_id] {
            assert_eq!(statements(engine, space, device).await.len(), 2);
        }
    }
    assert_eq!(pin(&alice, &bob_id).await, pins.0);
    assert_eq!(pin(&bob, &alice_id).await, pins.1);
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_statement_of_a_device_is_reported_and_changes_nothing_else() {
    let peer = spawn_loopback().await.unwrap();
    let (alice, held_alice) = Held::create(1).await;
    let (bob, _held_bob) = Held::create(2).await;
    let (alice_id, bob_id) = (alice.device_id(), bob.device_id());
    let (space, _links) = scene(&peer, &alice, &bob).await;
    edit(&alice, space, "Alice").await;
    edit(&bob, space, "Bob").await;
    until(|| async {
        pin(&alice, &bob_id).await.is_some() && pin(&bob, &alice_id).await.is_some()
    })
    .await;
    let pinned = pin(&bob, &alice_id).await.unwrap();
    let alices_own = pin(&alice, &alice_id).await.unwrap();
    let mut news = bob.key_set_news();

    // Alice's own keys sign a statement at seq 1 binding another
    // continuity key, carried by a statement unit she writes next, which
    // the peer stores as any unit.
    let signer = held_alice.signer(&alice);
    let other = ContinuityKey::from_identity_seed(&[0x99; 32]);
    let statement = Statement::of_device(&signer, other.public());
    let signed = key_set::sign(&signer, &statement.encode());
    let second = key_set::decode(&signed).unwrap().id();
    assert_ne!(second, pinned.id);
    let forged_id = alice
        .write_system(space, frasil_units::types::KEY_SET, signed)
        .await
        .unwrap();

    // Bob hears of it once, and of nothing else.
    let reported = match within(news.recv()).await {
        Ok(KeySetNews::Conflict {
            space: at,
            device,
            seq,
            statement,
        }) => (at, device, seq, statement),
        other => panic!("unexpected news: {other:?}"),
    };
    assert_eq!(reported, (space, alice_id, 1, second));
    // The pins stay, the unit is valid and no evidence of a fork, and the
    // space carries on.
    until(|| async {
        bob.read(&space, |r| {
            r.status(&forged_id).is_some_and(|s| s.is_valid())
        })
        .await
        .unwrap()
    })
    .await;
    assert_eq!(pin(&bob, &alice_id).await, Some(pinned));
    assert_eq!(pin(&alice, &alice_id).await, Some(alices_own));
    assert!(!bob.read(&space, |r| r.forked(&alice_id)).await.unwrap());
    assert!(
        bob.read(&space, |r| r.level_of(&alice_id))
            .await
            .unwrap()
            .is_some()
    );
    let before = chain(&alice, space, bob_id).await.len();
    edit(&bob, space, "Bob after").await;
    until(|| async { chain(&alice, space, bob_id).await.len() == before + 1 }).await;
    assert!(news.try_recv().is_err(), "reported once");
    peer.shutdown().await;
}

/// Members of an unhosted space write and pin their statements over their
/// member connection, with no peer in the space.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_of_an_unhosted_space_pin_each_others_statements() {
    use frasil::{Device, Options, Storage};
    let peer = spawn_loopback().await.unwrap();
    let open = |key: u8| async move {
        Device::open_with(
            Storage::Memory,
            &[key; 32],
            Options::new().loopback().never_restored(),
        )
        .await
        .expect("a device")
    };
    let alice = open(2).await;
    let bob = open(3).await;
    for device in [&alice, &bob] {
        device.connect(&peer.origin).await.unwrap();
    }
    let (alice_id, bob_id) = (alice.engine().device_id(), bob.engine().device_id());
    let unhosted = alice.create_unhosted_space().await.unwrap();
    let note = unhosted.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "Alice"))
        .await
        .unwrap();
    let invitation = unhosted
        .invite_with(
            Level::Write,
            HistoryMode::WithHistory,
            "Alice",
            |_, _| async { true },
        )
        .await
        .unwrap();
    let bobs = within(bob.join(invitation.text(), "Bob", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();
    assert!(bobs.is_unhosted().await);
    let theirs = within(async {
        loop {
            if let Ok(doc) = bobs.document(note.id()).await {
                return doc;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    theirs
        .edit(|doc| doc.get_text("body").insert(5, ", Bob"))
        .await
        .unwrap();
    until(|| async {
        pin(alice.engine(), &bob_id).await.is_some() && pin(bob.engine(), &alice_id).await.is_some()
    })
    .await;
    assert_eq!(
        pin(alice.engine(), &bob_id).await,
        pin(bob.engine(), &bob_id).await
    );
    assert_eq!(
        pin(bob.engine(), &alice_id).await,
        pin(alice.engine(), &alice_id).await
    );
    for device in [alice, bob] {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
}
