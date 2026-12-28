//! Key-set statements through the engine (crypto.md, 2.7 "Key sets", 3.11
//! and 3.12): a device writes its own in a unit of type `frasil:key-set`
//! just before its first unit in a space and never before another event,
//! once per space; members that open the unit pin it, and a newcomer
//! without history pins nobody until the next statement; a unit whose
//! content fails the check is no error; a second statement of a device is
//! reported and changes nothing else; statements held with no pin are
//! pinned at the first need; and a pin found in memory only goes to rest
//! with a space kept at rest.

use super::KeySetNews;
use crate::advanced::{AdapterRegistry, Engine, MemorySlot, MemoryStore, Platform};
use frasil_crypto::continuity::ContinuityKey;
use frasil_crypto::device::DeviceId;
use frasil_crypto::key_set::{self, Statement};
use frasil_crypto::schemes::Scheme;
use frasil_events::{EventId, kind};
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_store::tables::Table;
use frasil_store::{DeviceBoundSlot, Store};
use frasil_units::types;
use std::sync::Arc;

struct Held {
    store: Arc<MemoryStore>,
    slot: Arc<MemorySlot>,
    sealed: Vec<u8>,
}

impl Held {
    fn platform(&self) -> Platform {
        Platform::new(
            Arc::clone(&self.store) as Arc<dyn Store>,
            Arc::clone(&self.slot) as Arc<dyn DeviceBoundSlot>,
        )
    }

    async fn open(&self, key: u8) -> Engine {
        let engine = Engine::open(
            self.platform(),
            &self.sealed,
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("opened again");
        without_feature_statements(&engine).await;
        engine
    }

    /// The number of `key_set` records the store holds.
    async fn records(&self, key: u8) -> usize {
        let engine = self.open(key).await;
        let state = engine.lock().await;
        state.vault.scan_device(Table::KeySet).await.unwrap().len()
    }
}

/// Stops `engine` writing feature statements, whose units would come
/// between its key-set statement units and its other units here: the
/// tests below count and place key-set statements alone (units.md, 3.11
/// "Feature statements" has the two together).
async fn without_feature_statements(engine: &Engine) {
    engine.lock().await.later.write_statements(false);
}

/// A device that writes no feature statements.
async fn device(key: u8) -> (Engine, Held) {
    let store = Arc::new(MemoryStore::new());
    let slot = Arc::new(MemorySlot::new());
    let held = Held {
        store,
        slot,
        sealed: Vec::new(),
    };
    let (engine, sealed) = Engine::create(
        held.platform(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device");
    without_feature_statements(&engine).await;
    (
        engine,
        Held {
            sealed: sealed.to_vec(),
            ..held
        },
    )
}

/// A statement unit as a replica opens it.
#[derive(Debug, Clone)]
struct Carried {
    id: EventId,
    author: DeviceId,
    seq: u64,
    scheme: Scheme,
    content: Vec<u8>,
}

/// The statement units `engine` holds and opens in `space`, in canonical
/// order.
async fn statements(engine: &Engine, space: &EventId) -> Vec<Carried> {
    engine
        .read(space, |r| {
            r.system_units(types::KEY_SET)
                .into_iter()
                .filter_map(|(id, content)| {
                    let unit = r.event(id)?;
                    Some(Carried {
                        id,
                        author: *unit.author(),
                        seq: unit.seq(),
                        scheme: unit.scheme(),
                        content,
                    })
                })
                .collect()
        })
        .await
        .unwrap()
}

/// Those of `device`.
async fn statements_of(engine: &Engine, space: &EventId, device: DeviceId) -> Vec<Carried> {
    statements(engine, space)
        .await
        .into_iter()
        .filter(|carried| carried.author == device)
        .collect()
}

/// `device`'s events that `engine` holds in `space`, in `seq` order.
async fn chain(engine: &Engine, space: &EventId, device: DeviceId) -> Vec<frasil_events::Event> {
    let mut chain: Vec<frasil_events::Event> = engine
        .events(space)
        .await
        .iter()
        .map(|bytes| frasil_events::decode(bytes).unwrap())
        .filter(|event| *event.author() == device)
        .collect();
    chain.sort_by_key(frasil_events::Event::seq);
    chain
}

/// The space events of `engine`'s view of `space` that are maximal among
/// its space events (units.md, 3.4 What a writer does, item 3).
async fn maximal_space_events(engine: &Engine, space: &EventId) -> Vec<EventId> {
    engine
        .read(space, |r| {
            let log = r.log().unwrap();
            let all: Vec<EventId> = log
                .frame_events()
                .filter(|e| e.kind() == kind::SPACE)
                .map(frasil_events::Event::id)
                .collect();
            all.iter()
                .filter(|id| !all.iter().any(|o| o != *id && log.precedes(**id, *o)))
                .copied()
                .collect()
        })
        .await
        .unwrap()
}

/// Whether `engine` holds `id` in `space` as valid.
async fn valid(engine: &Engine, space: EventId, id: EventId) -> bool {
    engine
        .read(&space, |r| r.status(&id).is_some_and(|s| s.is_valid()))
        .await
        .unwrap()
}

/// Units of type `frasil:key-set` at `engine`'s next `seq`s in `space`,
/// each carrying one of `contents`, sealed and signed by its own keys, in
/// turn.
async fn carriers(engine: &Engine, space: EventId, contents: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let me = engine.device_id();
    let state = engine.lock().await;
    let (reference, key) = engine.sealing(&state, &space).unwrap();
    let replica = state.replicas.get(&space).unwrap();
    let system = replica.system_stream().unwrap();
    let (mut seq, mut prev) = Engine::next(&state, &space, &me);
    let mut stream_prev = replica.last_unit_in(&system, &me);
    let mut out = Vec::new();
    for content in contents {
        let parents = if out.is_empty() {
            replica.parents(prev)
        } else {
            vec![prev.unwrap()]
        };
        let cuts = if out.is_empty() {
            replica.cuts_for(&parents).unwrap()
        } else {
            Vec::new()
        };
        let draft = frasil_units::unit::Draft {
            log: space,
            seq,
            prev,
            parents,
            scheme: Scheme::Ed25519,
            stream: system,
            key_reference: reference.clone(),
            stream_prev,
            objects: Vec::new(),
            compacts: None,
            supersedes: Vec::new(),
        };
        let inner = frasil_units::Inner::new(types::KEY_SET, content.clone());
        let signed = draft
            .write_with_cuts(
                engine.signer(),
                &key,
                &inner.encode(),
                &engine.platform().nonce::<24>().unwrap(),
                &cuts,
            )
            .signed;
        let id = frasil_events::decode(&signed).unwrap().id();
        prev = Some(id);
        stream_prev = Some(id);
        seq += 1;
        out.push(signed);
    }
    out
}

/// A unit of type `frasil:key-set` carrying `content`, at `seq` 1 with no
/// `prev`, signed by `signer` and sealed under `sealer`'s current state of
/// `space`, citing `sealer`'s parents there.
async fn unit_as(
    sealer: &Engine,
    signer: &frasil_crypto::schemes::Signer,
    space: EventId,
    content: Vec<u8>,
) -> Vec<u8> {
    let state = sealer.lock().await;
    let (reference, key) = sealer.sealing(&state, &space).unwrap();
    let replica = state.replicas.get(&space).unwrap();
    let parents = replica.parents(None);
    let cuts = replica.cuts_for(&parents).unwrap();
    let draft = frasil_units::unit::Draft {
        log: space,
        seq: 1,
        prev: None,
        parents,
        scheme: Scheme::Ed25519,
        stream: replica.system_stream().unwrap(),
        key_reference: reference,
        stream_prev: None,
        objects: Vec::new(),
        compacts: None,
        supersedes: Vec::new(),
    };
    let inner = frasil_units::Inner::new(types::KEY_SET, content);
    draft
        .write_with_cuts(
            signer,
            &key,
            &inner.encode(),
            &sealer.platform().nonce::<24>().unwrap(),
            &cuts,
        )
        .signed
}

/// The checkpoint `engine` holds in effect in `space`.
async fn in_effect(engine: &Engine, space: &EventId) -> Option<EventId> {
    engine
        .checkpoint_status(space)
        .await
        .unwrap()
        .in_effect
        .map(|id| EventId(*id.as_bytes()))
}

/// Hands `to` every event `from` holds in `space`, and the objects they
/// name that `to` misses, a checkpoint's record object among them.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &stored).await.unwrap();
        }
    }
}

/// Takes every event `engine` signed in `space` as durable at a peer.
async fn durable(engine: &Engine, space: EventId) {
    let pending = engine.outbox(&space).await;
    engine
        .acknowledge(space, crate::outbox::Acknowledger::Peer([1; 32]), &pending)
        .await
        .unwrap();
}

/// The name of the class of `id`'s verdict at `engine`, if void.
async fn class(engine: &Engine, space: EventId, id: EventId) -> Option<&'static str> {
    engine
        .read(&space, |r| {
            r.status(&id)
                .and_then(|s| s.class())
                .map(frasil_base::errors::Class::name)
        })
        .await
        .unwrap()
}

/// How many statement units of `device` `engine` holds in `space`, of any
/// verdict.
async fn statement_units(engine: &Engine, space: EventId, device: DeviceId) -> usize {
    let ids: Vec<EventId> = chain(engine, &space, device)
        .await
        .iter()
        .map(frasil_events::Event::id)
        .collect();
    engine
        .read(&space, |r| {
            r.judged_system_units_split(ids, types::KEY_SET).0.len()
        })
        .await
        .unwrap()
}

/// How many times `engine` ran steps 7 to 10 of `check_key_set` while it
/// is open.
async fn signature_checks(engine: &Engine) -> usize {
    engine.lock().await.key_sets.signature_checks
}

/// A statement signed by `engine`'s keys, as a unit carries it.
fn signed(engine: &Engine, statement: &Statement) -> Vec<u8> {
    key_set::sign(engine.signer(), &statement.encode())
}

/// The id of a statement `engine`'s keys sign.
fn signed_id(engine: &Engine, statement: &Statement) -> [u8; 32] {
    key_set::decode(&signed(engine, statement)).unwrap().id()
}

/// `engine`'s own statement, binding the continuity key its seed derives.
fn own_statement(engine: &Engine) -> Statement {
    Statement::of_device(
        engine.signer(),
        ContinuityKey::from_identity_seed(&engine.keys().identity_seed_bytes()).public(),
    )
}

async fn grant(alice: &Engine, space: EventId, to: &Engine, level: Level, history: HistoryMode) {
    let keys = to.public_keys().clone();
    if level == Level::Administer {
        alice
            .grant_administrator(space, keys, 100, history, Via::Code)
            .await
            .unwrap();
    } else {
        alice
            .grant_device(space, keys, level, history, Via::Code)
            .await
            .unwrap();
    }
}

/// Alice's space granting Bob write, and a document of it, Bob following.
async fn scene(alice: &Engine, bob: &Engine) -> (EventId, frasil_units::stream::Opening) {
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
    let doc = alice.new_document().unwrap();
    edit(alice, space, &doc, "a").await;
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    (space, doc)
}

async fn edit(engine: &Engine, space: EventId, doc: &frasil_units::stream::Opening, text: &str) {
    engine
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            let _ = body.insert(body.len_unicode(), text);
        })
        .await
        .unwrap();
}

async fn text(engine: &Engine, space: EventId, doc: &frasil_units::stream::Opening) -> String {
    engine
        .document(&space, &doc.stream())
        .await
        .unwrap()
        .get_text("body")
        .to_string()
}

/// Alice's first unit carries her statement in the unit just before it,
/// and none of her roster events has one before it; Bob's first event is
/// his statement, his first unit after it; each writes it once per space,
/// not again after a checkpoint or a reopen, and each pins both.
#[tokio::test]
async fn a_device_writes_its_statement_just_before_its_first_unit_once_per_space() {
    let (alice, held) = device(1).await;
    let (bob, _) = device(2).await;
    let me = alice.device_id();
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob, Level::Write, HistoryMode::WithHistory).await;
    assert!(
        statements(&alice, &space).await.is_empty(),
        "no statement before a roster event"
    );
    let roster_events = chain(&alice, &space, me).await.len();
    let doc = alice.new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    let alices = statements_of(&alice, &space, me).await;
    assert_eq!(alices.len(), 1);
    let ours = chain(&alice, &space, me).await;
    assert_eq!(ours.len(), roster_events + 2);
    // The statement, then the unit, whose `prev` it is and whose parents
    // name it.
    let (statement, unit) = (&ours[roster_events], &ours[roster_events + 1]);
    assert_eq!(statement.id(), alices[0].id);
    assert_eq!(unit.kind(), kind::UNIT);
    assert_eq!(unit.prev(), Some(statement.id()));
    assert!(unit.parents().contains(&statement.id()));
    assert!(
        ours[..roster_events]
            .iter()
            .all(|event| event.kind() != kind::UNIT),
        "Alice's events before it are roster events"
    );

    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    edit(&bob, space, &doc, "b").await;
    edit(&bob, space, &doc, "c").await;
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    let bobs = statements_of(&alice, &space, bob.device_id()).await;
    assert_eq!(bobs.len(), 1, "one statement of Bob's in the space");
    assert_eq!(bobs[0].seq, 1, "Bob's statement is his first event");
    assert_eq!(chain(&alice, &space, bob.device_id()).await.len(), 3);
    for carried in alices.iter().chain(&bobs) {
        assert_eq!(carried.scheme, Scheme::Ed25519);
        assert!(valid(&alice, space, carried.id).await);
    }

    // Each pins its own and the other's, and the pin is the statement's.
    for (engine, device) in [
        (&alice, me),
        (&alice, bob.device_id()),
        (&bob, me),
        (&bob, bob.device_id()),
    ] {
        let pin = engine.key_set_pin(&device).await.unwrap().expect("a pin");
        assert_eq!(pin.seq, 1);
        assert_eq!(pin.prev, None);
    }
    let decoded = key_set::decode(&alices[0].content).unwrap();
    assert_eq!(
        alice.key_set_pin(&me).await.unwrap().unwrap().id,
        decoded.id()
    );
    assert_eq!(
        bob.key_set_pin(&me).await.unwrap().unwrap().id,
        decoded.id()
    );

    // A checkpoint, which Alice, the only administrator, puts in effect at
    // once, is written with none before it, and the units after it carry
    // none either.
    let checkpoint = alice.propose_checkpoint(space).await.unwrap();
    assert_eq!(in_effect(&alice, &space).await, Some(checkpoint));
    edit(&alice, space, &doc, "d").await;
    assert_eq!(statements_of(&alice, &space, me).await.len(), 1);

    // Forgetting the past before it forgets the statement unit, and brings
    // no second statement.
    durable(&alice, space).await;
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    let kept = statements_of(&alice, &space, me).await.len();
    let before = chain(&alice, &space, me).await.len();
    edit(&alice, space, &doc, "d").await;
    assert_eq!(chain(&alice, &space, me).await.len(), before + 1);
    assert_eq!(statements_of(&alice, &space, me).await.len(), kept);

    // A second space gets one statement of its own, the same statement.
    let other = alice.create_space().await.unwrap();
    edit(&alice, other, &alice.new_document().unwrap(), "e").await;
    let in_other = statements(&alice, &other).await;
    assert_eq!(in_other.len(), 1);
    assert_eq!(
        key_set::decode(&in_other[0].content).unwrap().id(),
        decoded.id()
    );

    // The pins are at rest and survive a reopen: Alice's of herself and of
    // Bob. Opened again, she writes no second statement in either space.
    let pin_before = alice.key_set_pin(&bob.device_id()).await.unwrap();
    drop(alice);
    assert_eq!(held.records(1).await, 2);
    let alice = held.open(1).await;
    assert_eq!(
        alice.key_set_pin(&bob.device_id()).await.unwrap(),
        pin_before
    );
    edit(&alice, space, &doc, "f").await;
    edit(&alice, other, &alice.new_document().unwrap(), "g").await;
    assert_eq!(statements_of(&alice, &space, me).await.len(), kept);
    assert_eq!(statements_of(&alice, &other, me).await.len(), 1);
}

/// An administrator whose first write admits a device writes no statement
/// before the admission, and writes it with its first unit after.
#[tokio::test]
async fn an_admission_as_first_write_then_the_statement_with_the_first_unit() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (carol, _) = device(3).await;
    let space = alice.create_space().await.unwrap();
    grant(
        &alice,
        space,
        &bob,
        Level::Administer,
        HistoryMode::WithHistory,
    )
    .await;
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    grant(&bob, space, &carol, Level::Write, HistoryMode::WithHistory).await;
    let bobs = chain(&bob, &space, bob.device_id()).await;
    assert_eq!(bobs.len(), 1);
    assert_eq!(bobs[0].kind(), kind::SPACE);
    assert!(
        statements_of(&bob, &space, bob.device_id())
            .await
            .is_empty()
    );

    let doc = bob.new_document().unwrap();
    edit(&bob, space, &doc, "b").await;
    let bobs = chain(&bob, &space, bob.device_id()).await;
    let statement = statements_of(&bob, &space, bob.device_id()).await;
    assert_eq!(statement.len(), 1);
    assert_eq!(statement[0].seq, 2);
    assert_eq!(bobs[2].kind(), kind::UNIT);
    assert_eq!(bobs[2].prev(), Some(statement[0].id));

    // Carol, admitted with history, pins Bob from it.
    carol.follow(space).await;
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    carol.ingest(space, bob.events(&space).await).await.unwrap();
    assert_eq!(
        carol.key_set_pin(&bob.device_id()).await.unwrap(),
        bob.key_set_pin(&bob.device_id()).await.unwrap()
    );
}

#[tokio::test]
async fn a_store_with_no_key_set_record_opens_and_works() {
    // A device that writes no statement and meets none holds no `key_set`
    // record.
    let (alice, held) = device(1).await;
    let (bob, _) = device(2).await;
    alice.never_write_key_sets().await;
    bob.never_write_key_sets().await;
    let (space, doc) = scene(&alice, &bob).await;
    edit(&bob, space, &doc, "b").await;
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    assert!(statements(&alice, &space).await.is_empty());
    drop(alice);
    assert_eq!(held.records(1).await, 0, "no key_set table");

    // Opened again, it reads, writes, and writes its statement with its
    // next unit.
    let alice = held.open(1).await;
    assert_eq!(text(&alice, space, &doc).await, "ab");
    edit(&alice, space, &doc, "c").await;
    assert_eq!(text(&alice, space, &doc).await, "abc");
    assert_eq!(statements(&alice, &space).await.len(), 1);
    assert!(
        alice
            .key_set_pin(&alice.device_id())
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(alice.key_set_pin(&bob.device_id()).await.unwrap(), None);
}

#[tokio::test]
async fn a_member_that_writes_statements_syncs_with_one_that_never_does() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    // Bob writes no statement, as a device that knows no key sets writes
    // none.
    bob.never_write_key_sets().await;
    let (space, doc) = scene(&alice, &bob).await;
    for round in 0..3 {
        edit(&alice, space, &doc, &format!("a{round}")).await;
        edit(&bob, space, &doc, &format!("b{round}")).await;
        bob.ingest(space, alice.events(&space).await).await.unwrap();
        alice.ingest(space, bob.events(&space).await).await.unwrap();
    }
    assert_eq!(
        text(&alice, space, &doc).await,
        text(&bob, space, &doc).await
    );
    assert_eq!(
        alice.read(&space, |r| r.heads()).await.unwrap(),
        bob.read(&space, |r| r.heads()).await.unwrap()
    );
    // Every event is valid at both, Alice's statement unit among them.
    for engine in [&alice, &bob] {
        for bytes in engine.events(&space).await {
            let id = frasil_events::decode(&bytes).unwrap().id();
            assert!(valid(engine, space, id).await);
        }
    }
    let alices = statements(&bob, &space).await;
    assert_eq!(alices.len(), 1);
    assert_eq!(alices[0].author, alice.device_id());
    assert_eq!(alice.key_set_pin(&bob.device_id()).await.unwrap(), None);
}

/// A device granted `read` writes no unit, and so no statement; it pins
/// the writers whose units it opens.
#[tokio::test]
async fn a_read_device_writes_no_statement() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob, Level::Read, HistoryMode::WithHistory).await;
    let doc = alice.new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    assert!(
        bob.edit_document(space, &doc, |d| {
            let _ = d.get_text("body").insert(0, "b");
        })
        .await
        .is_err()
    );
    assert!(chain(&bob, &space, bob.device_id()).await.is_empty());
    assert!(
        statements_of(&bob, &space, bob.device_id())
            .await
            .is_empty()
    );
    assert!(bob.key_set_pin(&alice.device_id()).await.unwrap().is_some());
    assert_eq!(bob.key_set_pin(&bob.device_id()).await.unwrap(), None);
}

/// A newcomer admitted with history opens the statement units written
/// before it and pins their writers; one admitted without history opens
/// none of them and pins nobody, until a writer's next statement in a
/// space they share.
#[tokio::test]
async fn a_newcomer_with_history_pins_and_one_without_pins_nobody() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (carol, _) = device(3).await;
    let (dave, _) = device(4).await;
    let (space, doc) = scene(&alice, &bob).await;
    edit(&bob, space, &doc, "b").await;
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    grant(
        &alice,
        space,
        &carol,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    grant(&alice, space, &dave, Level::Write, HistoryMode::FromNowOn).await;
    for newcomer in [&carol, &dave] {
        newcomer.follow(space).await;
        newcomer
            .ingest(space, alice.events(&space).await)
            .await
            .unwrap();
    }
    for device in [alice.device_id(), bob.device_id()] {
        assert_eq!(
            carol.key_set_pin(&device).await.unwrap(),
            alice.key_set_pin(&device).await.unwrap(),
            "with history"
        );
        assert_eq!(
            dave.key_set_pin(&device).await.unwrap(),
            None,
            "without history"
        );
    }
    // No error: the units Dave cannot open are held as any other.
    assert!(statements(&dave, &space).await.is_empty());
    let alices = statements_of(&alice, &space, alice.device_id()).await;
    assert!(dave.read(&space, |r| r.holds(alices[0].id)).await.unwrap());

    // Alice's first unit in another space she shares with Dave carries her
    // statement there: Dave pins her from it.
    let other = alice.create_space().await.unwrap();
    grant(&alice, other, &dave, Level::Write, HistoryMode::WithHistory).await;
    edit(&alice, other, &alice.new_document().unwrap(), "x").await;
    dave.follow(other).await;
    dave.ingest(other, alice.events(&other).await)
        .await
        .unwrap();
    assert_eq!(
        dave.key_set_pin(&alice.device_id()).await.unwrap(),
        alice.key_set_pin(&alice.device_id()).await.unwrap()
    );
    assert_eq!(dave.key_set_pin(&bob.device_id()).await.unwrap(), None);
}

/// A statement unit whose content is malformed, or longer than the largest
/// statement, is a valid unit that pins nothing and reports nothing.
#[tokio::test]
async fn an_oversized_or_malformed_statement_unit_is_ignored() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (space, doc) = scene(&alice, &bob).await;
    let pinned = bob.key_set_pin(&alice.device_id()).await.unwrap();
    assert!(pinned.is_some());
    let mut news = bob.key_set_news();
    let mut oversized = signed(&alice, &own_statement(&alice));
    oversized.resize(key_set::MAX_SIGNED_BYTES + 1, 0);
    let units = carriers(&alice, space, &[vec![0xff; 10], oversized]).await;
    let ids: Vec<EventId> = units
        .iter()
        .map(|unit| frasil_events::decode(unit).unwrap().id())
        .collect();
    bob.ingest(space, units).await.unwrap();
    for id in ids {
        assert!(valid(&bob, space, id).await, "the unit is valid");
    }
    assert_eq!(bob.key_set_pin(&alice.device_id()).await.unwrap(), pinned);
    assert!(news.try_recv().is_err(), "nothing reported");
    assert!(
        bob.key_set_conflicts(&alice.device_id())
            .await
            .unwrap()
            .is_empty()
    );
    edit(&bob, space, &doc, "b").await;
    assert_eq!(text(&bob, space, &doc).await, "ab");
}

#[tokio::test]
async fn a_second_statement_of_a_device_is_reported_and_changes_nothing_else() {
    let (alice, _) = device(1).await;
    let (bob, held_bob) = device(2).await;
    let (space, doc) = scene(&alice, &bob).await;
    let pinned = bob
        .key_set_pin(&alice.device_id())
        .await
        .unwrap()
        .expect("pinned");
    let mut news = bob.key_set_news();

    // Alice's signer signs a statement at seq 1 naming another continuity
    // key, carried by a statement unit after her others.
    let other = ContinuityKey::from_identity_seed(&[9; 32]);
    let statement = Statement::of_device(alice.signer(), other.public());
    let forged = carriers(&alice, space, &[signed(&alice, &statement)]).await;
    let forged_id = frasil_events::decode(&forged[0]).unwrap().id();
    let heads_before = bob.read(&space, |r| r.heads()).await.unwrap();
    bob.ingest(space, forged).await.unwrap();

    let reported = news.try_recv().expect("a report");
    assert_eq!(
        reported,
        KeySetNews::Conflict {
            space,
            device: alice.device_id(),
            seq: 1,
            statement: signed_id(&alice, &statement),
        }
    );
    assert!(news.try_recv().is_err(), "reported once");
    // The pin stays, the unit is valid, and the space reads and writes as
    // before.
    assert_eq!(
        bob.key_set_pin(&alice.device_id()).await.unwrap(),
        Some(pinned)
    );
    assert!(valid(&bob, space, forged_id).await);
    let heads_after = bob.read(&space, |r| r.heads()).await.unwrap();
    assert_ne!(heads_before, heads_after, "the unit is held");
    edit(&bob, space, &doc, "b").await;
    assert_eq!(text(&bob, space, &doc).await, "ab");
    drop(bob);
    let bob = held_bob.open(2).await;
    assert_eq!(
        bob.key_set_pin(&alice.device_id()).await.unwrap(),
        Some(pinned)
    );
}

#[tokio::test]
async fn forgetting_the_last_space_that_names_a_device_deletes_its_pin() {
    let (alice, _) = device(1).await;
    let (bob, held_bob) = device(2).await;
    let (space, _) = scene(&alice, &bob).await;
    assert!(bob.key_set_pin(&alice.device_id()).await.unwrap().is_some());
    bob.forget_space(&space).await.unwrap();
    assert_eq!(bob.key_set_pin(&alice.device_id()).await.unwrap(), None);
    drop(bob);
    let bob = held_bob.open(2).await;
    assert_eq!(bob.key_set_pin(&alice.device_id()).await.unwrap(), None);
}

#[tokio::test]
async fn a_statement_past_a_gap_is_pinned_once_the_gap_fills_after_a_restart_too() {
    let (alice, _) = device(1).await;
    let (bob, held_bob) = device(2).await;
    let (space, _) = scene(&alice, &bob).await;
    let first = bob
        .key_set_pin(&alice.device_id())
        .await
        .unwrap()
        .expect("pinned");
    // Alice's statements at seq 2 and 3, each the successor of the last,
    // binding the same continuity key.
    let one = own_statement(&alice);
    assert_eq!(signed_id(&alice, &one), first.id);
    let two = Statement {
        seq: 2,
        prev: Some(signed_id(&alice, &one)),
        ..one.clone()
    };
    let three = Statement {
        seq: 3,
        prev: Some(signed_id(&alice, &two)),
        ..one.clone()
    };
    // The unit that carries seq 3 comes first in Alice's chain.
    let units = carriers(
        &alice,
        space,
        &[signed(&alice, &three), signed(&alice, &two)],
    )
    .await;
    let mut news = bob.key_set_news();
    bob.ingest(space, vec![units[0].clone()]).await.unwrap();
    assert_eq!(
        bob.key_set_pin(&alice.device_id()).await.unwrap(),
        Some(first),
        "seq 3 waits past the gap"
    );
    // Bob opens again, forgetting what he checked, and then seq 2 comes.
    drop(bob);
    let bob = held_bob.open(2).await;
    bob.ingest(space, vec![units[1].clone()]).await.unwrap();
    let pinned = bob.key_set_pin(&alice.device_id()).await.unwrap().unwrap();
    assert_eq!((pinned.seq, pinned.id), (3, signed_id(&alice, &three)));
    assert!(news.try_recv().is_err(), "no conflict");
}

/// Bob keeps Alice's statement units with no pin of them, as a device that
/// knows no key sets keeps them: her own, and a second at seq 1 naming
/// another continuity key. Opened with key sets, he checks and pins them
/// at the first need, in the order of her chain, so her own is the pin
/// and the second is a conflict, reported once, kept at rest with the pin
/// and given again by `key_set_conflicts`.
#[tokio::test]
async fn statements_held_with_no_pin_are_pinned_and_their_conflicts_kept_at_first_need() {
    let (alice, _) = device(1).await;
    let (bob, held_bob) = device(2).await;
    bob.never_pin_key_sets().await;
    let (space, _) = scene(&alice, &bob).await;
    let other = Statement::of_device(
        alice.signer(),
        ContinuityKey::from_identity_seed(&[9; 32]).public(),
    );
    let second = carriers(&alice, space, &[signed(&alice, &other)]).await;
    bob.ingest(space, second).await.unwrap();
    assert_eq!(statements(&bob, &space).await.len(), 2);
    drop(bob);
    assert_eq!(held_bob.records(2).await, 0, "no key_set record");

    let bob = held_bob.open(2).await;
    let mut news = bob.key_set_news();
    let own = alice.key_set_pin(&alice.device_id()).await.unwrap();
    assert_eq!(bob.key_set_pin(&alice.device_id()).await.unwrap(), own);
    let conflict = super::PinConflict {
        space,
        seq: 1,
        statement: signed_id(&alice, &other),
    };
    assert_eq!(
        news.try_recv().expect("a report"),
        KeySetNews::Conflict {
            space,
            device: alice.device_id(),
            seq: 1,
            statement: conflict.statement,
        }
    );
    assert!(news.try_recv().is_err(), "reported once");
    assert_eq!(
        bob.key_set_conflicts(&alice.device_id()).await.unwrap(),
        vec![conflict]
    );
    drop(bob);
    assert_eq!(held_bob.records(2).await, 1, "the pin is at rest");

    // Opened again, the conflict is read from the record, and is not news.
    let bob = held_bob.open(2).await;
    let mut news = bob.key_set_news();
    assert_eq!(bob.key_set_pin(&alice.device_id()).await.unwrap(), own);
    assert_eq!(
        bob.key_set_conflicts(&alice.device_id()).await.unwrap(),
        vec![conflict]
    );
    assert!(news.try_recv().is_err(), "nothing reported again");
}

/// An administrator's removal as its first write in a space has no
/// statement before it: the removed device places it with the events it
/// holds.
#[tokio::test]
async fn a_removal_as_first_write_reaches_the_removed_device() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (carol, _) = device(3).await;
    let (space, doc) = scene(&alice, &carol).await;
    grant(
        &alice,
        space,
        &bob,
        Level::Administer,
        HistoryMode::WithHistory,
    )
    .await;
    edit(&carol, space, &doc, "c").await;
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    bob.ingest(space, carol.events(&space).await).await.unwrap();
    let removal = bob
        .remove(space, MemberRef::device(carol.device_id()))
        .await
        .unwrap();
    assert!(
        statements_of(&bob, &space, bob.device_id())
            .await
            .is_empty()
    );
    let bobs = chain(&bob, &space, bob.device_id()).await;
    assert_eq!(bobs.len(), 1);
    assert_eq!(bobs[0].id(), removal);
    // No parent of the removal is a statement unit: the removed device
    // needs none to place it.
    let units: Vec<EventId> = statements(&bob, &space)
        .await
        .iter()
        .map(|carried| carried.id)
        .collect();
    assert!(bobs[0].parents().iter().all(|p| !units.contains(p)));
    carol.ingest(space, bob.events(&space).await).await.unwrap();
    assert!(valid(&carol, space, removal).await);
    assert_eq!(
        carol
            .read(&space, |r| r.level_of(&carol.device_id()))
            .await
            .unwrap(),
        None,
        "Carol reads her removal"
    );
}

/// A file exported after its writers' statements carries their units: a
/// device that reads it by keys pins them, and a member merges it in.
#[cfg(feature = "space-files")]
#[tokio::test]
async fn a_space_file_exported_after_statements_imports() {
    use crate::space_file::{Embed, ExportOptions, Road, WayInOption};
    use frasil_space_file::record::History;

    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (carol, _) = device(3).await;
    let (space, doc) = scene(&alice, &bob).await;
    edit(&bob, space, &doc, "b").await;
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    let file = alice
        .export_space_file(
            space,
            ExportOptions {
                kind: "example.notes".into(),
                history: History::Full,
                streams: None,
                objects: Embed::None,
                way_in: vec![WayInOption::Keys],
                seal: None,
                sections: Vec::new(),
            },
        )
        .await
        .unwrap();
    let imported = carol
        .import_space_file(&file, &["example.notes"], None)
        .await
        .unwrap();
    assert_eq!(imported.road, Road::Reading);
    assert_eq!(statements(&carol, &space).await.len(), 2);
    for device in [alice.device_id(), bob.device_id()] {
        assert_eq!(
            carol.key_set_pin(&device).await.unwrap(),
            alice.key_set_pin(&device).await.unwrap()
        );
    }
    let merged = bob
        .import_space_file(&file, &["example.notes"], None)
        .await
        .unwrap();
    assert_eq!(merged.road, Road::Member);
    assert_eq!(text(&bob, space, &doc).await, "ab");
}

/// Bob first finds Alice's statement in a space he keeps in memory only,
/// so his pin of it stays in memory; the same statement in a space he
/// keeps at rest then puts the pin at rest.
#[cfg(feature = "ext-guests")]
#[tokio::test]
async fn a_pin_first_found_in_memory_only_goes_to_rest_with_a_space_at_rest() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let records = |engine: &Engine| {
        let engine = engine.clone();
        async move {
            let state = engine.lock().await;
            state.vault.scan_device(Table::KeySet).await.unwrap().len()
        }
    };
    let in_memory = alice.create_space().await.unwrap();
    grant(
        &alice,
        in_memory,
        &bob,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    edit(&alice, in_memory, &alice.new_document().unwrap(), "a").await;
    bob.follow(in_memory).await;
    bob.lock()
        .await
        .vault
        .keep_in_memory(&in_memory.0)
        .await
        .unwrap();
    bob.ingest(in_memory, alice.events(&in_memory).await)
        .await
        .unwrap();
    let pinned = bob.key_set_pin(&alice.device_id()).await.unwrap();
    assert!(pinned.is_some());
    assert_eq!(records(&bob).await, 0, "nothing at rest");

    let at_rest = alice.create_space().await.unwrap();
    grant(
        &alice,
        at_rest,
        &bob,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    edit(&alice, at_rest, &alice.new_document().unwrap(), "a").await;
    bob.follow(at_rest).await;
    bob.ingest(at_rest, alice.events(&at_rest).await)
        .await
        .unwrap();
    assert_eq!(statements(&bob, &at_rest).await.len(), 1);
    assert_eq!(bob.key_set_pin(&alice.device_id()).await.unwrap(), pinned);
    assert_eq!(records(&bob).await, 1, "the pin is at rest");
}

/// A device that writes in a space it keeps in memory only reads, from
/// the units it holds, that it wrote its statement there: once.
#[cfg(feature = "ext-guests")]
#[tokio::test]
async fn a_memory_only_space_gets_one_statement_too() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob, Level::Write, HistoryMode::WithHistory).await;
    bob.follow(space).await;
    bob.lock()
        .await
        .vault
        .keep_in_memory(&space.0)
        .await
        .unwrap();
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let doc = bob.new_document().unwrap();
    edit(&bob, space, &doc, "a").await;
    // What it wrote, read again from the units it holds.
    bob.lock().await.key_sets.written.clear();
    edit(&bob, space, &doc, "b").await;
    let bobs = statements_of(&bob, &space, bob.device_id()).await;
    assert_eq!(bobs.len(), 1);
    assert_eq!(chain(&bob, &space, bob.device_id()).await.len(), 3);
    for event in chain(&bob, &space, bob.device_id()).await {
        assert!(valid(&bob, space, event.id()).await);
    }
}

/// Carol's first unit, with the statement unit before it, is concurrent
/// with a checkpoint that goes into effect: both are late. Alice pins
/// Carol's statement from the late unit all the same; Carol re-submits the
/// unit and not the statement, and writes no second statement, before the
/// re-submission or after, nor once opened again.
#[tokio::test]
async fn a_late_statement_pins_and_is_neither_resubmitted_nor_written_again() {
    let (alice, _) = device(1).await;
    let (carol, held_carol) = device(3).await;
    let space = alice.create_space().await.unwrap();
    grant(
        &alice,
        space,
        &carol,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    let doc = alice.new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    carol.follow(space).await;
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();

    edit(&carol, space, &doc, "b").await;
    let carols = chain(&carol, &space, carol.device_id()).await;
    assert_eq!(carols.len(), 2, "the statement unit and the unit");
    let (statement, unit) = (carols[0].id(), carols[1].id());
    let checkpoint = alice.propose_checkpoint(space).await.unwrap();
    assert_eq!(in_effect(&alice, &space).await, Some(checkpoint));
    carry(&carol, &alice, space).await;
    carry(&alice, &carol, space).await;
    for engine in [&alice, &carol] {
        assert_eq!(in_effect(engine, &space).await, Some(checkpoint));
        assert_eq!(class(engine, space, statement).await, Some("Late"));
        assert_eq!(class(engine, space, unit).await, Some("Late"));
    }
    let own = carol.key_set_pin(&carol.device_id()).await.unwrap();
    assert!(own.is_some());
    assert_eq!(alice.key_set_pin(&carol.device_id()).await.unwrap(), own);

    let again = carol.resubmit_late_units(space).await.unwrap();
    assert_eq!(again.len(), 1, "the unit, not the statement");
    assert!(carol.resubmit_late_units(space).await.unwrap().is_empty());
    let carols = chain(&carol, &space, carol.device_id()).await;
    assert_eq!(carols.len(), 3, "no statement before the re-submission");
    assert_eq!(carols[2].id(), again[0]);
    edit(&carol, space, &doc, "c").await;
    assert_eq!(chain(&carol, &space, carol.device_id()).await.len(), 4);
    assert_eq!(statement_units(&carol, space, carol.device_id()).await, 1);
    carry(&carol, &alice, space).await;
    assert!(text(&alice, space, &doc).await.contains("bc"));

    drop(carol);
    let carol = held_carol.open(3).await;
    edit(&carol, space, &doc, "d").await;
    assert_eq!(chain(&carol, &space, carol.device_id()).await.len(), 5);
    assert_eq!(statement_units(&carol, space, carol.device_id()).await, 1);
}

/// A statement is read from a unit the write rule refuses, as one a
/// device at `read` signs: the replica pins it. One in a unit of a device
/// no record names, which the replica drops as a stranger's, pins nothing.
#[tokio::test]
async fn a_refused_unit_pins_and_a_strangers_does_not() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (dave, _) = device(4).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob, Level::Read, HistoryMode::WithHistory).await;
    edit(&alice, space, &alice.new_document().unwrap(), "a").await;
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();

    let own = signed(&bob, &own_statement(&bob));
    let refused = carriers(&bob, space, std::slice::from_ref(&own)).await;
    let refused_id = frasil_events::decode(&refused[0]).unwrap().id();
    alice.ingest(space, refused).await.unwrap();
    assert!(!valid(&alice, space, refused_id).await);
    assert!(class(&alice, space, refused_id).await.is_some(), "refused");
    assert_eq!(
        alice
            .key_set_pin(&bob.device_id())
            .await
            .unwrap()
            .map(|pin| pin.id),
        Some(key_set::decode(&own).unwrap().id())
    );

    let strangers = unit_as(
        &alice,
        dave.signer(),
        space,
        signed(&dave, &own_statement(&dave)),
    )
    .await;
    alice.ingest(space, vec![strangers]).await.unwrap();
    assert_eq!(alice.key_set_pin(&dave.device_id()).await.unwrap(), None);
}

/// A device opened again does not verify again the statements it pinned
/// at rest; and it verifies at most `MAX_CHECKED_STATEMENTS` statement
/// units of one device in one space, in the order of that device's chain,
/// ignoring the later ones there: a valid statement that would conflict
/// with the pin, after more than that many others in the chain, is one.
#[tokio::test]
async fn known_statements_are_not_verified_again_and_a_flood_is_bounded() {
    let (alice, _) = device(1).await;
    let (bob, held_bob) = device(2).await;
    let (space, doc) = scene(&alice, &bob).await;
    edit(&bob, space, &doc, "b").await;
    let pinned = bob.key_set_pin(&alice.device_id()).await.unwrap();
    assert!(pinned.is_some());
    drop(bob);
    let bob = held_bob.open(2).await;
    // The space's first need checks every statement unit it holds: both
    // are pinned at rest, and neither is verified again.
    edit(&alice, space, &doc, "c").await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    assert_eq!(bob.key_set_pin(&alice.device_id()).await.unwrap(), pinned);
    assert_eq!(signature_checks(&bob).await, 0);

    // Alice's units carrying a statement that binds another continuity
    // key, each under a broken signature, then, after them in her chain,
    // one under a good one.
    let other = Statement::of_device(
        alice.signer(),
        ContinuityKey::from_identity_seed(&[9; 32]).public(),
    );
    let good = signed(&alice, &other);
    let mut contents: Vec<Vec<u8>> = (0..super::MAX_CHECKED_STATEMENTS + 4)
        .map(|i| {
            let mut broken = good.clone();
            let last = broken.len() - 1 - i;
            broken[last] ^= 1;
            broken
        })
        .collect();
    contents.push(good);
    let mut news = bob.key_set_news();
    let flood = carriers(&alice, space, &contents).await;
    bob.ingest(space, flood).await.unwrap();
    assert_eq!(signature_checks(&bob).await, super::MAX_CHECKED_STATEMENTS);
    assert!(
        news.try_recv().is_err(),
        "the valid one past the bound in the chain is ignored"
    );
    assert_eq!(bob.key_set_pin(&alice.device_id()).await.unwrap(), pinned);
    assert!(
        bob.key_set_conflicts(&alice.device_id())
            .await
            .unwrap()
            .is_empty()
    );
    // Bob writes as before; "b" and "c" are concurrent, in either order.
    edit(&bob, space, &doc, "d").await;
    let written = text(&bob, space, &doc).await;
    assert!(["abcd", "acbd"].contains(&written.as_str()), "{written}");
}

/// A holder of Alice's Ed25519 key alone writes, after her statement unit
/// in her chain, more statement units than a replica checks, many with an
/// event ID below her own's. A newcomer that takes them all in one ingest
/// checks hers first and pins it; so does one that held them with no pin
/// and checks them at the first need after it opens again (crypto.md,
/// 3.11, "A bound on one device's units").
#[tokio::test]
async fn a_flood_after_a_devices_statement_does_not_keep_it_from_its_pin() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (carol, held_carol) = device(3).await;
    // A space where Alice's statement unit has an ID in the upper half, so
    // that about half the flood falls below it.
    let mut found = None;
    for _ in 0..64 {
        let space = alice.create_space().await.unwrap();
        let doc = alice.new_document().unwrap();
        edit(&alice, space, &doc, "a").await;
        let own = statements_of(&alice, &space, alice.device_id()).await;
        assert_eq!(own.len(), 1);
        if own[0].id.0[0] >= 0x80 {
            found = Some((space, own[0].id));
            break;
        }
    }
    let (space, genuine) = found.expect("a statement unit ID in the upper half");
    grant(&alice, space, &bob, Level::Read, HistoryMode::WithHistory).await;
    grant(&alice, space, &carol, Level::Read, HistoryMode::WithHistory).await;
    let other = Statement::of_device(
        alice.signer(),
        ContinuityKey::from_identity_seed(&[9; 32]).public(),
    );
    let good = signed(&alice, &other);
    let contents: Vec<Vec<u8>> = (0..150)
        .map(|i| {
            let mut broken = good.clone();
            let last = broken.len() - 1 - i;
            broken[last] ^= 1;
            broken
        })
        .collect();
    let flood = carriers(&alice, space, &contents).await;
    let below = flood
        .iter()
        .filter(|signed| frasil_events::decode(signed).unwrap().id() < genuine)
        .count();
    assert!(below > super::MAX_CHECKED_STATEMENTS, "{below} below");
    let mut all = alice.events(&space).await;
    all.extend(flood);
    let own = alice.key_set_pin(&alice.device_id()).await.unwrap();
    assert!(own.is_some());

    bob.follow(space).await;
    bob.ingest(space, all.clone()).await.unwrap();
    assert_eq!(bob.key_set_pin(&alice.device_id()).await.unwrap(), own);
    assert_eq!(signature_checks(&bob).await, super::MAX_CHECKED_STATEMENTS);

    carol.never_pin_key_sets().await;
    carol.follow(space).await;
    carol.ingest(space, all).await.unwrap();
    drop(carol);
    assert_eq!(held_carol.records(3).await, 0, "no key_set record");
    let carol = held_carol.open(3).await;
    assert_eq!(carol.key_set_pin(&alice.device_id()).await.unwrap(), own);
    assert_eq!(
        signature_checks(&carol).await,
        super::MAX_CHECKED_STATEMENTS
    );
}

/// A device that forgets a space and holds it again writes its statement
/// there once more, with its next unit, though its earlier statement unit
/// comes back with the space's events.
#[tokio::test]
async fn a_device_that_holds_a_space_again_writes_its_statement_there_once_more() {
    let (alice, _) = device(1).await;
    let (bob, held_bob) = device(2).await;
    let (space, doc) = scene(&alice, &bob).await;
    edit(&bob, space, &doc, "b").await;
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    assert_eq!(
        statements_of(&alice, &space, bob.device_id()).await.len(),
        1
    );

    bob.forget_space(&space).await.unwrap();
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    assert_eq!(
        statements_of(&bob, &space, bob.device_id()).await.len(),
        1,
        "the earlier one came back"
    );
    edit(&bob, space, &doc, "c").await;
    assert_eq!(
        statements_of(&bob, &space, bob.device_id()).await.len(),
        2,
        "a new presence writes it once more"
    );
    edit(&bob, space, &doc, "d").await;
    drop(bob);
    let bob = held_bob.open(2).await;
    edit(&bob, space, &doc, "e").await;
    assert_eq!(
        chain(&bob, &space, bob.device_id()).await.len(),
        6,
        "its whole chain, what came back of it included, at rest"
    );
    assert_eq!(
        statements_of(&bob, &space, bob.device_id()).await.len(),
        2,
        "and only once"
    );
    // Both carry the one statement, which every pin finds unchanged.
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    let pin = alice.key_set_pin(&bob.device_id()).await.unwrap();
    assert!(
        alice
            .key_set_conflicts(&bob.device_id())
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(pin, bob.key_set_pin(&bob.device_id()).await.unwrap());
}

/// A founder's first unit follows its statement unit and still cites the
/// founder's last space event, which is its `prev`'s and maximal among the
/// space events (crypto.md, 2.7, "Its place in the chain"; units.md, 3.4
/// What a writer does, item 3).
#[tokio::test]
async fn a_founders_first_unit_after_its_statement_cites_the_maximal_space_event() {
    let (alice, _) = device(1).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    let ours = chain(&alice, &space, alice.device_id()).await;
    let n = ours.len();
    let (before, statement, unit) = (&ours[n - 3], &ours[n - 2], &ours[n - 1]);
    assert_eq!(before.kind(), kind::SPACE);
    assert_eq!(statement.prev(), Some(before.id()));
    assert_eq!(unit.prev(), Some(statement.id()));
    let maximal = maximal_space_events(&alice, &space).await;
    assert_eq!(maximal, vec![before.id()]);
    for id in &maximal {
        assert!(statement.parents().contains(id));
        assert!(unit.parents().contains(id), "the unit cites {id:?}");
    }
    assert!(unit.parents().contains(&statement.id()));
    assert!(valid(&alice, space, unit.id()).await);
}

/// An administrator whose first write in a space grants a device, and
/// whose first unit follows, cites its grant, maximal among the space
/// events, in the unit after its statement unit; a member that takes both
/// holds them valid.
#[tokio::test]
async fn an_administrators_first_unit_after_a_grant_cites_the_grant() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (carol, _) = device(3).await;
    let space = alice.create_space().await.unwrap();
    grant(
        &alice,
        space,
        &bob,
        Level::Administer,
        HistoryMode::WithHistory,
    )
    .await;
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    grant(&bob, space, &carol, Level::Write, HistoryMode::WithHistory).await;
    let doc = bob.new_document().unwrap();
    edit(&bob, space, &doc, "b").await;
    let ours = chain(&bob, &space, bob.device_id()).await;
    assert_eq!(ours.len(), 3);
    let (granted, statement, unit) = (&ours[0], &ours[1], &ours[2]);
    assert_eq!(granted.kind(), kind::SPACE);
    assert_eq!(statements_of(&bob, &space, bob.device_id()).await.len(), 1);
    assert_eq!(
        statement.id(),
        statements_of(&bob, &space, bob.device_id()).await[0].id
    );
    let maximal = maximal_space_events(&bob, &space).await;
    assert_eq!(maximal, vec![granted.id()]);
    assert!(unit.parents().contains(&granted.id()));
    assert!(unit.parents().contains(&statement.id()));
    assert_eq!(unit.prev(), Some(statement.id()));
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    assert!(valid(&alice, space, unit.id()).await);
    assert_eq!(text(&alice, space, &doc).await, "b");
}

/// With more than 256 heads to cite, a device's first unit in a space, and
/// the key-set and feature statement units before it, each cite at most
/// 256 parents, and the write succeeds.
#[tokio::test]
async fn a_first_unit_among_more_than_256_heads_is_written() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    bob.lock().await.later.write_statements(true);
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob, Level::Write, HistoryMode::WithHistory).await;
    let writer = frasil_crypto::fixtures::FixtureKeys::from_identity_seed(&[7; 32]);
    alice
        .grant_device(
            space,
            writer.device_keys(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    // The writer's units at `seq` 1, each concurrent with every other.
    let mut units = Vec::new();
    for i in 0..=frasil_events::kind::MAX_PARENTS {
        let content = (i as u64).to_be_bytes().to_vec();
        units.push(unit_as(&alice, &writer.signer(), space, content).await);
    }
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    bob.ingest(space, units).await.unwrap();
    let heads = bob.read(&space, |r| r.heads().len()).await.unwrap();
    assert!(heads > frasil_events::kind::MAX_PARENTS, "{heads} heads");

    let doc = bob.new_document().unwrap();
    edit(&bob, space, &doc, "b").await;
    let ours = chain(&bob, &space, bob.device_id()).await;
    assert_eq!(ours.len(), 3);
    let (statement, features, unit) = (&ours[0], &ours[1], &ours[2]);
    for event in [statement, features, unit] {
        assert_eq!(event.parents().len(), frasil_events::kind::MAX_PARENTS);
    }
    assert_eq!(features.prev(), Some(statement.id()));
    assert!(features.parents().contains(&statement.id()));
    assert_eq!(unit.prev(), Some(features.id()));
    assert!(unit.parents().contains(&features.id()));
    for id in maximal_space_events(&bob, &space).await {
        assert!(unit.parents().contains(&id));
    }
    assert!(valid(&bob, space, unit.id()).await);
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    assert!(valid(&alice, space, unit.id()).await);
}

/// With more than 256 heads to cite and a space event as its `prev`, an
/// administrator's first unit keeps that space event and its feature
/// statement unit among 256 parents, and so does that statement unit with
/// the key-set statement unit before it: a head that is not a space event
/// leaves.
#[tokio::test]
async fn a_first_unit_after_a_space_event_among_more_than_256_heads_keeps_it() {
    let (alice, _) = device(1).await;
    alice.lock().await.later.write_statements(true);
    let space = alice.create_space().await.unwrap();
    let writer = frasil_crypto::fixtures::FixtureKeys::from_identity_seed(&[7; 32]);
    alice
        .grant_device(
            space,
            writer.device_keys(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let mut units = Vec::new();
    for i in 0..=frasil_events::kind::MAX_PARENTS {
        let content = (i as u64).to_be_bytes().to_vec();
        units.push(unit_as(&alice, &writer.signer(), space, content).await);
    }
    alice.ingest(space, units).await.unwrap();
    let heads = alice.read(&space, |r| r.heads().len()).await.unwrap();
    assert!(heads > frasil_events::kind::MAX_PARENTS, "{heads} heads");

    let doc = alice.new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    let ours = chain(&alice, &space, alice.device_id()).await;
    let n = ours.len();
    let (before, statement, features, unit) =
        (&ours[n - 4], &ours[n - 3], &ours[n - 2], &ours[n - 1]);
    assert_eq!(before.kind(), kind::SPACE);
    for event in [statement, features, unit] {
        assert_eq!(event.parents().len(), frasil_events::kind::MAX_PARENTS);
    }
    for later in [features, unit] {
        assert!(later.parents().contains(&before.id()));
    }
    assert!(features.parents().contains(&statement.id()));
    assert!(unit.parents().contains(&features.id()));
    for id in maximal_space_events(&alice, &space).await {
        assert!(unit.parents().contains(&id));
    }
    assert!(valid(&alice, space, unit.id()).await);
}
