//! Which list events are placed at an event (roster.md, 3.11 The write
//! rule: a person's device writes from where its `add` reached the space):
//! what the reader works out once for every event is what walking the past
//! of each event finds, and a space that names a person costs no walk of
//! its history for each pair of its events.

use super::{Base, CachedReader, Event, EventId, Log, UnitReads};
use crate::advanced::{AdapterRegistry, Engine, Platform, Replica};
use frasil_space::{HistoryMode, Level, UnitBodies, Via};
use frasil_units::UnitError;
use frasil_units::body::KeyReference;
use frasil_units::stream::StreamId;
use frasil_units::unit::{StateKey, UnitKeys};
use std::collections::{BTreeMap, BTreeSet};

/// No key: the replica opened every unit it reads.
struct Opened;

impl UnitKeys for Opened {
    fn key(&self, _: &EventId, _: &KeyReference) -> Result<StateKey, UnitError> {
        Err(frasil_base::ErrorClass::Sealed.into())
    }
}

async fn device(key: u8) -> Engine {
    Engine::create(
        Platform::memory(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap()
    .0
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.ingest(space, from.events(&space).await).await.unwrap();
}

async fn write(device: &Engine, space: EventId) {
    let doc = device.new_document().unwrap();
    device
        .edit_document(space, &doc, |d| {
            d.get_text("body").insert(0, "x").unwrap();
        })
        .await
        .unwrap();
}

/// A number below `n`, from a small generator the seed drives.
fn draw(state: &mut u64, n: usize) -> usize {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    usize::try_from(*state >> 33).unwrap() % n
}

/// The list events at `event`, each copy and root looked for in its past.
fn walked<K: UnitKeys>(reader: &CachedReader<'_, K>, log: &Log, event: EventId) -> Vec<EventId> {
    let at = |id: EventId| id == event || log.precedes(id, event);
    let mut events: Vec<EventId> = log
        .events()
        .filter(|copy| {
            at(copy.id())
                || reader.frozen.contains_key(&copy.id()) && reader.forgotten.is_some_and(at)
        })
        .flat_map(|copy| reader.list_copy(copy))
        .map(|carried| carried.id())
        .collect();
    if let Some(base) = reader.base
        && base.heads.iter().any(|head| at(*head))
    {
        events.extend(base.lists.iter().copied());
    }
    events
}

/// Alice's space names Bob's person and her own; Bob and his phone write in
/// it, apart from Alice and then together, with lists published on the way.
async fn space_of_persons(seed: u64) -> (Engine, EventId) {
    let state = &mut (seed * 0x9e37_79b9);
    let (alice, bob, phone) = (device(1).await, device(2).await, device(3).await);
    let hers = alice.make_person(&[1; 32]).await.unwrap().person;
    let his = bob.make_person(&[2; 32]).await.unwrap().person;
    alice
        .receive_list(bob.list_events(&his).await)
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    for person in [his, hers] {
        alice
            .grant_person(
                space,
                person,
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        write(&alice, space).await;
        alice.publish_list(space, &person).await.unwrap();
    }
    bob.follow(space).await;
    carry(&alice, &bob, space).await;
    let added = draw(state, 12);
    for step in 0..24 {
        if step == added {
            let (keys, proof) = phone.list_keys(&his, &bob.device_id());
            bob.add_device(keys, proof).await.unwrap();
            phone
                .adopt_person(his, bob.list_events(&his).await, &[3; 32])
                .await
                .unwrap();
            phone.follow(space).await;
            carry(&bob, &phone, space).await;
        }
        match draw(state, 7) {
            0 | 1 => write(&alice, space).await,
            2 | 3 => write(&bob, space).await,
            4 if step > added => write(&phone, space).await,
            5 => {
                carry(&bob, &alice, space).await;
                carry(&alice, &bob, space).await;
            }
            6 if step > added => {
                carry(&phone, &bob, space).await;
                carry(&bob, &phone, space).await;
            }
            _ => {}
        }
    }
    if added < 24 {
        carry(&phone, &alice, space).await;
    }
    carry(&bob, &alice, space).await;
    (alice, space)
}

#[tokio::test]
async fn the_lists_at_every_event_are_those_a_walk_of_its_past_finds() {
    for seed in 1..=6u64 {
        let (alice, space) = space_of_persons(seed).await;
        let state = &mut (seed * 0x517c_c1b7);
        alice
            .read(&space, |r| {
                let log = r.log().unwrap();
                let ids = log.canonical();
                let copies: Vec<EventId> = r.list_copy_units();
                assert!(copies.len() > 2, "{} copies", copies.len());
                // As the replica reads it, and as one would that forgot
                // some past, froze some units and started from a base.
                for round in 0..12 {
                    let any = |state: &mut u64| ids[draw(state, ids.len())];
                    let frozen = if round % 2 == 0 {
                        BTreeMap::new()
                    } else {
                        ids.iter()
                            .filter(|_| draw(state, 2) == 0)
                            .map(|id| (*id, frozen()))
                            .collect()
                    };
                    let base = (round % 3 == 2).then(|| Base {
                        lists: BTreeSet::from([EventId([7; 32]), EventId([8; 32])]),
                        heads: vec![any(state), any(state), EventId([9; 32])],
                        stubs: BTreeMap::new(),
                    });
                    let forgotten = (round > 3).then(|| any(state));
                    let reader = CachedReader {
                        log,
                        base: base.as_ref(),
                        forgotten,
                        frozen: &frozen,
                        reads: &r.unit_reads,
                        keys: &Opened,
                        system: r.system_stream,
                        copies: std::sync::OnceLock::new(),
                    };
                    let mut found = 0;
                    for id in ids.iter().copied().chain([EventId([6; 32])]) {
                        let lists = reader.list_events_at(log, id).unwrap();
                        assert_eq!(lists, walked(&reader, log, id), "seed {seed}, {id:?}");
                        found += lists.len();
                    }
                    assert!(found > 0);
                    let heads = [any(state), any(state)];
                    if frozen.is_empty() && base.is_none() {
                        let at: BTreeSet<EventId> = heads
                            .iter()
                            .flat_map(|head| walked(&reader, log, *head))
                            .collect();
                        assert_eq!(r.lists_at_base(&heads), at, "seed {seed}, {heads:?}");
                    }
                    let held: Vec<Event> = log.events().flat_map(|e| reader.list_copy(e)).collect();
                    let ids = |events: &[Event]| events.iter().map(Event::id).collect::<Vec<_>>();
                    assert_eq!(ids(&reader.held_list_copies(log)), ids(&held));
                }
            })
            .await
            .unwrap();
    }
}

fn frozen() -> frasil_units::frozen::Frozen {
    frasil_units::frozen::Frozen {
        verdict: Ok(()),
        capabilities: frasil_adapter::Capabilities::default(),
        attribution: Vec::new(),
        voided_by: Vec::new(),
    }
}

impl Replica {
    /// The units that carry list events.
    fn list_copy_units(&self) -> Vec<EventId> {
        let reads: &UnitReads = &self.unit_reads;
        let system: Option<StreamId> = self.system_stream;
        let none = BTreeMap::new();
        let log = self.log().unwrap();
        let reader = CachedReader {
            log,
            base: None,
            forgotten: None,
            frozen: &none,
            reads,
            keys: &Opened,
            system,
            copies: std::sync::OnceLock::new(),
        };
        log.events()
            .filter(|event| !reader.list_copy(event).is_empty())
            .map(Event::id)
            .collect()
    }
}

/// A person's space of `WRITES` documents: neither a write in it nor
/// opening it walks the history for each of its events.
#[tokio::test]
async fn a_space_that_names_a_person_is_read_in_few_walks() {
    const WRITES: usize = 60;
    Replica::pause_refresh_checks(true);
    let platform = Platform::memory();
    let registry = AdapterRegistry::with_builtins();
    let (alice, _) = Engine::create(platform.clone(), &[1; 32], registry.clone())
        .await
        .unwrap();
    let made = alice.make_person(&[1; 32]).await.unwrap();
    let space = made.personal_space;
    for _ in 0..WRITES {
        write(&alice, space).await;
    }
    let before = frasil_events::log::precedes_walks();
    write(&alice, space).await;
    let wrote = frasil_events::log::precedes_walks() - before;
    drop(alice);
    let before = frasil_events::log::precedes_walks();
    Engine::open_as(
        platform,
        &made.sealed,
        &[1; 32],
        Some(made.person),
        registry,
    )
    .await
    .unwrap();
    let opened = frasil_events::log::precedes_walks() - before;
    assert!(wrote < WRITES as u64, "{wrote} walks for a write");
    assert!(opened < 4 * WRITES as u64, "{opened} walks to open");
}
