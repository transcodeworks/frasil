//! Which list events are placed at an event (roster.md, 3.11 The write
//! rule: a person's device writes from where its `add` reached the space):
//! what the reader works out once for every event is what walking the past
//! of each event finds, and a space that names a person costs no walk of
//! its history for each pair of its events.

use super::{Base, CachedReader, Event, EventId, Log, UnitReads};
use crate::advanced::{AdapterRegistry, Engine, Platform, Replica};
use frasil_events::{Cuts, Stub};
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

/// `log` with one of its placed events dropped, then known by a stub at
/// its height after the events placed on it: one of those keeps the
/// height it had without it, at or below the stub's, so that
/// [`Log::precedes`], which walks by heights, does not find the stub
/// before it though it names it. `None` when no event leaves one so.
fn stubbed_late(log: &Log, state: &mut u64) -> Option<(Log, EventId)> {
    let ids = log.canonical();
    let start = draw(state, ids.len());
    for &id in ids[start..].iter().chain(&ids[..start]) {
        let Some(event) = log.event(id).filter(|event| !event.is_genesis()) else {
            continue;
        };
        let height = log.height(id)?;
        let mut late = log.clone();
        late.drop_placed(id, None);
        late.add_stub(Stub {
            id,
            author: *event.author(),
            seq: event.seq(),
            height,
            kind: event.kind(),
            cuts: Cuts::NONE,
        });
        if late.events().any(|on| {
            on.parents().contains(&id)
                && late.height(on.id()) <= Some(height)
                && !late.precedes(id, on.id())
        }) {
            return Some((late, id));
        }
    }
    None
}

#[tokio::test]
async fn the_lists_at_every_event_are_those_a_walk_of_its_past_finds() {
    for seed in 1..=6u64 {
        let (alice, space) = space_of_persons(seed).await;
        let state = &mut (seed * 0x517c_c1b7);
        alice
            .read(&space, |r| {
                let whole = r.log().unwrap();
                let copies: Vec<EventId> = r.list_copy_units();
                assert!(copies.len() > 2, "{} copies", copies.len());
                let (late, dropped) = stubbed_late(whole, state).expect("a late stub");
                // As the replica reads it, and as one would that forgot
                // some past, froze some units and started from a base;
                // then with a dropped parent stubbed after the events on
                // it, from which the forgotten past and the base count.
                for round in 0..16 {
                    let (log, stub) = if round < 10 {
                        (whole, None)
                    } else {
                        (&late, Some(dropped))
                    };
                    let ids = log.canonical();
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
                        heads: [any(state), any(state), EventId([9; 32])]
                            .into_iter()
                            .chain(stub)
                            .collect(),
                        stubs: BTreeMap::new(),
                    });
                    let forgotten = match stub {
                        Some(stub) if round % 2 == 1 => Some(stub),
                        _ => (round > 3).then(|| any(state)),
                    };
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
                    for id in ids.iter().copied().chain([EventId([6; 32])]).chain(stub) {
                        let lists = reader.list_events_at(log, id).unwrap();
                        assert_eq!(lists, walked(&reader, log, id), "seed {seed}, {id:?}");
                        found += lists.len();
                    }
                    assert!(found > 0);
                    // At a base, with the forgotten past and frozen units
                    // as the reader has them.
                    let heads: Vec<EventId> = [any(state), any(state)]
                        .into_iter()
                        .chain(stub.filter(|_| round % 4 == 3))
                        .collect();
                    if base.is_none() {
                        let at: BTreeSet<EventId> = heads
                            .iter()
                            .flat_map(|head| walked(&reader, log, *head))
                            .collect();
                        let found = r.lists_at(log, forgotten, &frozen, &heads);
                        assert_eq!(found, at, "seed {seed}, {heads:?}");
                        if stub.is_none() && forgotten.is_none() && frozen.is_empty() {
                            assert_eq!(r.lists_at_base(&heads), at, "seed {seed}, {heads:?}");
                        }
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

/// However many heads the lists at a base are asked for, what tells which
/// copies are before them holds one past for each event it looks at, a
/// bit for each copy: no more than the log holds, where a past for each
/// head held as many IDs as each head's past.
#[tokio::test]
async fn the_lists_at_a_base_hold_one_past_for_each_event_however_many_heads() {
    let (alice, space) = space_of_persons(3).await;
    alice
        .read(&space, |r| {
            let log = r.log().unwrap();
            let ids = log.canonical();
            let named: BTreeSet<EventId> = log
                .events()
                .flat_map(|event| event.parents().iter().copied().chain([event.id()]))
                .collect();
            let none = BTreeMap::new();
            let mut held = Vec::new();
            for heads in [&ids[ids.len() - 1..], &ids[ids.len() - 4..], &ids[..]] {
                let walks = frasil_events::log::precedes_walks();
                let pasts = frasil_events::log::ancestry_walks();
                let marked = frasil_events::log::marked_pasts();
                assert!(!r.lists_at(log, None, &none, heads).is_empty());
                assert_eq!(frasil_events::log::precedes_walks(), walks);
                assert_eq!(frasil_events::log::ancestry_walks(), pasts);
                held.push(frasil_events::log::marked_pasts() - marked);
            }
            let each: usize = ids
                .iter()
                .map(|head| {
                    let past = log.ancestry(*head);
                    ids.iter().filter(|id| past.includes(**id)).count()
                })
                .sum();
            eprintln!(
                "{} events, {} copies: pasts held for 1, 4 and every head {held:?}; \
                 IDs a past of every head held {each}",
                ids.len(),
                r.list_copy_units().len(),
            );
            assert!(
                held.iter().all(|held| *held <= named.len() as u64),
                "{held:?}"
            );
            assert!(each as u64 > 10 * held[2], "{each} against {held:?}");
        })
        .await
        .unwrap();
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

/// The walks of the history [`Log::precedes`] and [`Log::ancestry`] have
/// made on this thread.
fn walks() -> u64 {
    frasil_events::log::precedes_walks() + frasil_events::log::ancestry_walks()
}

/// A person's space of `writes` documents: how many events it holds, and
/// how many walks of its history a write in it and opening it take.
async fn walks_of(writes: usize) -> (usize, u64, u64) {
    Replica::pause_refresh_checks(true);
    let platform = Platform::memory();
    let registry = AdapterRegistry::with_builtins();
    let (alice, _) = Engine::create(platform.clone(), &[1; 32], registry.clone())
        .await
        .unwrap();
    let made = alice.make_person(&[1; 32]).await.unwrap();
    let space = made.personal_space;
    for _ in 0..writes {
        write(&alice, space).await;
    }
    let before = walks();
    write(&alice, space).await;
    let wrote = walks() - before;
    let events = alice
        .read(&space, |r| r.log().unwrap().canonical().len())
        .await
        .unwrap();
    drop(alice);
    let before = walks();
    Engine::open_as(
        platform,
        &made.sealed,
        &[1; 32],
        Some(made.person),
        registry,
    )
    .await
    .unwrap();
    (events, wrote, walks() - before)
}

/// A person's space of `WRITES` documents: neither a write in it nor
/// opening it walks the history for each of its events.
#[tokio::test]
async fn a_space_that_names_a_person_is_read_in_few_walks() {
    const WRITES: usize = 60;
    let (events, wrote, opened) = walks_of(WRITES).await;
    assert!(events > WRITES, "{events} events");
    assert!(wrote < WRITES as u64, "{wrote} walks for a write");
    assert!(opened < 4 * WRITES as u64, "{opened} walks to open");
}
