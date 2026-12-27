//! A snapshot unit stubs only a unit that hands down every cut it declares
//! (units.md, 2.10 Stubs), and a peer collects by none that stubs a unit it
//! reads to hand down none (peers.md, "Collection"). V writes `f` of
//! `notes`, then `u`, which declares an ID that no parent gives, then a unit
//! of another stream after `u`. P writes `v` of `notes`, which names `u`,
//! and a space event that names `v`, then a snapshot unit of `notes` whose
//! cover holds `f`, `u` and `v`. A compactor lists no stub of `u`, which
//! hands down nothing, and so lists one of `f`, which `u` names; the peer
//! keeps `u` as an event, and a member that was away places every event it
//! is served. A snapshot unit that stubs `u` with every cut `u` declares is
//! one the peer collects nothing by, and the peer takes that decision as
//! made until its log changes.

use crate::common;

use common::*;
use frasil_conformance::client::{Credential, PeerClient};
use frasil_conformance::history::{self, History, example, object, stream};
use frasil_events::{EventId, Log, kind};
use frasil_relay::Settings;
use frasil_relay::testing::START;
use frasil_transport::peer::Purpose;
use frasil_units::body::{Compacts, Cover, Stub};
use frasil_units::messages::Message as UnitMessage;
use std::collections::BTreeSet;

const WEEK: u64 = 7 * 86_400;

const F: &str = "V's first unit of notes";
const U: &str = "V's unit that declares a cut";
const X: &str = "V's unit of another stream after it";
const V: &str = "P's unit after it";
const NAMES_V: &str = "P's space event that names P's unit";
const SNAPSHOT: &str = "P's snapshot unit";
const NEXT: &str = "V's next unit";
const BASE: &str = "P0 asks to keep V's rotation live";
/// A space event of the credentials history that is no checkpoint.
const GRANT: &str = "P grants V write";

/// The credentials history, every event but `W forks`, whose body is not a
/// unit's.
fn credentials_events(history: &History) -> Vec<Vec<u8>> {
    history
        .order
        .iter()
        .filter(|n| *n != "W forks")
        .map(|n| history.signed(n))
        .collect()
}

/// A local log of a history's events, for the stubs a snapshot unit
/// carries.
fn log_of(events: &[Vec<u8>]) -> Log {
    let mut events = events
        .iter()
        .map(|signed| frasil_events::decode(signed).unwrap());
    let mut log = Log::new(events.next().unwrap()).unwrap();
    for event in events {
        assert!(matches!(
            log.place(event).unwrap(),
            frasil_events::Placement::Placed(_)
        ));
    }
    log
}

/// A snapshot unit's stub of a placed unit (units.md, 2.10 Stubs): the cuts
/// it declares.
fn stub(log: &Log, history: &History, name: &str) -> Stub {
    Stub {
        stream: None,
        ..frasil_units::compaction::stub_of(log, history.id(name)).unwrap()
    }
}

/// What `u` declares.
#[derive(Clone, Copy)]
enum Declares {
    /// An ID that names no event.
    Nothing,
    /// The space event [`GRANT`], which is one of its parents and no
    /// checkpoint.
    ASpaceEvent,
}

/// Which stubs the snapshot unit carries.
#[derive(Clone, Copy)]
enum Stubs {
    /// Those a compactor lists: none of `u`, so one of `f`, and one of `v`.
    Listed,
    /// One of `u`, with every cut it declares, and one of `v`.
    OfU,
    /// One of `u` that carries no cuts, and one of `v`.
    OfUWithoutCuts,
}

struct Scene {
    history: History,
    /// Every event but the snapshot unit.
    events: Vec<Vec<u8>>,
    snapshot: Vec<u8>,
}

fn compacts(history: &History, name: &str, stubs: Vec<Stub>) -> Compacts {
    let (_, locator) = object(history::object_id(name), 10, history.space());
    Compacts {
        object: locator,
        covers: [("V", U), ("P", V)]
            .iter()
            .map(|(writer, unit)| Cover {
                writer: history.device_id(writer),
                unit: history.id(unit),
            })
            .collect(),
        stubs,
    }
}

fn scene(declares: Declares, stubs: Stubs) -> Scene {
    let mut history = History::credentials();
    let mut events = credentials_events(&history);
    let notes = stream("notes with a collected stub");
    events.push(history.unit("V", F, notes, Vec::new(), None, &[BASE]));
    let (declared, parents): (EventId, &[&str]) = match declares {
        Declares::Nothing => (
            EventId(example("collected stubs/an ID no parent gives")),
            &[],
        ),
        Declares::ASpaceEvent => (history.id(GRANT), &[GRANT]),
    };
    history.declare_next("V", &[declared]);
    events.push(history.unit("V", U, notes, Vec::new(), None, parents));
    events.push(history.unit("V", X, stream("another"), Vec::new(), None, &[]));
    events.push(history.unit("P", V, notes, Vec::new(), None, &[U]));
    // The peer reads only a space event's visible part: P's grant's will do.
    let visible = frasil_events::decode(&history.signed(GRANT))
        .unwrap()
        .unverified_body()
        .to_vec();
    events.push(history.sign("P", NAMES_V, kind::SPACE, visible, &[]));
    let log = log_of(&events);
    let carried = match stubs {
        Stubs::Listed => vec![stub(&log, &history, F), stub(&log, &history, V)],
        Stubs::OfU => {
            let of_u = stub(&log, &history, U);
            assert_eq!(
                of_u.cuts.as_slice(),
                &[declared],
                "the stub carries what u declares"
            );
            vec![of_u, stub(&log, &history, V)]
        }
        Stubs::OfUWithoutCuts => vec![
            Stub {
                cuts: frasil_events::Cuts::NONE,
                ..stub(&log, &history, U)
            },
            stub(&log, &history, V),
        ],
    };
    let compacts = compacts(&history, "collected stubs", carried);
    let snapshot = history.unit(
        "P",
        SNAPSHOT,
        notes,
        vec![compacts.object],
        Some(compacts),
        &[V],
    );
    Scene {
        history,
        events,
        snapshot,
    }
}

/// Stores the scene at a new peer, then lets `erasure_timeout` pass so
/// that it collects what it collects by the snapshot unit. Returns the
/// peer, the storing connection, which presents the current state's
/// upload key, and the space's usage before the snapshot unit.
async fn collected(scene: &Scene) -> (frasil_relay::testing::TestPeer, PeerClient, u64) {
    let peer = peer(Settings {
        erasure_timeout: WEEK,
        ..frasil_conformance::settings()
    })
    .await;
    let history = &scene.history;
    let space = history.space();
    let at = space.as_bytes();
    let mut device = founder(&peer, Binding::WebSocket, history).await;
    device
        .store(space, scene.events[1..].to_vec(), DEADLINE)
        .await;
    let before = peer.peer.usage(at).expect("the space's usage");
    present_current(&mut device, history).await;
    assert_eq!(
        device.store_answer(space, &scene.snapshot, DEADLINE).await,
        Some(Ok(())),
        "the snapshot unit is stored"
    );
    for name in [F, U, V, X, NAMES_V, SNAPSHOT] {
        let id = history.id(name);
        assert!(peer.peer.holds(at, id.as_bytes()), "{name} is served");
    }
    peer.set_time(START + WEEK).await;
    present_current(&mut device, history).await;
    (peer, device, before)
}

/// The events a member that holds only the genesis places from the peer:
/// everything the peer serves on a fresh connection under a live read
/// credential, and each parent it asks for, against the stubs of the
/// snapshot units it is served. Returns its log.
async fn catch_up(peer: &frasil_relay::testing::TestPeer, history: &History) -> Log {
    let space = history.space();
    let mut member = connect(peer, Binding::WebSocket, Purpose::SpaceTraffic).await;
    member
        .present(space, Credential::Read, &history.read_seed(CURRENT))
        .await
        .expect("a live read credential");
    let mut log =
        Log::new(frasil_events::decode(&history.signed(&history.order[0])).unwrap()).unwrap();
    let mut message = UnitMessage::Heads {
        heads: Vec::new(),
        vector: None,
        streams: Vec::new(),
    };
    for _ in 0..8 {
        let served: Vec<frasil_events::Event> = member
            .exchange(space, message)
            .await
            .into_iter()
            .filter_map(|m| match m {
                UnitMessage::Events { events } => Some(events),
                _ => None,
            })
            .flatten()
            .filter_map(|signed| frasil_events::decode(&signed).ok())
            .collect();
        for event in &served {
            if let Ok(unit) = frasil_units::Unit::from_event(event.clone())
                && let Some(compacts) = &unit.body.compacts
            {
                for stub in &compacts.stubs {
                    log.add_stub(stub.event_stub());
                }
            }
        }
        for event in served {
            let _ = log.place(event);
        }
        let wanted: BTreeSet<EventId> = log
            .pending()
            .flat_map(|event| event.parents().to_vec())
            .filter(|id| !log.contains(*id) && log.pending_event(*id).is_none())
            .collect();
        if wanted.is_empty() {
            break;
        }
        message = UnitMessage::Want {
            ids: wanted.into_iter().collect(),
            ranges: Vec::new(),
            kinds: Vec::new(),
            streams: Vec::new(),
        };
    }
    member.close().await;
    log
}

fn len(history: &History, name: &str) -> u64 {
    history.signed(name).len() as u64
}

/// units.md, 2.10 Stubs and 3.7 Collecting: a snapshot unit lists no stub
/// of `u`, which hands down nothing, and one of `f`, which `u` names. The
/// peer collects `f` and keeps `u`, which a unit outside the cover names,
/// as an event; `u` counts in usage. It stores and serves V's next unit,
/// and a member that was away places every event it is served, `u`
/// included, with nothing pending.
#[tokio::test(flavor = "multi_thread")]
async fn a_unit_that_hands_down_nothing_stays_held_as_an_event() {
    within(async {
        let mut scene = scene(Declares::Nothing, Stubs::Listed);
        let (peer, mut device, before) = collected(&scene).await;
        let history = &mut scene.history;
        let space = history.space();
        let at = space.as_bytes();
        assert!(
            !peer.peer.keeps(at, history.id(F).as_bytes()),
            "f is collected"
        );
        for name in [U, V, X, NAMES_V, SNAPSHOT] {
            let id = history.id(name);
            assert!(peer.peer.holds(at, id.as_bytes()), "{name} is still served");
        }
        assert_eq!(
            peer.peer.usage(at),
            Some(before + scene.snapshot.len() as u64 - len(history, F)),
            "the kept units count in usage"
        );
        let next = history.unit("V", NEXT, stream("another"), Vec::new(), None, &[]);
        assert_eq!(
            device.store_answer(space, &next, DEADLINE).await,
            Some(Ok(())),
            "the next unit is stored"
        );
        assert!(peer.peer.holds(at, history.id(NEXT).as_bytes()));

        let log = catch_up(&peer, history).await;
        assert_eq!(log.pending_count(), 0, "nothing waits at the member");
        for name in [U, V, X, NAMES_V, SNAPSHOT, NEXT] {
            assert!(log.contains(history.id(name)), "the member places {name}");
        }
        device.close().await;
        peer.shutdown().await;
    })
    .await;
}

/// peers.md, "Collection": a peer that reads, counting every space event
/// but a genesis as a checkpoint, that a stubbed unit hands down none of
/// the cuts it declares collects nothing by that snapshot unit. Every unit
/// of the cover stays served, and a member that was away places them all.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_collects_nothing_by_a_stub_of_a_unit_that_hands_down_nothing() {
    within(async {
        let scene = scene(Declares::Nothing, Stubs::OfU);
        let (peer, device, _) = collected(&scene).await;
        let history = &scene.history;
        let space = history.space();
        let at = space.as_bytes();
        for name in [F, U, V, X, NAMES_V, SNAPSHOT] {
            let id = history.id(name);
            assert!(peer.peer.keeps(at, id.as_bytes()), "{name} is kept");
        }
        let log = catch_up(&peer, history).await;
        assert_eq!(log.pending_count(), 0, "nothing waits at the member");
        for name in [F, U, V, X, NAMES_V, SNAPSHOT] {
            assert!(log.contains(history.id(name)), "the member places {name}");
        }
        device.close().await;
        peer.shutdown().await;
    })
    .await;
}

/// peers.md, "Collection": a peer that declined to collect by a snapshot
/// unit takes that decision as made while its log is as it was, and reads
/// what the stubbed units hand down again only once the log changes. A
/// second sweep over the same log makes no reading; a sweep after V's next
/// unit is stored decides again, and declines again.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_reads_again_for_a_declined_snapshot_unit_only_once_its_log_changes() {
    within(async {
        let mut scene = scene(Declares::Nothing, Stubs::OfU);
        let (peer, mut device, _) = collected(&scene).await;
        let history = &mut scene.history;
        let space = history.space();
        let at = space.as_bytes();
        let first = peer.peer.cut_readings(at).expect("the space's readings");
        assert!(first > 0, "the first sweep reads what u hands down");
        peer.set_time(START + WEEK + 60).await;
        assert_eq!(
            peer.peer.cut_readings(at),
            Some(first),
            "a second sweep over the same log reads nothing"
        );
        let next = history.unit("V", NEXT, stream("another"), Vec::new(), None, &[]);
        assert_eq!(
            device.store_answer(space, &next, DEADLINE).await,
            Some(Ok(())),
            "the next unit is stored"
        );
        peer.set_time(START + WEEK + 120).await;
        let again = peer.peer.cut_readings(at).expect("the space's readings");
        assert!(again > first, "a sweep over the changed log reads again");
        for name in [F, U, V, X, NAMES_V, SNAPSHOT] {
            let id = history.id(name);
            assert!(peer.peer.keeps(at, id.as_bytes()), "{name} is kept");
        }
        peer.set_time(START + WEEK + 180).await;
        assert_eq!(
            peer.peer.cut_readings(at),
            Some(again),
            "and then reads nothing"
        );
        device.close().await;
        peer.shutdown().await;
    })
    .await;
}

/// peers.md, "Collection": a peer collects by a snapshot unit only where
/// each stub matches the event it stands for, cuts included (units.md,
/// 3.9). A stub of `u` that carries none of the cuts `u` declares does
/// not; the peer keeps the cover, and a member that was away places `u`
/// in full.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_collects_nothing_by_a_stub_whose_cuts_differ_from_its_units() {
    within(async {
        let scene = scene(Declares::ASpaceEvent, Stubs::OfUWithoutCuts);
        let (peer, device, _) = collected(&scene).await;
        let history = &scene.history;
        let space = history.space();
        let at = space.as_bytes();
        for name in [F, U, V, X, NAMES_V, SNAPSHOT] {
            let id = history.id(name);
            assert!(peer.peer.keeps(at, id.as_bytes()), "{name} is kept");
        }
        let log = catch_up(&peer, history).await;
        assert_eq!(log.pending_count(), 0, "nothing waits at the member");
        assert!(log.contains(history.id(U)), "the member places u");
        device.close().await;
        peer.shutdown().await;
    })
    .await;
}

/// peers.md, "Collection": a peer counts every space event but a genesis
/// as a checkpoint, so it reads a unit that declares one of its parents
/// that is a space event to hand that cut down, and collects by a stub of
/// that unit carrying it.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_reads_every_space_event_but_a_genesis_as_a_checkpoint() {
    within(async {
        let scene = scene(Declares::ASpaceEvent, Stubs::OfU);
        let (peer, device, _) = collected(&scene).await;
        let history = &scene.history;
        let space = history.space();
        let at = space.as_bytes();
        assert!(
            !peer.peer.keeps(at, history.id(U).as_bytes()),
            "u is collected"
        );
        for name in [V, X, NAMES_V, SNAPSHOT] {
            let id = history.id(name);
            assert!(peer.peer.holds(at, id.as_bytes()), "{name} is still served");
        }
        device.close().await;
        peer.shutdown().await;
    })
    .await;
}

/// What a member that presents its heads is served: the events outside the
/// past of those heads. A member that holds `u` only as the stub a
/// snapshot unit carries, and every event after it, is not served `u`
/// though the peer keeps it, and holds it once it asks for it by ID.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_holding_a_stub_is_served_its_unit_once_it_asks() {
    within(async {
        let scene = scene(Declares::Nothing, Stubs::OfU);
        let (peer, device, _) = collected(&scene).await;
        let history = &scene.history;
        let space = history.space();
        let u = history.id(U);
        assert!(peer.peer.keeps(space.as_bytes(), u.as_bytes()), "u is kept");
        let mut all = scene.events.clone();
        all.push(scene.snapshot.clone());
        let full = log_of(&all);
        let mut log = Log::new(frasil_events::decode(&scene.events[0]).unwrap()).unwrap();
        log.add_stub(stub(&full, history, U).event_stub());
        for signed in &all[1..] {
            let event = frasil_events::decode(signed).unwrap();
            if event.id() != u {
                let _ = log.place(event);
            }
        }
        assert_eq!(log.pending_count(), 0, "the member places everything else");
        let mut member = connect(&peer, Binding::WebSocket, Purpose::SpaceTraffic).await;
        member
            .present(space, Credential::Read, &history.read_seed(CURRENT))
            .await
            .expect("a live read credential");
        let served = |messages: Vec<UnitMessage>| -> BTreeSet<EventId> {
            messages
                .into_iter()
                .filter_map(|m| match m {
                    UnitMessage::Events { events } => Some(events),
                    _ => None,
                })
                .flatten()
                .filter_map(|signed| frasil_events::decode(&signed).ok())
                .map(|event| event.id())
                .collect()
        };
        let on_heads = served(
            member
                .exchange(
                    space,
                    UnitMessage::Heads {
                        heads: log.heads(),
                        vector: None,
                        streams: Vec::new(),
                    },
                )
                .await,
        );
        assert!(
            !on_heads.contains(&u),
            "u is not served on the member's heads"
        );
        let asked = served(
            member
                .exchange(
                    space,
                    UnitMessage::Want {
                        ids: vec![u],
                        ranges: Vec::new(),
                        kinds: Vec::new(),
                        streams: Vec::new(),
                    },
                )
                .await,
        );
        assert!(asked.contains(&u), "u is served once asked for");
        member.close().await;
        device.close().await;
        peer.shutdown().await;
    })
    .await;
}
