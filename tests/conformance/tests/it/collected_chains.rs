//! A peer keeps what a unit it keeps names (peers.md, "Collection"): V
//! writes `u1` of `notes`, P writes `u2` of `notes` on it, then a unit of
//! another stream on `u2`, and a snapshot unit of `notes` whose cover holds
//! `u1` and `u2`. The peer keeps `u2`, which an event outside the cover
//! names, and in turn `u1`, which `u2` names, unless a stored snapshot unit
//! holds a stub for it. A kept unit counts in usage. A member that was away
//! catches up from the peer alone and places every event it is served.
//! The peer keeps no parent of a unit it keeps for a space event and a
//! stored snapshot unit holds a stub for.

use crate::common;

use common::*;
use frasil_conformance::client::{Credential, PeerClient};
use frasil_conformance::history::{self, History, object, stream};
use frasil_events::{EventId, Log};
use frasil_relay::Settings;
use frasil_relay::testing::START;
use frasil_transport::peer::Purpose;
use frasil_units::body::{Compacts, Cover, Stub};
use frasil_units::messages::Message as UnitMessage;
use std::collections::BTreeSet;

const WEEK: u64 = 7 * 86_400;

const U1: &str = "V's unit of notes";
const U2: &str = "P's unit of notes on it";
const X: &str = "P's unit of another stream on it";
const SNAPSHOT: &str = "P's snapshot unit of notes";
const BASE: &str = "P0 asks to keep V's rotation live";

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

struct Scene {
    history: History,
    /// Every event but the snapshot unit.
    events: Vec<Vec<u8>>,
    snapshot: Vec<u8>,
}

/// The scene. The snapshot unit carries a stub of `u1` when `stub_u1`
/// holds, and no stub otherwise.
fn scene(stub_u1: bool) -> Scene {
    let mut history = History::credentials();
    let mut events = credentials_events(&history);
    let notes = stream("notes of a kept chain");
    events.push(history.unit("V", U1, notes, Vec::new(), None, &[BASE]));
    events.push(history.unit("P", U2, notes, Vec::new(), None, &[U1]));
    events.push(history.unit("P", X, stream("another"), Vec::new(), None, &[]));
    let log = log_of(&events);
    let stubs: Vec<Stub> = if stub_u1 {
        let stub = frasil_units::compaction::stub_of(&log, history.id(U1)).unwrap();
        vec![Stub {
            stream: None,
            ..stub
        }]
    } else {
        Vec::new()
    };
    let (_, locator) = object(history::object_id("kept chain"), 10, history.space());
    let compacts = Compacts {
        object: locator,
        covers: [("V", U1), ("P", U2)]
            .iter()
            .map(|(writer, unit)| Cover {
                writer: history.device_id(writer),
                unit: history.id(unit),
            })
            .collect(),
        stubs,
    };
    let snapshot = history.unit("P", SNAPSHOT, notes, vec![locator], Some(compacts), &[]);
    Scene {
        history,
        events,
        snapshot,
    }
}

/// Stores the scene at a new peer, then lets `erasure_timeout` pass so
/// that it collects the snapshot unit's cover. Returns the peer, the
/// storing connection, and the space's usage before the snapshot unit.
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
    for name in [U1, U2, X, SNAPSHOT] {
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

/// peers.md, "Collection": the peer keeps `u2`, which a unit outside the
/// cover names and no snapshot unit carries a stub of, and `u1`, which
/// `u2` names and no snapshot unit carries a stub of either. Both count in
/// usage, and a member that was away places every event.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_keeps_a_covered_unit_that_a_unit_it_keeps_names() {
    within(async {
        let scene = scene(false);
        let (peer, device, before) = collected(&scene).await;
        let history = &scene.history;
        let space = history.space();
        let at = space.as_bytes();
        for name in [U1, U2, X, SNAPSHOT] {
            let id = history.id(name);
            assert!(peer.peer.holds(at, id.as_bytes()), "{name} is still served");
        }
        assert_eq!(
            peer.peer.usage(at),
            Some(before + scene.snapshot.len() as u64),
            "the kept units count in usage"
        );
        let log = catch_up(&peer, history).await;
        assert_eq!(log.pending_count(), 0, "nothing waits at the member");
        for name in [U1, U2, X, SNAPSHOT] {
            assert!(log.contains(history.id(name)), "the member places {name}");
        }
        device.close().await;
        peer.shutdown().await;
    })
    .await;
}

/// peers.md, "Collection": a covered unit that a kept unit names, and that
/// a stored snapshot unit carries a stub of, is collected. The member
/// places `u2` against that stub.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_collects_a_named_unit_a_snapshot_unit_carries_a_stub_of() {
    within(async {
        let scene = scene(true);
        let (peer, device, before) = collected(&scene).await;
        let history = &scene.history;
        let space = history.space();
        let at = space.as_bytes();
        let u1 = history.id(U1);
        assert!(!peer.peer.keeps(at, u1.as_bytes()), "u1 is collected");
        for name in [U2, X, SNAPSHOT] {
            let id = history.id(name);
            assert!(peer.peer.holds(at, id.as_bytes()), "{name} is still served");
        }
        let u1_len = history.signed(U1).len() as u64;
        assert_eq!(
            peer.peer.usage(at),
            Some(before + scene.snapshot.len() as u64 - u1_len),
            "the kept unit counts in usage, the collected one does not"
        );
        let log = catch_up(&peer, history).await;
        assert_eq!(log.pending_count(), 0, "nothing waits at the member");
        for name in [U2, X, SNAPSHOT] {
            assert!(log.contains(history.id(name)), "the member places {name}");
        }
        device.close().await;
        peer.shutdown().await;
    })
    .await;
}

const U3: &str = "P's third unit of notes";
const NAMES_U3: &str = "P's space event after it";
/// A space event of the credentials history, whose visible part the new
/// space event takes.
const GRANT: &str = "P grants V write";

/// V writes `u1` of `notes`, P writes `u2` on it and `u3` after `u2`, then
/// a space event, whose parent is `u3`, and a snapshot unit whose cover
/// holds the three and whose one stub is of `u3`, the only unit of the
/// cover that an event outside it names.
fn scene_with_a_space_event() -> Scene {
    let mut history = History::credentials();
    let mut events = credentials_events(&history);
    let notes = stream("notes of a kept chain");
    events.push(history.unit("V", U1, notes, Vec::new(), None, &[BASE]));
    events.push(history.unit("P", U2, notes, Vec::new(), None, &[U1]));
    events.push(history.unit("P", U3, notes, Vec::new(), None, &[]));
    // The peer reads only a space event's visible part.
    let visible = frasil_events::decode(&history.signed(GRANT))
        .unwrap()
        .unverified_body()
        .to_vec();
    events.push(history.sign("P", NAMES_U3, frasil_events::kind::SPACE, visible, &[]));
    let log = log_of(&events);
    let stub = frasil_units::compaction::stub_of(&log, history.id(U3)).unwrap();
    let (_, locator) = object(
        history::object_id("kept for a space event"),
        10,
        history.space(),
    );
    let compacts = Compacts {
        object: locator,
        covers: [("V", U1), ("P", U3)]
            .iter()
            .map(|(writer, unit)| Cover {
                writer: history.device_id(writer),
                unit: history.id(unit),
            })
            .collect(),
        stubs: vec![Stub {
            stream: None,
            ..stub
        }],
    };
    let snapshot = history.unit("P", SNAPSHOT, notes, vec![locator], Some(compacts), &[]);
    Scene {
        history,
        events,
        snapshot,
    }
}

/// peers.md, "Collection": a unit of the cover that a space event names is
/// kept although a stored snapshot unit holds a stub for it, and the peer
/// keeps nothing for its parents: what names it is placed against the
/// stub. The peer collects `u1` and `u2`, and counts `u3` alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_keeps_no_parent_of_a_unit_it_keeps_beside_its_stub() {
    within(async {
        let scene = scene_with_a_space_event();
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
        peer.set_time(START + WEEK).await;
        present_current(&mut device, history).await;
        for name in [U1, U2] {
            let id = history.id(name);
            assert!(!peer.peer.keeps(at, id.as_bytes()), "{name} is collected");
        }
        for name in [U3, NAMES_U3, SNAPSHOT] {
            let id = history.id(name);
            assert!(peer.peer.holds(at, id.as_bytes()), "{name} is still served");
        }
        let collected: u64 = [U1, U2]
            .iter()
            .map(|name| history.signed(name).len() as u64)
            .sum();
        assert_eq!(
            peer.peer.usage(at),
            Some(before + scene.snapshot.len() as u64 - collected),
            "the unit kept for the space event counts, the collected ones do not"
        );
        device.close().await;
        peer.shutdown().await;
    })
    .await;
}
