//! What an administration connection stores, and when it ends (peers.md,
//! "Administration connections"), against a peer this test stands in for:
//! a socket whose other end sends what the peer sends, in order, and
//! records every message the device sends.

use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::outbox::Acknowledger;
use crate::peer::socket::{Cancel, ServerSocket, administer_socket};
use crate::sync::SyncSession;
use frasil_events::EventId;
use frasil_peers::body::StorageBody;
use frasil_space::{HistoryMode, Via};
use frasil_store::BoxFuture;
use frasil_transport::codes::Service;
use frasil_transport::messages::{Awaiting, EventRefused, Granted, Scope, Sync};
use frasil_transport::peer::{Limits, PeerHello};
use frasil_transport::roster::Serving;
use frasil_units::messages::{Message, SyncMessage};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

const ORIGIN: &str = "https://peer.example";

/// The peer's end of one administration connection.
struct Scripted {
    sent: Mutex<Vec<Vec<u8>>>,
    from_peer: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    /// Keeps the peer's side open, silent once its script is read.
    _open: Option<mpsc::UnboundedSender<Vec<u8>>>,
}

impl Scripted {
    /// The peer's `Hello`, then `then`. When `stays` is false, the peer
    /// closes the connection once the device has read them.
    fn open(then: Vec<Vec<u8>>, stays: bool) -> Arc<Self> {
        let (to_device, from_peer) = mpsc::unbounded_channel();
        let _ = to_device.send(PeerHello::encode(
            &[9; 32],
            &[Service::Relay, Service::Store, Service::Mailbox],
            &Limits::PROTOCOL,
        ));
        for message in then {
            let _ = to_device.send(message);
        }
        Arc::new(Self {
            sent: Mutex::new(Vec::new()),
            from_peer: tokio::sync::Mutex::new(from_peer),
            _open: stays.then_some(to_device),
        })
    }

    /// Whether any message the device sent carries `bytes`.
    fn carried(&self, bytes: &[u8]) -> bool {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .any(|message| message.windows(bytes.len()).any(|at| at == bytes))
    }

    fn sent(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
}

impl ServerSocket for Scripted {
    fn send<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<(), String>> {
        self.sent.lock().unwrap().push(message.to_vec());
        Box::pin(async { Ok(()) })
    }

    fn receive(&self) -> BoxFuture<'_, Result<Vec<u8>, String>> {
        Box::pin(async {
            self.from_peer
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| "closed".to_owned())
        })
    }

    fn close(&self) {}

    fn request<'a>(
        &'a self,
        _method: &'a str,
        _url: &'a str,
        _authorization: &'a str,
        _body: Option<&'a [u8]>,
        _abort: &'a Cancel,
    ) -> BoxFuture<'a, Result<(u16, Vec<u8>), String>> {
        Box::pin(async { Err("no HTTP here".to_owned()) })
    }

    fn spawn(&self, task: BoxFuture<'static, ()>) {
        tokio::spawn(task);
    }

    fn sleep(&self, duration: Duration) -> BoxFuture<'static, ()> {
        Box::pin(tokio::time::sleep(duration))
    }
}

fn granted() -> Vec<u8> {
    Granted {
        request: 1,
        rights: Vec::new(),
        transfer_token: None,
    }
    .encode()
}

/// The peer's awaiting report, naming nothing.
fn awaiting_nothing(space: EventId) -> Vec<u8> {
    Awaiting {
        space: space.0,
        ids: Vec::new(),
    }
    .encode()
}

/// A device that founded a space, with a checkpoint of it proposed: its
/// skeleton cut waits for a peer.
async fn proposed() -> (Engine, EventId) {
    let (device, _) = Engine::create(
        Platform::memory(),
        &[83; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    let space = device.create_space().await.unwrap();
    device.propose_checkpoint(space).await.unwrap();
    (device, space)
}

/// The device's own skeleton cut of `space` that no peer acknowledged:
/// its signed bytes, and the record object it names.
async fn pending_cut(device: &Engine, space: EventId) -> (Vec<u8>, frasil_adapter::Locator) {
    let (_, _, pending) = device
        .administration(&space, |_| Vec::new())
        .await
        .expect("the founder's pseudonym presents");
    pending
        .into_iter()
        .find_map(|signed| {
            let event = frasil_events::decode(&signed).ok()?;
            let body = StorageBody::read(event.unverified_body()).ok()?;
            let record = body.cut()?.record;
            Some((signed, record))
        })
        .expect("a pending cut")
}

/// A skeleton cut goes on an administration connection only once the
/// device has seen that peer take the cut's record object (roster.md,
/// "The record object"): a cut signed after the device uploaded the
/// records of its cuts, before the connection sends, waits for a later
/// connection rather than reaching the peer without its record.
#[tokio::test]
async fn a_cut_waits_until_the_peer_took_its_record() {
    let (device, space) = proposed().await;
    let (cut, record) = pending_cut(&device, space).await;
    let script = || vec![granted(), awaiting_nothing(space)];

    // The peer took no record: the connection stores nothing, and ends
    // once the pseudonym is granted, since the cut it holds back waits.
    let peer = Scripted::open(script(), false);
    let stored = tokio::time::timeout(
        Duration::from_secs(60),
        administer_socket(&device, ORIGIN, peer.clone(), space),
    )
    .await
    .expect("the connection ends");
    assert!(!stored.unwrap(), "nothing stored");
    assert!(peer.sent() >= 2, "the device's hello and present");
    assert!(!peer.carried(&cut), "the cut waits for its record");
    assert_eq!(
        device.pending_cut_records(&space).await,
        vec![record],
        "the cut still waits"
    );

    // Another peer's answer changes nothing at this one.
    device
        .record_at_peer(space, &[Acknowledger::Peer([7; 32])], &record)
        .await;
    let peer = Scripted::open(script(), false);
    let _ = tokio::time::timeout(
        Duration::from_secs(60),
        administer_socket(&device, ORIGIN, peer.clone(), space),
    )
    .await
    .expect("the connection ends");
    assert!(!peer.carried(&cut), "the record is at another peer");

    // Once this peer holds the record, the cut goes.
    let by = Acknowledger::Peer(frasil_transport::peer::server_channel(ORIGIN));
    device.record_at_peer(space, &[by], &record).await;
    let peer = Scripted::open(script(), false);
    let _ = tokio::time::timeout(
        Duration::from_secs(60),
        administer_socket(&device, ORIGIN, peer.clone(), space),
    )
    .await
    .expect("the connection ends");
    assert!(peer.carried(&cut), "the cut goes after its record");
}

/// A skeleton event signed while an administration connection is open
/// goes on the next connection, so this one ends once its pseudonym is
/// granted, though the peer sends nothing more on it: it does not run to
/// its deadline, holding back the device's next administration
/// connection meanwhile. Time is paused, so the deadline passes at once
/// when nothing else is left to run.
#[tokio::test(start_paused = true)]
async fn a_connection_ends_when_a_skeleton_event_is_signed_after_it_opened() {
    let (device, _) = Engine::create(
        Platform::memory(),
        &[84; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    let space = device.create_space().await.unwrap();
    // Granted, and then silent: no acknowledgement and no awaiting
    // report.
    let peer = Scripted::open(vec![granted()], true);
    let connection = tokio::spawn({
        let device = device.clone();
        let peer = peer.clone();
        async move { administer_socket(&device, ORIGIN, peer, space).await }
    });
    // The present follows the device's look at what is pending.
    tokio::time::timeout(Duration::from_secs(60), async {
        while peer.sent() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the device presents");
    device.propose_checkpoint(space).await.unwrap();
    // Well within the connection's deadline of 20 seconds.
    let ended = tokio::time::timeout(Duration::from_secs(10), connection).await;
    assert!(
        ended.is_ok(),
        "the connection ends without a message from the peer"
    );
}

/// A cut held back keeps its place among the device's skeleton events:
/// those before it go, and it waits with those after it, which may cite
/// it (roster.md, "The record object").
#[tokio::test]
async fn the_events_before_a_held_cut_go_and_those_after_it_wait() {
    let (device, _) = Engine::create(
        Platform::memory(),
        &[85; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    let space = device.create_space().await.unwrap();
    let mut others = Vec::new();
    for key in [86, 87] {
        let (other, _) = Engine::create(
            Platform::memory(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        others.push(other.public_keys().clone());
    }
    let mut others = others.into_iter();
    device
        .grant_administrator(
            space,
            others.next().unwrap(),
            255,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    device.propose_checkpoint(space).await.unwrap();
    device
        .grant_administrator(
            space,
            others.next().unwrap(),
            255,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let (cut, record) = pending_cut(&device, space).await;
    let (_, _, pending) = device.administration(&space, |_| Vec::new()).await.unwrap();
    let at = pending.iter().position(|signed| *signed == cut).unwrap();
    let (before, after) = (&pending[..at], &pending[at + 1..]);
    assert!(
        !before.is_empty() && !after.is_empty(),
        "events on both sides"
    );

    let script = || vec![granted(), awaiting_nothing(space)];
    let peer = Scripted::open(script(), false);
    let sent = tokio::time::timeout(
        Duration::from_secs(60),
        administer_socket(&device, ORIGIN, peer.clone(), space),
    )
    .await
    .expect("the connection ends");
    // This peer acknowledges nothing: the events before the cut are sent,
    // and stay pending until a peer acknowledges them.
    assert!(
        sent.unwrap(),
        "the connection sent the events before the cut"
    );
    assert!(
        before.iter().all(|event| peer.carried(event)),
        "before: sent"
    );
    assert!(!peer.carried(&cut), "the cut waits for its record");
    assert!(
        after.iter().all(|event| !peer.carried(event)),
        "after: wait"
    );

    let by = Acknowledger::Peer(frasil_transport::peer::server_channel(ORIGIN));
    device.record_at_peer(space, &[by], &record).await;
    let peer = Scripted::open(script(), false);
    let _ = tokio::time::timeout(
        Duration::from_secs(60),
        administer_socket(&device, ORIGIN, peer.clone(), space),
    )
    .await
    .expect("the connection ends");
    assert!(peer.carried(&cut), "the cut goes after its record");
    assert!(after.iter().all(|event| peer.carried(event)), "after: sent");
}

/// An erasure of the device's own among its pending skeleton events lifts
/// the hold: a cut whose record object the peer has not taken goes, with
/// the erasure after it, so that a record the peer refuses does not keep
/// the erasure from it (peers.md, "Administration connections").
/// `a_cut_waits_until_the_peer_took_its_record` holds the same cut back
/// with no erasure pending.
#[tokio::test]
async fn an_erasure_takes_a_cut_without_its_record_along() {
    let (device, space) = proposed().await;
    let (cut, _) = pending_cut(&device, space).await;
    let erasure = device.request_erasure(space).await.unwrap();
    let (_, _, pending) = device.administration(&space, |_| Vec::new()).await.unwrap();
    let erasure = pending
        .into_iter()
        .find(|signed| frasil_events::decode(signed).is_ok_and(|event| event.id() == erasure))
        .expect("the erasure waits");

    // This peer acknowledges nothing and closes once its script is read:
    // the connection ends with it, after it sent what was pending.
    let peer = Scripted::open(vec![granted(), awaiting_nothing(space)], false);
    let _ = tokio::time::timeout(
        Duration::from_secs(60),
        administer_socket(&device, ORIGIN, peer.clone(), space),
    )
    .await
    .expect("the connection ends");
    assert!(peer.carried(&cut), "the cut goes with the erasure");
    assert!(peer.carried(&erasure), "the erasure goes");
}

/// A device that founded a space and granted two other devices
/// `administer`, one after the other: the skeleton events of the grants
/// wait for a peer, in the order signed.
async fn granted_others() -> (Engine, EventId, Vec<EventId>) {
    let (device, _) = Engine::create(
        Platform::memory(),
        &[88; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    let space = device.create_space().await.unwrap();
    for key in [89, 90] {
        let (other, _) = Engine::create(
            Platform::memory(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        device
            .grant_administrator(
                space,
                other.public_keys().clone(),
                255,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let waiting = crate::peer::pending_ids(&device, &space).await;
    assert!(waiting.len() >= 2, "the twins wait: {waiting:?}");
    (device, space, waiting)
}

/// The peer's refusal of `event` with `code`.
fn refused(space: EventId, event: EventId, code: &str) -> Vec<u8> {
    EventRefused {
        space: space.0,
        event: event.0,
        code: code.to_owned(),
    }
    .encode()
}

/// Runs one administration connection against `peer` on paused time, and
/// returns what it answered and how long it ran.
async fn timed(
    device: &Engine,
    space: EventId,
    peer: Arc<Scripted>,
) -> (crate::Result<bool>, Duration) {
    let started = tokio::time::Instant::now();
    let answer = tokio::time::timeout(
        Duration::from_secs(60),
        administer_socket(device, ORIGIN, peer, space),
    )
    .await
    .expect("the connection ends");
    (answer, started.elapsed())
}

/// A peer answers an event once on a connection: once it refused every
/// event the connection sent with a code that judges it, nothing more
/// comes for them there, and the connection ends at once rather than at
/// its deadline, which would hold back the device's next administration
/// connection meanwhile. The events still wait, for the next one. Time is
/// paused, so the deadline would pass at once when nothing else is left
/// to run.
#[tokio::test(start_paused = true)]
async fn a_connection_whose_events_the_peer_refused_ends_at_once() {
    let (device, space, waiting) = granted_others().await;
    let mut script = vec![granted()];
    script.extend(
        waiting
            .iter()
            .map(|event| refused(space, *event, "not_authorized")),
    );
    let peer = Scripted::open(script, true);
    let (stored, ran) = timed(&device, space, peer.clone()).await;
    assert!(stored.unwrap(), "the connection sent what waited");
    assert!(
        ran < crate::peer::ADMINISTRATION_DEADLINE / 4,
        "ended at once, not at its deadline: {ran:?}"
    );
    assert_eq!(
        crate::peer::pending_ids(&device, &space).await,
        waiting,
        "the refused events still wait"
    );
}

/// An event that names a refused event as a parent is held pending at the
/// peer, which answers nothing for it (peers.md, 3.2 Storing an event): a
/// refusal of the first event is enough to end the connection.
#[tokio::test(start_paused = true)]
async fn the_events_after_one_the_peer_refused_end_the_connection_with_it() {
    let (device, space, waiting) = granted_others().await;
    let (_, _, signed) = device.administration(&space, |_| Vec::new()).await.unwrap();
    let mut before = BTreeSet::from([waiting[0]]);
    for event in signed.iter().skip(1) {
        let event = frasil_events::decode(event).unwrap();
        assert!(
            event.parents().iter().any(|parent| before.contains(parent)),
            "each later event descends from the first"
        );
        before.insert(event.id());
    }
    let peer = Scripted::open(
        vec![granted(), refused(space, waiting[0], "not_authorized")],
        true,
    );
    let (_, ran) = timed(&device, space, peer).await;
    assert!(
        ran < crate::peer::ADMINISTRATION_DEADLINE / 4,
        "ended at once: {ran:?}"
    );
}

/// A second event at one author and `seq` is refused `conflict` and stored
/// all the same, as fork evidence (peers.md, 3.2 Storing an event): the
/// events that name it are stored and acknowledged, and their
/// acknowledgement covers it. The connection waits for that
/// acknowledgement, which follows the refusal, and does not end at the
/// refusal with every event still waiting.
#[tokio::test(start_paused = true)]
async fn the_events_after_one_the_peer_keeps_as_a_fork_are_still_awaited() {
    let (device, space, waiting) = granted_others().await;
    let acknowledged = Sync {
        scope: Scope::Space(space.0),
        message: SyncMessage {
            space,
            message: Message::Ack {
                heads: vec![*waiting.last().unwrap()],
            },
        }
        .encode(),
    }
    .encode();
    let peer = Scripted::open(
        vec![
            granted(),
            refused(space, waiting[0], "conflict"),
            acknowledged,
            awaiting_nothing(space),
        ],
        true,
    );
    let (stored, ran) = timed(&device, space, peer).await;
    assert!(stored.unwrap());
    assert_eq!(
        crate::peer::pending_ids(&device, &space).await,
        Vec::new(),
        "the acknowledgement after the refusal was read"
    );
    assert!(
        ran < crate::peer::ADMINISTRATION_DEADLINE / 4,
        "ended at the awaiting report: {ran:?}"
    );
}

/// A device granted `administer` that enrolled its pseudonym while the
/// founder checkpointed, then took the checkpoint and voted: its
/// enrolment is late, and it enrolled its slot again (peers.md, "Skeleton
/// cuts", "A late enrolment"). It holds two pseudonyms, each with events
/// that wait for a peer. With the signed events of the first and of the
/// second.
async fn enrolled_again() -> (Engine, EventId, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut devices = Vec::new();
    for key in [91, 92, 93] {
        let (device, _) = Engine::create(
            Platform::memory(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        devices.push(device);
    }
    let [founder, device, other] = &devices[..] else {
        unreachable!()
    };
    let space = founder.create_space().await.unwrap();
    founder
        .grant_administrator(
            space,
            device.public_keys().clone(),
            255,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    device.follow(space).await;
    device
        .ingest(space, founder.events(&space).await)
        .await
        .unwrap();
    device
        .grant_device(
            space,
            other.public_keys().clone(),
            frasil_space::Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    founder.propose_checkpoint(space).await.unwrap();
    device
        .ingest(space, founder.events(&space).await)
        .await
        .unwrap();
    for locator in device.missing_objects(&space).await {
        if let Some(stored) = founder.stored_object(&space, &locator).await {
            device
                .receive_object(space, &locator, &stored)
                .await
                .unwrap();
        }
    }
    device.acknowledge_checkpoint(space).await.unwrap();
    let (first, _, firsts) = device
        .administration(&space, |_| Vec::new())
        .await
        .expect("the first pseudonym presents");
    assert!(!device.is_newest_pseudonym(&space, &first).await);
    assert!(!firsts.is_empty(), "the first pseudonym's events wait");
    let waiting = crate::peer::pending_ids(device, &space).await;
    let seconds: Vec<Vec<u8>> = device
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| !firsts.contains(signed))
        .filter(|signed| {
            frasil_events::decode(signed).is_ok_and(|event| waiting.contains(&event.id()))
        })
        .collect();
    assert!(!seconds.is_empty(), "the second pseudonym's events wait");
    (device.clone(), space, firsts, seconds)
}

/// The IDs of signed events.
fn ids(events: &[Vec<u8>]) -> Vec<EventId> {
    events
        .iter()
        .map(|signed| frasil_events::decode(signed).unwrap().id())
        .collect()
}

/// A connection stores only the skeleton events of the pseudonym it
/// presents (peers.md, "Administration connections"): a device that
/// enrolled again presents its first pseudonym while what that one signed
/// waits, sends nothing of the second there, and ends once the peer
/// acknowledged what it sent, since a former pseudonym answers no report.
/// The next connection presents the second.
#[tokio::test(start_paused = true)]
async fn each_pseudonym_with_events_that_wait_has_a_connection_of_its_own() {
    let (device, space, firsts, seconds) = enrolled_again().await;
    let acknowledged = Sync {
        scope: Scope::Space(space.0),
        message: SyncMessage {
            space,
            message: Message::Ack {
                heads: ids(&firsts),
            },
        }
        .encode(),
    }
    .encode();
    let peer = Scripted::open(vec![granted(), acknowledged], true);
    let (stored, ran) = timed(&device, space, peer.clone()).await;
    assert!(stored.unwrap());
    assert!(
        ran < crate::peer::ADMINISTRATION_DEADLINE / 4,
        "ended at the acknowledgement: {ran:?}"
    );
    assert!(firsts.iter().all(|signed| peer.carried(signed)));
    assert!(!seconds.iter().any(|signed| peer.carried(signed)));
    assert_eq!(
        crate::peer::pending_ids(&device, &space).await,
        ids(&seconds),
        "the second pseudonym's events wait for the next connection"
    );
    let (second, _, pending) = device.administration(&space, |_| Vec::new()).await.unwrap();
    assert!(device.is_newest_pseudonym(&space, &second).await);
    assert_eq!(pending, seconds);
}

/// A pseudonym whose events a peer does not take keeps none of the
/// device's others from its turn: after a connection that left the
/// device's skeleton events as they were, the next presents the pseudonym
/// after it, and the one after that the first again.
#[tokio::test(start_paused = true)]
async fn a_connection_that_changed_nothing_passes_the_turn_on() {
    let (device, space, firsts, seconds) = enrolled_again().await;
    let waiting = crate::peer::pending_ids(&device, &space).await;
    for (turn, (mine, others)) in [
        (&firsts, &seconds),
        (&seconds, &firsts),
        (&firsts, &seconds),
    ]
    .into_iter()
    .enumerate()
    {
        let mut script = vec![granted()];
        script.extend(
            ids(mine)
                .into_iter()
                .map(|event| refused(space, event, "not_authorized")),
        );
        let peer = Scripted::open(script, true);
        let (stored, _) = timed(&device, space, peer.clone()).await;
        assert!(stored.unwrap());
        assert!(
            mine.iter().all(|signed| peer.carried(signed)),
            "connection {turn} sent its pseudonym's events"
        );
        assert!(
            !others.iter().any(|signed| peer.carried(signed)),
            "connection {turn} sent no other pseudonym's events"
        );
        assert_eq!(crate::peer::pending_ids(&device, &space).await, waiting);
    }
}

/// `busy` and `rate_limited` judge nothing (peers.md, "An event refused
/// for now"): a connection whose events were refused so still runs to its
/// deadline, as one the peer answered nothing on.
#[tokio::test(start_paused = true)]
async fn a_connection_whose_events_were_refused_for_now_runs_to_its_deadline() {
    let (device, space, waiting) = granted_others().await;
    for code in ["busy", "rate_limited"] {
        let mut script = vec![granted()];
        script.extend(waiting.iter().map(|event| refused(space, *event, code)));
        let peer = Scripted::open(script, true);
        let (stored, ran) = timed(&device, space, peer).await;
        assert!(stored.unwrap());
        assert!(
            ran >= crate::peer::ADMINISTRATION_DEADLINE,
            "{code}: ran {ran:?}"
        );
    }
}

/// A device stores no skeleton event of its own on a space's connection
/// (peers.md, "Administration connections"), one it signed after the
/// connection opened and before the connection heard of it included:
/// neither when it offers what waits, nor in answer to the peer's heads,
/// nor when the peer asks for it by ID.
#[tokio::test]
async fn a_cut_signed_a_moment_ago_stays_off_the_spaces_connection() {
    let (device, _) = Engine::create(
        Platform::memory(),
        &[84; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    let space = device.create_space().await.unwrap();
    // One connection to the peer for each way events are chosen, all open
    // before the cut is signed.
    let open = || {
        let mut session = SyncSession::new(space);
        session.set_acknowledges(false);
        session.set_serving(Serving::Everything);
        session.withhold(BTreeSet::new());
        session
    };
    let mut session = open();

    device.propose_checkpoint(space).await.unwrap();
    let (cut, _) = pending_cut(&device, space).await;
    let cut = frasil_events::decode(&cut).unwrap();
    let outbox = device.outbox(&space).await;
    assert!(outbox.contains(&cut.id()), "the cut waits with the rest");

    let sent = device.sync_offer(&mut session, &outbox).await.unwrap();
    assert!(!carried(&sent).contains(&cut.id()), "not among what waits");
    assert!(carried(&sent).contains(&space), "the genesis goes");

    let asked = [
        Message::Heads {
            heads: vec![space],
            vector: None,
            streams: Vec::new(),
        },
        Message::Want {
            ids: vec![cut.id()],
            ranges: Vec::new(),
            kinds: Vec::new(),
            streams: Vec::new(),
        },
    ];
    for message in asked {
        let answer = device
            .sync_receive(
                &mut open(),
                Acknowledger::Peer([7; 32]),
                SyncMessage {
                    space,
                    message: message.clone(),
                },
            )
            .await
            .unwrap();
        assert!(
            !carried(&answer).contains(&cut.id()),
            "not in answer to {message:?}"
        );
    }
}

/// The events these messages carry.
fn carried(messages: &[SyncMessage]) -> BTreeSet<EventId> {
    messages
        .iter()
        .filter_map(|message| match &message.message {
            Message::Events { events } => Some(events),
            _ => None,
        })
        .flatten()
        .map(|signed| frasil_events::decode(signed).expect("an event").id())
        .collect()
}
