//! units.md, 3.13 "Detected loss": the state the other side's `Heads` show
//! lacks what it had acknowledged when they arrived, and nothing it
//! acknowledges after them, which is of a later state. Judged by the
//! vector until the device holds every head, as a newcomer whose base
//! holds the other side's heads as stubs does for as long as they stay its
//! heads.
#![cfg(feature = "adapter-loro")]

use frasil::advanced::outbox::LossClass;
use frasil::advanced::sync::SyncSession;
use frasil::advanced::{Acknowledger, AdapterRegistry, Engine, ManualClock, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::messages::{Message, SyncMessage};
use frasil_units::stream::Opening;
use std::sync::Arc;

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_000, Some(1_800_000_000)))
}

async fn on(clock: &Arc<ManualClock>, key: u8) -> Engine {
    Engine::create(
        Platform::memory().with_clock(clock.clone()),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device")
    .0
}

async fn text(device: &Engine, space: &EventId, doc: &Opening) -> String {
    device
        .document(space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_default()
}

async fn append(device: &Engine, space: EventId, doc: &Opening, line: &str) {
    device
        .edit_document(space, doc, |d| {
            let at = d.get_text("body").len_unicode();
            d.get_text("body").insert(at, line).unwrap();
        })
        .await
        .unwrap();
}

async fn prepend(device: &Engine, space: EventId, doc: &Opening, line: &str) {
    device
        .edit_document(space, doc, |d| {
            d.get_text("body").insert(0, line).unwrap();
        })
        .await
        .unwrap();
}

/// Carries sync messages between two members until neither sends more;
/// whether they settled within the bound.
async fn pump(a: &Engine, b: &Engine, space: EventId) -> bool {
    let mut a_session = SyncSession::new(space);
    let mut b_session = SyncSession::new(space);
    let mut to_b = a.sync_start(&mut a_session).await.unwrap();
    let mut to_a = b.sync_start(&mut b_session).await.unwrap();
    for _ in 0..256 {
        if to_a.is_empty() && to_b.is_empty() {
            return true;
        }
        for message in std::mem::take(&mut to_b) {
            to_a.extend(
                b.sync_receive(
                    &mut b_session,
                    Acknowledger::Member(a.device_id().0),
                    message,
                )
                .await
                .unwrap(),
            );
        }
        for message in std::mem::take(&mut to_a) {
            to_b.extend(
                a.sync_receive(
                    &mut a_session,
                    Acknowledger::Member(b.device_id().0),
                    message,
                )
                .await
                .unwrap(),
            );
        }
    }
    false
}

/// Alice's space with a document holding "base\n" and then "alice\n",
/// Bob an administrator with history who admits Carol from now on and
/// sends her snapshot once he holds Alice's line, and Carol, who took it
/// and synced with Bob. Bob's heads are the base Carol holds as stubs.
async fn admitted(clock: &Arc<ManualClock>, carol: &Engine) -> (Engine, Engine, EventId, Opening) {
    let alice = on(clock, 1).await;
    let bob = on(clock, 2).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    prepend(&alice, space, &doc, "base\n").await;
    alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            0,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    let admitting = bob
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    append(&alice, space, &doc, "alice\n").await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let snapshot = bob.newcomer_snapshot(&space, admitting).await.unwrap();
    carol
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    assert!(pump(carol, &bob, space).await);
    (alice, bob, space, doc)
}

/// Carol writes and syncs with Bob again: Bob acknowledges her units,
/// which his `Heads` could not show, and she counts none of them lost.
async fn writes_and_settles(carol: &Engine, bob: &Engine, space: EventId, doc: &Opening) {
    let mut losses = carol.losses();
    prepend(carol, space, doc, "carol\n").await;
    assert!(!carol.outbox(&space).await.is_empty());
    assert!(pump(carol, bob, space).await, "the sessions settle");
    assert!(carol.outbox(&space).await.is_empty(), "durable at Bob");
    assert!(losses.try_recv().is_err(), "no loss");
    assert!(
        carol
            .lost_by(&Acknowledger::Member(bob.device_id().0))
            .is_empty()
    );
    assert_eq!(text(bob, &space, doc).await, "carol\nbase\nalice\n");
}

/// A newcomer reopened from its store, which writes and then syncs with
/// the member that sent its snapshot, settles: it does not send its own
/// events again at each acknowledgement.
#[tokio::test]
async fn a_reopened_newcomer_s_sync_settles() {
    let clock = clock();
    let platform = Platform::memory().with_clock(clock.clone());
    let registry = AdapterRegistry::with_builtins();
    let (carol, sealed) = Engine::create(platform.clone(), &[9; 32], registry.clone())
        .await
        .unwrap();
    let (_alice, bob, space, doc) = admitted(&clock, &carol).await;
    carol.keep_reading().await.unwrap();
    drop(carol);
    let carol = Engine::open(platform, &sealed, &[9; 32], registry)
        .await
        .unwrap();
    writes_and_settles(&carol, &bob, space, &doc).await;
}

/// The same without a restart: a newcomer's first write after its first
/// sync.
#[tokio::test]
async fn a_newcomer_s_sync_settles_after_it_writes() {
    let clock = clock();
    let carol = on(&clock, 9).await;
    let (_alice, bob, space, doc) = admitted(&clock, &carol).await;
    writes_and_settles(&carol, &bob, space, &doc).await;
}

fn heads(space: EventId, heads: Vec<EventId>) -> SyncMessage {
    SyncMessage {
        space,
        message: Message::Heads {
            heads,
            // A vector that names no author: it lacks every event.
            vector: Some(Vec::new()),
            streams: Vec::new(),
        },
    }
}

fn ack(space: EventId, heads: Vec<EventId>) -> SyncMessage {
    SyncMessage {
        space,
        message: Message::Ack { heads },
    }
}

fn offers(out: &[SyncMessage]) -> bool {
    out.iter()
        .any(|m| matches!(&m.message, Message::Events { events } if !events.is_empty()))
}

/// A peer whose `Heads` name a head the device lacks, and so are judged by
/// their vector, and which then acknowledges the device's unit: the
/// acknowledgement is of a later state than the `Heads`, so nothing is
/// lost, and the unit is durable and not offered again.
#[tokio::test]
async fn an_acknowledgement_after_a_peer_s_heads_is_no_loss() {
    let alice = on(&clock(), 1).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "kept").await;
    let peer = Acknowledger::Peer([9; 32]);
    let mut session = SyncSession::new(space);
    let mut losses = alice.losses();
    alice
        .sync_receive(&mut session, peer, heads(space, vec![EventId([7; 32])]))
        .await
        .unwrap();
    let mine = alice.read(&space, |r| r.heads()).await.unwrap();
    let out = alice
        .sync_receive(&mut session, peer, ack(space, mine))
        .await
        .unwrap();
    assert!(alice.outbox(&space).await.is_empty(), "durable at the peer");
    assert!(!offers(&out), "not offered again");
    assert!(losses.try_recv().is_err(), "no loss");
    assert!(alice.lost_by(&peer).is_empty());
}

/// A peer that acknowledged the device's unit and then sends `Heads`
/// judged by a vector that lacks it rolled back (units.md, 3.13 "A restored
/// peer"): the unit returns to the outbox and is offered again.
#[tokio::test]
async fn a_peer_s_heads_lacking_what_it_acknowledged_before_are_a_loss() {
    let alice = on(&clock(), 1).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "kept").await;
    let peer = Acknowledger::Peer([9; 32]);
    let mut session = SyncSession::new(space);
    let mut losses = alice.losses();
    let mine = alice.read(&space, |r| r.heads()).await.unwrap();
    alice
        .sync_receive(&mut session, peer, ack(space, mine.clone()))
        .await
        .unwrap();
    assert!(alice.outbox(&space).await.is_empty(), "durable at the peer");
    let out = alice
        .sync_receive(&mut session, peer, heads(space, vec![EventId([7; 32])]))
        .await
        .unwrap();
    assert!(!alice.outbox(&space).await.is_empty(), "not durable again");
    assert!(offers(&out), "offered again");
    let loss = losses.try_recv().unwrap();
    assert_eq!(loss.class, LossClass::RolledBack);
    assert!(mine.iter().all(|head| loss.events.contains(head)));
}

/// A peer sends `Heads` judged by their vector, acknowledges the device's
/// unit, and then, on the same session or a new one, sends `Heads` that
/// lack it. The acknowledgement came before those `Heads`, which are
/// judged against it: the unit is `RolledBack`, returns to the outbox and
/// is offered again.
async fn acknowledged_then_lacked(new_session: bool) {
    let alice = on(&clock(), 1).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "kept").await;
    let peer = Acknowledger::Peer([9; 32]);
    let mut session = SyncSession::new(space);
    let mut losses = alice.losses();
    alice
        .sync_receive(&mut session, peer, heads(space, vec![EventId([7; 32])]))
        .await
        .unwrap();
    let mine = alice.read(&space, |r| r.heads()).await.unwrap();
    alice
        .sync_receive(&mut session, peer, ack(space, mine.clone()))
        .await
        .unwrap();
    assert!(alice.outbox(&space).await.is_empty(), "durable at the peer");
    assert!(losses.try_recv().is_err(), "no loss before the later Heads");
    if new_session {
        session = SyncSession::new(space);
    }
    let out = alice
        .sync_receive(&mut session, peer, heads(space, vec![EventId([8; 32])]))
        .await
        .unwrap();
    assert!(!alice.outbox(&space).await.is_empty(), "not durable again");
    assert!(offers(&out), "offered again");
    let loss = losses.try_recv().unwrap();
    assert_eq!(loss.class, LossClass::RolledBack);
    assert!(mine.iter().all(|head| loss.events.contains(head)));
}

#[tokio::test]
async fn later_heads_lacking_what_a_peer_acknowledged_after_its_heads_are_a_loss() {
    acknowledged_then_lacked(false).await;
}

#[tokio::test]
async fn heads_on_a_new_session_lacking_what_a_peer_acknowledged_are_a_loss() {
    acknowledged_then_lacked(true).await;
}
