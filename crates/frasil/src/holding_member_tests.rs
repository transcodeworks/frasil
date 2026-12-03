//! A welcome handed over a member connection whose space the device holds
//! for its application (admission.md, 3.10 Welcomes, "A welcome held for
//! the application"), with the order in which the connection hears of the
//! check fixed by [`crate::member::hooks`]: no `Ack` goes for the space,
//! from the moment its check settled; its attach takes what the other side
//! offered before it ends, so that the space reads offline once accepted;
//! and the device dials no member for it after a restart.

use crate::WelcomePolicy;
use crate::advanced::node::Node;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::member::hooks;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_transport::ticket::TicketKind;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(30);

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

async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let waited = tokio::time::timeout(DEADLINE, async {
        while !done().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "not within the deadline: {what}");
}

/// Alice and Bob, whose policy holds, share a space `known`; Alice makes
/// a space with a note, `text`, and admits Bob to it through `known`, so
/// that its welcome waits for their member connection. The space, and
/// the stream of the note.
async fn shared(alice: &Engine, bob: &Engine, text: &str) -> (EventId, EventId, Note) {
    bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
    let known = alice.create_space().await.unwrap();
    alice
        .grant_device(
            known,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.follow(known).await;
    bob.ingest(known, alice.events(&known).await).await.unwrap();
    let space = alice.create_space().await.unwrap();
    let note = Note::write(alice, space, text).await;
    alice
        .admit_member(space, known, bob.device_id(), Level::Read, None)
        .await
        .unwrap();
    (known, space, note)
}

/// A note in a document of its own, and the event that wrote it.
struct Note {
    stream: frasil_units::stream::StreamId,
    event: EventId,
}

impl Note {
    async fn write(device: &Engine, space: EventId, text: &str) -> Self {
        let opening = device.new_document().unwrap();
        let event = device
            .edit_document(space, &opening, |doc| {
                doc.get_text("body").insert(0, text).unwrap();
            })
            .await
            .unwrap();
        Self {
            stream: opening.stream(),
            event,
        }
    }

    /// The note's text as `device` reads it, if it does.
    async fn read(&self, device: &Engine, space: EventId) -> Option<String> {
        let doc = device.document(&space, &self.stream).await.ok()?;
        Some(doc.get_text("body").to_string())
    }
}

/// Between the settling of Bob's check, which holds the space, and his
/// connection hearing of it, a write of Alice's reaches him by another
/// route: he places it, and sends no `Ack` of the space, then or after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_ack_goes_for_a_space_held_before_its_attach_ends() {
    let (alice, bob) = (engine(61).await, engine(62).await);
    let (known, space, _) = shared(&alice, &bob, "held").await;
    hooks::add(&hooks::PAUSE_AFTER_SETTLE, bob.device_id());
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    alice_node
        .dial(&bob_node.ticket(TicketKind::Member), vec![known])
        .await
        .unwrap();
    until("the space held", async || bob.is_held(&space).await).await;
    let later = Note::write(&alice, space, "later").await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    assert!(
        bob.read(&space, |replica| replica.holds(later.event))
            .await
            .unwrap()
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sent = (bob.device_id(), space);
    assert!(!hooks::has(&hooks::ACKS_SENT, &sent), "no Ack while told");
    hooks::PAUSE_AFTER_SETTLE
        .lock()
        .unwrap()
        .remove(&bob.device_id());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!hooks::has(&hooks::ACKS_SENT, &sent), "no Ack after");
    assert!(bob.is_held(&space).await);
}

/// What Alice wrote after admitting Bob arrives only once his check
/// settled: his attach takes it before it ends, with no `Ack`, so that
/// with Alice gone and no peer, Bob accepts the space and reads both
/// notes. His endpoint of Alice, kept for the space while it was checked,
/// is dialled by nothing once the space is held, though Alice shares no
/// other space with him.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_space_takes_what_its_attach_offered_and_reads_offline() {
    let (alice, bob) = (engine(63).await, engine(64).await);
    let (known, space, first) = shared(&alice, &bob, "first").await;
    let after = Note::write(&alice, space, "after").await;
    hooks::add(&hooks::AFTER_SETTLE, (bob.device_id(), after.event));
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let bob_node = Node::loopback(bob.clone()).await.unwrap();
    bob_node
        .dial(&alice_node.ticket(TicketKind::Member), vec![known])
        .await
        .unwrap();
    until("the space held", async || bob.is_held(&space).await).await;
    until("the write after the admission taken", async || {
        bob.read(&space, |replica| replica.holds(after.event))
            .await
            .unwrap_or(false)
    })
    .await;
    assert!(!hooks::has(&hooks::ACKS_SENT, &(bob.device_id(), space)));
    assert!(
        bob.remembered_endpoints()
            .await
            .unwrap()
            .iter()
            .any(|(of, _)| *of == known)
    );
    bob.forget_space(&known).await.unwrap();
    assert!(
        bob.remembered_endpoints().await.unwrap().is_empty(),
        "nothing to dial for the held space"
    );

    drop((alice_node, bob_node));
    drop(alice);
    bob.accept_held(&space).await.unwrap();
    assert_eq!(first.read(&bob, space).await.as_deref(), Some("first"));
    assert_eq!(after.read(&bob, space).await.as_deref(), Some("after"));
}
