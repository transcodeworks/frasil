//! A newcomer admitted through the welcome flow with a peer on loopback,
//! after a checkpoint that left a removal late (roster.md, 3.9 Space events
//! a replica cannot open, "Body keys of states no delivery reaches";
//! admission.md, 3.12 Top-ups): the late removal is sealed under the state
//! it made, which no delivery reaches, so a member that opened it publishes
//! its body key in the background, and the newcomer, "with history" or
//! "from now on", takes the checkpoint into effect, holds the member list
//! the others hold, and writes. Every wait has a deadline, and nothing
//! leaves the host.

use frasil::{CheckpointPolicy, Device, HistoryMode, Level, Options, Space, SpaceId, Storage};
use frasil_conformance::spawn_loopback;
use frasil_events::EventId;
use frasil_relay::testing::TestPeer;
use frasil_space::{MemberRef, Via};
use std::future::Future;
use std::time::Duration;

/// The longest one wait polls its condition.
const DEADLINE: Duration = Duration::from_secs(90);

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("within the deadline: {what}"))
}

/// Waits until `check` holds, polling.
async fn until<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    within(what, async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
}

/// A device in memory whose checkpoint policy is manual and keeps
/// everything.
async fn device(key: u8) -> Device {
    let device = Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
        .await
        .expect("a device");
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

/// Everything `from` holds of the space, to `to`, directly.
async fn carry(from: &Device, to: &Device, space: EventId) {
    to.engine().follow(space).await;
    to.engine()
        .ingest(space, from.engine().events(&space).await)
        .await
        .unwrap();
    for locator in to.engine().missing_objects(&space).await {
        if let Some(object) = from.engine().stored_object(&space, &locator).await {
            to.engine()
                .receive_object(space, &locator, &object)
                .await
                .unwrap();
        }
    }
}

async fn class_of(device: &Device, space: EventId, event: EventId) -> Option<&'static str> {
    device
        .engine()
        .read(&space, |replica| replica.status(&event).copied())
        .await
        .ok()
        .flatten()
        .and_then(|status| status.class())
        .map(|class| frasil_base::errors::Class::name(class))
}

async fn level_of(at: &Device, space: EventId, who: &Device) -> Option<Level> {
    let id = who.engine().device_id();
    at.engine()
        .read(&space, |replica| replica.level_of(&id))
        .await
        .ok()
        .flatten()
}

async fn in_effect(device: &Device, space: EventId) -> bool {
    device
        .engine()
        .checkpoint_status(&space)
        .await
        .is_ok_and(|status| status.in_effect.is_some())
}

/// Alice (0), administrators 1 and 2, Bob (3) and Dora (4) at `write`.
/// Administrator 1 removes Bob, 2 adds him back, and 1, who took the
/// return, removes him again; Alice, who saw neither of the last two,
/// proposes a checkpoint, which the administrators vote into effect. All
/// of it happens between the devices directly; then every one connects to
/// the peer. Returns the peer, the devices, Alice's space, its note, and
/// the late second removal.
async fn late_removal() -> (TestPeer, Vec<Device>, Space, frasil::StreamId, EventId) {
    let peer = spawn_loopback().await.unwrap();
    let mut d = Vec::new();
    for key in 0..5u8 {
        d.push(device(40 + key).await);
    }
    let space = d[0].create_space().await.unwrap();
    let id = EventId(*space.id().as_bytes());
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "start"))
        .await
        .unwrap();
    for (i, other) in d.iter().enumerate().skip(1) {
        let keys = other.engine().public_keys().clone();
        if i <= 2 {
            d[0].engine()
                .grant_administrator(id, keys, 10, HistoryMode::WithHistory, Via::Code)
                .await
                .unwrap();
        } else {
            d[0].engine()
                .grant_device(id, keys, Level::Write, HistoryMode::WithHistory, Via::Code)
                .await
                .unwrap();
        }
    }
    for to in 1..5 {
        carry(&d[0], &d[to], id).await;
    }
    let bob = MemberRef::device(d[3].engine().device_id());
    d[1].engine().remove(id, bob).await.unwrap();
    for to in [0, 2, 4] {
        carry(&d[1], &d[to], id).await;
    }
    d[2].engine()
        .grant_device(
            id,
            d[3].engine().public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carry(&d[2], &d[1], id).await;
    let late = d[1].engine().remove(id, bob).await.unwrap();
    d[0].engine().propose_checkpoint(id).await.unwrap();
    for _ in 0..3 {
        for a in 0..3 {
            for b in 0..3 {
                if a != b {
                    carry(&d[a], &d[b], id).await;
                }
            }
            let _ = d[a].engine().acknowledge_checkpoint(id).await;
        }
    }
    for device in &d {
        device.connect(&peer.origin).await.unwrap();
    }
    for i in [0, 1, 2, 4] {
        until("each member holds the checkpoint in effect", || async {
            in_effect(&d[i], id).await
        })
        .await;
    }
    until("the second removal is late at Alice", || async {
        class_of(&d[0], id, late).await == Some("Late")
    })
    .await;
    (peer, d, space, note.id(), late)
}

/// The newcomer joins through the peer by the welcome flow, admitted by
/// Alice with `history`; it takes the checkpoint into effect, the second
/// removal is late there, its member list is Alice's, and what it writes
/// reaches Alice.
async fn joins(history: HistoryMode) {
    let (peer, d, space, note, late) = late_removal().await;
    let id = EventId(*space.id().as_bytes());
    // Admitted from now on, the newcomer holds every unit before its grant
    // as a stub, which names no parents: a unit Alice took in between her
    // Response and her grant would stand between the grant and the
    // Response's heads. So it is admitted once no writer still owes the key.
    if history == HistoryMode::FromNowOn {
        for i in [0, 1, 2, 4] {
            until("no writer still owes the late key", || async {
                d[i].engine()
                    .read(&id, |replica| replica.uncounted().is_empty())
                    .await
                    .unwrap_or(false)
            })
            .await;
        }
    }
    let newcomer = device(60).await;
    let joining = within(
        "the newcomer reaches the peer",
        newcomer.join_via_peer(&peer.origin, "Newcomer", |_, _| async { true }),
    )
    .await
    .unwrap();
    within(
        "Alice admits the newcomer",
        space.admit_with(
            joining.text(),
            Level::Write,
            history,
            "Alice",
            |_, _| async { true },
        ),
    )
    .await
    .unwrap();
    let joined = within("the newcomer joins", joining.joined())
        .await
        .expect("the newcomer joins");
    until("the checkpoint takes effect at the newcomer", || async {
        in_effect(&newcomer, id).await
    })
    .await;
    until("the second removal is late at the newcomer", || async {
        class_of(&newcomer, id, late).await == Some("Late")
    })
    .await;
    for who in d.iter().chain([&newcomer]) {
        assert_eq!(
            level_of(&newcomer, id, who).await,
            level_of(&d[0], id, who).await,
            "the newcomer's member list is Alice's"
        );
    }
    assert_eq!(joined.level().await, Some(Level::Write));
    let space_id: SpaceId = joined.id();
    let document = within("the newcomer holds the note", async {
        loop {
            if let Ok(document) = joined.document(note).await {
                break document;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    document
        .edit(|doc| doc.get_text("body").insert(0, "newcomer, "))
        .await
        .expect("the newcomer writes");
    let alices = d[0].space(space_id).await.unwrap();
    until("what the newcomer wrote reaches Alice", || async {
        match alices.document(note).await {
            Ok(note) => note
                .text("body")
                .await
                .is_ok_and(|text| text.starts_with("newcomer, ")),
            Err(_) => false,
        }
    })
    .await;
    for device in d.iter().chain([&newcomer]) {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_with_history_takes_the_checkpoint_into_effect() {
    joins(HistoryMode::WithHistory).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_from_now_on_takes_the_checkpoint_into_effect() {
    joins(HistoryMode::FromNowOn).await;
}
