//! A checkpoint whose past the replica collected from keeps its verdict
//! only when its `event` record kept a valid verdict this device reached
//! itself under keys it derived (units.md, 3.7 Collecting, "A checkpoint's
//! past"; at-rest.md, the `event` table). A record that keeps anything else,
//! a provisional verdict included, is a cache: the checkpoint is held
//! (`Pending`) and the replica asks for the units it collected, and judges
//! it once it holds them again.

use crate::advanced::{
    Acknowledger, AdapterRegistry, Clock, Engine, ManualClock, MemorySlot, MemoryStore, Platform,
};
use crate::checkpoints::CheckpointPolicy;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_store::tables::{EventState, FLAG_PROVISIONAL, Table};
use frasil_store::{DeviceBoundSlot, Store, TableValue};
use frasil_units::stream::Opening;
use std::collections::BTreeMap;
use std::sync::Arc;

const DAY: u64 = 86_400;

async fn device(key: u8, clock: &Arc<ManualClock>) -> (Engine, Platform, Vec<u8>) {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
    let platform = Platform::new(store, slot).with_clock(clock.clone() as Arc<dyn Clock>);
    let (engine, sealed) = Engine::create(
        platform.clone(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device");
    engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    (engine, platform, sealed.to_vec())
}

async fn write(device: &Engine, space: EventId, doc: &Opening, words: &str) {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), words).unwrap();
        })
        .await
        .expect("an edit");
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    device
        .document(&space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_default()
}

async fn objects(from: &Engine, to: &Engine, space: EventId) {
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &stored).await;
        }
    }
}

/// What `from` holds but the events `to` collected, then what `to` asks
/// for by ID, as a sync serves it.
async fn carry(from: &Engine, to: &Engine, space: EventId, gone: &[EventId]) {
    to.follow(space).await;
    let by_id: BTreeMap<EventId, Vec<u8>> = from
        .events(&space)
        .await
        .into_iter()
        .filter_map(|s| frasil_events::decode(&s).ok().map(|e| (e.id(), s)))
        .collect();
    let fresh = by_id
        .iter()
        .filter(|(id, _)| !gone.contains(id))
        .map(|(_, signed)| signed.clone())
        .collect();
    to.ingest(space, fresh).await.unwrap();
    for _ in 0..20 {
        objects(from, to, space).await;
        let wanted = to.read(&space, |r| r.wanted()).await.unwrap();
        let have: Vec<Vec<u8>> = wanted
            .iter()
            .filter_map(|id| by_id.get(id).cloned())
            .collect();
        if have.is_empty() {
            break;
        }
        to.ingest(space, have).await.unwrap();
    }
    objects(from, to, space).await;
}

/// How the checkpoint's `event` record is left before the device opens
/// again.
#[derive(Debug, Clone, Copy)]
enum Kept {
    /// As the device wrote it: valid.
    AsWritten,
    /// Valid, with flag `0x02`.
    Provisional,
    /// Void, `BadCheckpoint`.
    Refused,
    /// Pending.
    Pending,
}

/// Alice, who administers, writes the other document, then the first, and
/// compacts the first: her checkpoint after the snapshot has the other
/// document's edits in its past only through units of the cover. She
/// collects the cover, her checkpoint's record is left `kept`, and she opens
/// again.
async fn opened_again(kept: Kept) {
    let clock = Arc::new(ManualClock::new(100, Some(1_800_000_000)));
    let (alice, platform, sealed) = device(1, &clock).await;
    let (bob, _, _) = device(2, &clock).await;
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
    let (doc, other) = (alice.new_document().unwrap(), alice.new_document().unwrap());
    write(&alice, space, &doc, "0").await;
    carry(&alice, &bob, space, &[]).await;
    write(&bob, space, &other, "B").await;
    carry(&bob, &alice, space, &[]).await;
    write(&alice, space, &other, "o").await;
    write(&alice, space, &doc, " a").await;
    alice.compact(space, doc.stream()).await.unwrap();
    write(&alice, space, &doc, " z").await;
    let checkpoint = alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &bob, space, &[]).await;
    let sent = alice.outbox(&space).await;
    alice
        .acknowledge(space, Acknowledger::Peer([1; 32]), &sent)
        .await
        .unwrap();
    let texts = (
        text(&alice, space, &doc).await,
        text(&alice, space, &other).await,
    );
    assert_eq!(texts, ("0 a z".to_owned(), "Bo".to_owned()));
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    {
        let mut state = alice.lock().await;
        let Some(TableValue::Event(mut record)) = state
            .vault
            .get(&space.0, Table::Event, &checkpoint.0)
            .await
            .unwrap()
        else {
            panic!("the checkpoint's record");
        };
        assert_eq!(record.state, EventState::Valid);
        assert_eq!(record.flags & FLAG_PROVISIONAL, 0);
        match kept {
            Kept::AsWritten => {}
            Kept::Provisional => record.flags |= FLAG_PROVISIONAL,
            Kept::Refused => {
                record.state = EventState::Refused;
                record.class = Some("BadCheckpoint".to_owned());
            }
            Kept::Pending => record.state = EventState::Pending,
        }
        let mut batch = crate::at_rest::Batch::default();
        state
            .vault
            .put(
                &mut batch,
                &space.0,
                Table::Event,
                &checkpoint.0,
                &TableValue::Event(record),
            )
            .unwrap();
        state.vault.commit(batch).await.unwrap();
    }
    drop(alice);

    let alice = Engine::open(
        platform,
        &sealed,
        &[1; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    alice.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    let valid = || async {
        alice
            .read(&space, |r| {
                r.status(&checkpoint).is_some_and(|s| s.is_valid())
            })
            .await
            .unwrap()
    };
    let now = || async {
        (
            text(&alice, space, &doc).await,
            text(&alice, space, &other).await,
        )
    };
    let wanted = alice.read(&space, |r| r.wanted()).await.unwrap();
    if let Kept::AsWritten = kept {
        assert!(valid().await);
        assert_eq!(now().await, texts);
        assert!(wanted.is_empty(), "{wanted:?}");
        return;
    }
    // Not trusted: held, and what it collected of its past is asked for.
    assert!(!valid().await, "{kept:?} trusted");
    assert!(
        !wanted.is_empty() && wanted.iter().all(|id| gone.contains(id)),
        "{kept:?}: {wanted:?}"
    );
    carry(&bob, &alice, space, &gone).await;
    assert!(valid().await, "{kept:?}");
    assert_eq!(now().await, texts, "{kept:?}");
}

#[tokio::test]
async fn a_checkpoint_stored_valid_keeps_its_verdict() {
    opened_again(Kept::AsWritten).await;
}

#[tokio::test]
async fn a_checkpoint_stored_provisional_is_not_trusted() {
    opened_again(Kept::Provisional).await;
}

#[tokio::test]
async fn a_checkpoint_stored_void_is_not_trusted() {
    opened_again(Kept::Refused).await;
}

#[tokio::test]
async fn a_checkpoint_stored_pending_is_not_trusted() {
    opened_again(Kept::Pending).await;
}
