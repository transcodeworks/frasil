//! A member admitted "from now on" loads each document from the
//! history-free state its space snapshot names, then takes the units of the
//! document it holds after the covers (units.md, 3.10 The space snapshot,
//! "Using it", step 6). When the device opens its store again, it finds the
//! snapshot and loads each document the same way, with the units it holds.
#![cfg(feature = "adapter-loro")]

use frasil::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::stream::Opening;
use std::sync::Arc;

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_000, Some(1_800_000_000)))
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

/// Carries sync messages between two members until neither sends more;
/// whether they settled within the bound.
async fn pump(a: &Engine, b: &Engine, space: EventId) -> bool {
    use frasil::advanced::Acknowledger;
    use frasil::advanced::sync::SyncSession;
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

/// Alice admits Carol from now on into a space whose two documents hold a
/// line each, appends a line to each after the snapshot, and Carol, who
/// took both, reopens her store. Carol reads both documents whole, and
/// what follows: a sync with nothing new, a later unit of each.
async fn reads_after_reopening(platform: Platform, clock: &Arc<ManualClock>) {
    let registry = AdapterRegistry::with_builtins();
    let (alice, _) = Engine::create(
        Platform::memory().with_clock(clock.clone()),
        &[1; 32],
        registry.clone(),
    )
    .await
    .unwrap();
    let (carol, sealed) = Engine::create(platform.clone(), &[9; 32], registry.clone())
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    let other = alice.new_document().unwrap();
    append(&alice, space, &doc, "base\n").await;
    append(&alice, space, &other, "other\n").await;
    let admitting = alice
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    carol
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    append(&alice, space, &doc, "after\n").await;
    append(&alice, space, &other, "after\n").await;
    assert!(pump(&carol, &alice, space).await);
    assert_eq!(text(&carol, &space, &doc).await, "base\nafter\n");
    assert_eq!(text(&carol, &space, &other).await, "other\nafter\n");
    carol.keep_reading().await.unwrap();
    drop(carol);

    let carol = Engine::open(platform, &sealed, &[9; 32], registry)
        .await
        .unwrap();
    assert_eq!(text(&carol, &space, &doc).await, "base\nafter\n");
    assert_eq!(text(&carol, &space, &other).await, "other\nafter\n");
    assert!(pump(&carol, &alice, space).await);
    assert_eq!(text(&carol, &space, &doc).await, "base\nafter\n");
    append(&alice, space, &other, "later\n").await;
    assert!(pump(&carol, &alice, space).await);
    assert_eq!(text(&carol, &space, &doc).await, "base\nafter\n");
    assert_eq!(text(&carol, &space, &other).await, "other\nafter\nlater\n");
    append(&alice, space, &doc, "later\n").await;
    assert!(pump(&carol, &alice, space).await);
    assert_eq!(text(&carol, &space, &doc).await, "base\nafter\nlater\n");
}

#[tokio::test]
async fn a_newcomer_reads_its_documents_after_it_reopens() {
    let clock = clock();
    reads_after_reopening(Platform::memory().with_clock(clock.clone()), &clock).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn a_newcomer_reads_its_documents_after_it_reopens_from_sqlite() {
    use frasil_store::{DeviceBoundSlot, MemorySlot};
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("frasil-snapshot-streams-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
    let clock = clock();
    let platform = Platform::sqlite(dir.join("store.sqlite"), slot)
        .unwrap()
        .with_clock(clock.clone());
    reads_after_reopening(platform, &clock).await;
    let _ = std::fs::remove_dir_all(&dir);
}
