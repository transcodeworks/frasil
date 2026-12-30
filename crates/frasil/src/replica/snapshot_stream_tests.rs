//! units.md, 3.10 The space snapshot, "Using it", step 6: a stream loads
//! the history-free state its entry names, then takes the units of it held
//! after the covers. A newcomer that took a snapshot without its objects
//! may place units of a stream before the stream's state object arrives;
//! once it does, the stream loads it and takes those units again.

use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::replica::Replica;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::stream::Opening;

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

#[tokio::test]
async fn a_state_object_after_the_units_of_its_stream_loads_under_them() {
    let registry = AdapterRegistry::with_builtins();
    let (alice, _) = Engine::create(Platform::memory(), &[6; 32], registry.clone())
        .await
        .unwrap();
    let (carol, _) = Engine::create(Platform::memory(), &[8; 32], registry)
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "base\n").await;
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
    // The snapshot comes as a message, without the objects it names.
    carol
        .adopt_snapshot(space, &snapshot.signed, Vec::new())
        .await
        .unwrap();
    append(&alice, space, &doc, "after\n").await;
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    let waiting = carol
        .read(&space, |r| r.pending_stream_objects().count())
        .await
        .unwrap();
    assert_eq!(waiting, 1, "the document's state object is not held yet");
    // The state object arrives, as its chunks do.
    carol.keep_parts(space, &snapshot.parts()).await.unwrap();
    assert_eq!(text(&carol, &space, &doc).await, "base\nafter\n");
    append(&alice, space, &doc, "later\n").await;
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    assert_eq!(text(&carol, &space, &doc).await, "base\nafter\nlater\n");
}

/// Alice's space with two documents of a line each, and Carol admitted
/// "from now on", who adopts Alice's snapshot with the given parts, takes
/// the space's events, and a first line written after them, whose refresh
/// resolves the whole view with the keys the first one took.
async fn newcomer(
    carol_platform: Platform,
    with_parts: bool,
) -> (Engine, Engine, EventId, Opening, Opening) {
    let registry = AdapterRegistry::with_builtins();
    let (alice, _) = Engine::create(Platform::memory(), &[6; 32], registry.clone())
        .await
        .unwrap();
    let (carol, _) = Engine::create(carol_platform, &[8; 32], registry)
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
    let parts = if with_parts {
        snapshot.parts()
    } else {
        Vec::new()
    };
    carol
        .adopt_snapshot(space, &snapshot.signed, parts)
        .await
        .unwrap();
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    append_and_count(&alice, &carol, space, &doc, "first\n").await;
    (alice, carol, space, doc, other)
}

/// Appends a line to a document at Alice and hands Carol the events she
/// does not hold; how many times Carol's refreshes resolved the whole view.
async fn append_and_count(
    alice: &Engine,
    carol: &Engine,
    space: EventId,
    doc: &Opening,
    line: &str,
) -> usize {
    let before = full_resolutions(carol, &space).await;
    append(alice, space, doc, line).await;
    let held = carol.events(&space).await;
    let new: Vec<Vec<u8>> = alice
        .events(&space)
        .await
        .into_iter()
        .filter(|event| !held.contains(event))
        .collect();
    carol.ingest(space, new).await.unwrap();
    full_resolutions(carol, &space).await - before
}

async fn full_resolutions(device: &Engine, space: &EventId) -> usize {
    device.read(space, Replica::full_resolutions).await.unwrap()
}

async fn waiting(device: &Engine, space: &EventId) -> usize {
    device
        .read(space, |r| r.pending_stream_objects().count())
        .await
        .unwrap()
}

async fn reloaded(device: &Engine, space: &EventId) -> usize {
    device.read(space, Replica::reloaded).await.unwrap()
}

/// A stream entry whose object never arrives cannot load: the units placed
/// after it are resolved on their own, as at any replica, and none handed
/// before is opened again.
#[tokio::test]
async fn an_entry_whose_object_never_arrives_leaves_refreshes_incremental() {
    let (alice, carol, space, doc, other) = newcomer(Platform::memory(), false).await;
    assert_eq!(waiting(&carol, &space).await, 2, "no state object is held");
    for i in 0..4 {
        let target = if i % 2 == 0 { &doc } else { &other };
        assert_eq!(
            append_and_count(&alice, &carol, space, target, "more\n").await,
            0,
            "a unit placed while no entry can load resolves on its own"
        );
    }
    assert_eq!(waiting(&carol, &space).await, 2);
    assert_eq!(reloaded(&carol, &space).await, 0);
}

/// A partial replica resolves the whole view at each refresh. A unit of a
/// stream it holds is opened again only when the stream's entry can load:
/// not while the entry's object is absent, nor for an entry of a stream it
/// does not hold. Once the object arrives, the stream loads under every
/// unit of it held.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn a_partial_newcomer_opens_units_again_only_for_an_entry_that_loads() {
    let platform = Platform::memory().holding_streams_only();
    let registry = AdapterRegistry::with_builtins();
    let (alice, _) = Engine::create(Platform::memory(), &[6; 32], registry.clone())
        .await
        .unwrap();
    let (carol, _) = Engine::create(platform, &[8; 32], registry).await.unwrap();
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
        .adopt_snapshot(space, &snapshot.signed, Vec::new())
        .await
        .unwrap();
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    carol.hold_stream(space, doc.stream()).await.unwrap();
    for line in ["one\n", "two\n", "three\n"] {
        append_and_count(&alice, &carol, space, &doc, line).await;
    }
    append_and_count(&alice, &carol, space, &other, "after\n").await;
    assert_eq!(waiting(&carol, &space).await, 2);
    assert_eq!(
        reloaded(&carol, &space).await,
        0,
        "no entry could load: nothing handed is opened again"
    );
    // Both state objects arrive; only the document held loads.
    carol.keep_parts(space, &snapshot.parts()).await.unwrap();
    assert_eq!(waiting(&carol, &space).await, 1, "the other document waits");
    assert_eq!(text(&carol, &space, &doc).await, "base\none\ntwo\nthree\n");
    let opened = reloaded(&carol, &space).await;
    assert!(
        opened > 0,
        "the units held of the document are handed again"
    );
    append_and_count(&alice, &carol, space, &doc, "four\n").await;
    assert_eq!(
        reloaded(&carol, &space).await,
        opened,
        "an entry of a stream not held opens nothing again"
    );
    assert_eq!(
        text(&carol, &space, &doc).await,
        "base\none\ntwo\nthree\nfour\n"
    );
}

/// Units of a stream placed over several incremental refreshes before its
/// entry's object arrives are all handed again once it loads.
#[tokio::test]
async fn units_placed_over_incremental_refreshes_are_handed_once_the_object_arrives() {
    let registry = AdapterRegistry::with_builtins();
    let (alice, _) = Engine::create(Platform::memory(), &[6; 32], registry.clone())
        .await
        .unwrap();
    let (carol, _) = Engine::create(Platform::memory(), &[8; 32], registry)
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "base\n").await;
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
        .adopt_snapshot(space, &snapshot.signed, Vec::new())
        .await
        .unwrap();
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    // The first refresh after the one that took the keys resolves the
    // whole view with them.
    append_and_count(&alice, &carol, space, &doc, "one\n").await;
    for line in ["two\n", "three\n"] {
        assert_eq!(append_and_count(&alice, &carol, space, &doc, line).await, 0);
    }
    assert_eq!(waiting(&carol, &space).await, 1);
    carol.keep_parts(space, &snapshot.parts()).await.unwrap();
    assert_eq!(waiting(&carol, &space).await, 0);
    assert_eq!(text(&carol, &space, &doc).await, "base\none\ntwo\nthree\n");
    append(&alice, space, &doc, "four\n").await;
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    assert_eq!(
        text(&carol, &space, &doc).await,
        "base\none\ntwo\nthree\nfour\n"
    );
}

/// An entry whose object is held and whose key arrives with units of its
/// stream, at a replica that resolved before, loads in the refresh that
/// takes them, and those units are handed after the cover.
#[tokio::test]
async fn an_entry_whose_key_arrives_with_units_of_its_stream_loads_under_them() {
    let registry = AdapterRegistry::with_builtins();
    let (alice, _) = Engine::create(Platform::memory(), &[6; 32], registry.clone())
        .await
        .unwrap();
    let (carol, _) = Engine::create(Platform::memory(), &[8; 32], registry)
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "base\n").await;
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
    // Everything but the admitting event, which carries Carol's key: the
    // events after it wait for it.
    let held = carol.events(&space).await;
    let (keyed, rest): (Vec<Vec<u8>>, Vec<Vec<u8>>) = alice
        .events(&space)
        .await
        .into_iter()
        .filter(|event| !held.contains(event))
        .partition(|event| {
            crate::intake::read_event(event).is_ok_and(|event| event.id() == admitting)
        });
    carol.ingest(space, rest).await.unwrap();
    assert_eq!(
        waiting(&carol, &space).await,
        1,
        "the state object is held, its key is not"
    );
    carol.ingest(space, keyed).await.unwrap();
    assert_eq!(waiting(&carol, &space).await, 0);
    assert_eq!(text(&carol, &space, &doc).await, "base\nafter\n");
}
