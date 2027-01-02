//! An edit too large for one unit: written as several units of one
//! incarnation, in the order of their counters and in one commit, and
//! merged at every replica (adapter-loro.md, 3.1 Writing).
#![cfg(all(feature = "adapter-loro", feature = "sqlite"))]

use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil::loro::{ExportMode, LoroDoc, LoroResult, LoroValue};
use frasil::{Detail, Device, Document, Effect, Error, Options, SetText, Space, Storage};
use frasil_adapter_loro::Incarnation;
use frasil_events::{Event, EventId, kind};
use frasil_space::{HistoryMode, Level, Via};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

const MAX_UNIT: usize = 1_048_576;

async fn device(key: u8) -> Device {
    Device::open_with(
        Storage::Memory,
        &[key; 32],
        Options::new().loopback().never_restored(),
    )
    .await
    .expect("a device")
}

fn event_of(space: &Space) -> EventId {
    EventId(*space.id().as_bytes())
}

/// Every event `from` holds of the space, handed to `to`.
async fn carry(from: &Device, to: &Device, space: EventId) {
    let events = from.engine().events(&space).await;
    let ingested = to.engine().ingest(space, events).await.expect("ingested");
    assert!(
        ingested.refused.is_empty(),
        "refused: {:?}",
        ingested.refused
    );
}

/// Alice's space, with each of `others` a writer holding every event.
async fn with_members(alice: &Device, others: &[&Device]) -> Space {
    let space = alice.create_space().await.unwrap();
    for other in others {
        alice
            .engine()
            .grant_device(
                event_of(&space),
                other.engine().public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        other.engine().follow(event_of(&space)).await;
    }
    for other in others {
        carry(alice, other, event_of(&space)).await;
    }
    space
}

/// The units of the space `device` holds, in canonical order.
async fn units(device: &Device, space: EventId) -> Vec<Vec<u8>> {
    device
        .engine()
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| e.kind() == kind::UNIT))
        .collect()
}

fn seq_of(unit: &[u8]) -> u64 {
    frasil_events::decode(unit).unwrap().seq()
}

/// Sixteen letters that change with `i`, so that nothing repeats.
fn noise(i: usize) -> String {
    let mut x = (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x2545_f491_4f6c_dd1d;
    (0..16)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b'a' + (x % 26) as u8)
        })
        .collect()
}

/// Lines `from..from + lines` appended to the text `body`, with an entry
/// in the map `meta` for every fourth and an item in the list `items` for
/// every seventh: many small operations, in one commit.
fn many(doc: &LoroDoc, from: usize, lines: usize) -> LoroResult<()> {
    let text = doc.get_text("body");
    let map = doc.get_map("meta");
    let list = doc.get_list("items");
    for i in from..from + lines {
        text.insert(text.len_unicode(), &format!("{i:07} {}\n", noise(i)))?;
        if i % 4 == 0 {
            map.insert(&format!("k{i}"), noise(i))?;
        }
        if i % 7 == 0 {
            list.push(i as i64)?;
        }
    }
    Ok(())
}

/// What a replica shows of the edit: its text, and how many entries and
/// items it holds.
async fn shown(document: &Document) -> (String, usize, usize) {
    let doc = document.read().await.unwrap();
    (
        doc.get_text("body").to_string(),
        doc.get_map("meta").len(),
        doc.get_list("items").len(),
    )
}

/// About three megabytes of Loro's bytes, in many operations.
const LINES: usize = 90_000;

/// Alice's divided edit in `space`, after a first small one: the
/// document, and the units the large edit wrote.
async fn divided(alice: &Device, space: &Space) -> (Document, Vec<Vec<u8>>) {
    let id = event_of(space);
    let document = space.create_document().unwrap();
    document
        .edit(|doc| doc.get_text("body").insert(0, "Title\n"))
        .await
        .unwrap();
    let before = units(alice, id).await.len();
    document.edit(|doc| many(doc, 0, LINES)).await.unwrap();
    let all = units(alice, id).await;
    (document, all[before..].to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_of_megabytes_goes_in_several_units_that_another_replica_merges() {
    let alice = device(1).await;
    let bob = device(2).await;
    let space = with_members(&alice, &[&bob]).await;
    let id = event_of(&space);
    let (document, written) = divided(&alice, &space).await;

    let bytes: usize = written.iter().map(Vec::len).sum();
    assert!(written.len() >= 3, "{} units", written.len());
    assert!(bytes > 2_500_000, "{bytes} bytes");
    assert!(written.iter().all(|unit| unit.len() <= MAX_UNIT));
    // Consecutive in Alice's chain.
    let seqs: Vec<u64> = written.iter().map(|unit| seq_of(unit)).collect();
    assert!(
        seqs.windows(2).all(|pair| pair[1] == pair[0] + 1),
        "{seqs:?}"
    );
    let (text, entries, items) = shown(&document).await;
    assert_eq!(text.lines().count(), LINES + 1);
    assert_eq!(entries, LINES.div_ceil(4));
    assert_eq!(items, LINES.div_ceil(7));

    // History lists one change per unit, under one peer, each span
    // beginning where the one before ended, with one time.
    let history = document.history().await.unwrap();
    let changes = &history[history.len() - written.len()..];
    let spans: Vec<_> = changes
        .iter()
        .map(|change| match &change.detail {
            Detail::Document(Some(detail)) => detail.span,
            other => panic!("a document change: {other:?}"),
        })
        .collect();
    assert_eq!(spans[0].from, 0);
    assert!(spans.iter().all(|span| span.peer == spans[0].peer));
    assert!(spans.windows(2).all(|pair| pair[1].from == pair[0].to));
    assert!(
        changes
            .iter()
            .all(|change| change.effect == Effect::Applied)
    );
    assert!(changes.iter().all(|change| change.time == changes[0].time));
    assert_eq!(
        changes.iter().map(|change| change.seq).collect::<Vec<_>>(),
        seqs
    );

    carry(&alice, &bob, id).await;
    let theirs = bob.space(space.id()).await.unwrap();
    let theirs = theirs.document(document.id()).await.unwrap();
    assert_eq!(
        theirs.read().await.unwrap().get_deep_value(),
        document.read().await.unwrap().get_deep_value()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn units_out_of_order_wait_and_a_replica_without_one_shows_the_edit_up_to_it() {
    let alice = device(1).await;
    let bob = device(2).await;
    let carol = device(3).await;
    let space = with_members(&alice, &[&bob, &carol]).await;
    let id = event_of(&space);
    let (document, written) = divided(&alice, &space).await;
    assert!(written.len() >= 3, "{} units", written.len());
    // The first edit, the document's first unit, reaches both.
    let first_edit: Vec<Vec<u8>> = {
        let all = units(&alice, id).await;
        all[..all.len() - written.len()].to_vec()
    };
    for replica in [&bob, &carol] {
        replica
            .engine()
            .ingest(id, first_edit.clone())
            .await
            .unwrap();
    }
    let full = shown(&document).await;

    // Last unit first: each waits for the one before it in Alice's chain,
    // and Bob shows nothing of the edit until the first arrives.
    let theirs = bob.space(space.id()).await.unwrap();
    let theirs = theirs.document(document.id()).await.unwrap();
    let old = shown(&theirs).await;
    assert_eq!(old.0, "Title\n");
    for unit in written[1..].iter().rev() {
        let ingested = bob.engine().ingest(id, vec![unit.clone()]).await.unwrap();
        assert!(ingested.refused.is_empty());
        assert!(ingested.placed.is_empty());
        assert!(!ingested.wanted.is_empty());
        assert_eq!(shown(&theirs).await, old);
    }
    let ingested = bob
        .engine()
        .ingest(id, vec![written[0].clone()])
        .await
        .unwrap();
    assert_eq!(ingested.placed.len(), written.len());
    assert_eq!(shown(&theirs).await, full);

    // Carol misses the second unit: she shows the edit's operations up to
    // it, the first unit's, and the units after it wait.
    let carols = carol.space(space.id()).await.unwrap();
    let carols = carols.document(document.id()).await.unwrap();
    let without: Vec<Vec<u8>> = written
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != 1)
        .map(|(_, unit)| unit.clone())
        .collect();
    let ingested = carol.engine().ingest(id, without).await.unwrap();
    assert!(ingested.refused.is_empty());
    assert_eq!(ingested.placed.len(), 1);
    let (text, entries, items) = shown(&carols).await;
    assert!(text.len() > old.0.len() && text.len() < full.0.len());
    assert!(full.0.starts_with(&text), "the start of the edit");
    assert!(text.ends_with('\n'));
    assert!(entries < full.1 && items < full.2);
    carol
        .engine()
        .ingest(id, vec![written[1].clone()])
        .await
        .unwrap();
    assert_eq!(shown(&carols).await, full);
}

#[tokio::test]
async fn one_operation_too_large_for_any_unit_is_refused_and_nothing_is_written() {
    let alice = device(1).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    let document = space.create_document().unwrap();
    document
        .edit(|doc| doc.get_text("body").insert(0, "Title\n"))
        .await
        .unwrap();
    let events = alice.engine().events(&id).await;
    let value = document.read().await.unwrap().get_deep_value();

    let long = "x".repeat(1_200_000);
    let refusals = [
        document
            .edit(|doc| doc.get_text("body").insert(6, &long))
            .await,
        document
            .edit(|doc| doc.get_map("meta").insert("long", long.as_str()))
            .await,
        document
            .edit(|doc| {
                doc.get_list("files")
                    .push(LoroValue::Binary(vec![7; 1_200_000].into()))
            })
            .await,
        // With many small operations before it, which alone would be
        // written: nothing of the edit is.
        document
            .edit(|doc| {
                many(doc, 0, 1000)?;
                doc.get_map("meta").insert("long", long.as_str())
            })
            .await,
    ];
    for refused in refusals {
        let Err(error) = refused else {
            panic!("refused");
        };
        assert!(
            matches!(error, Error::OperationTooLarge(_)),
            "{error:?}: {error:#}"
        );
        assert!(error.what_to_do().contains("set_text"));
    }
    assert_eq!(alice.engine().events(&id).await, events);
    assert_eq!(document.read().await.unwrap().get_deep_value(), value);

    // The next edit goes on.
    document
        .edit(|doc| doc.get_text("body").insert(6, "Next\n"))
        .await
        .unwrap();
    assert_eq!(document.text("body").await.unwrap(), "Title\nNext\n");
}

/// The sizes of the units one edit writes as a new document's first: `lines`
/// lines, and a text of `tail` letters. Another document's edit goes
/// first, with the key-set statement unit of the device's first write in
/// the space.
async fn first_edit(device: &Device, lines: usize, tail: usize) -> Vec<usize> {
    let space = device.create_space().await.unwrap();
    let id = event_of(&space);
    space
        .create_document()
        .unwrap()
        .edit(|doc| doc.get_text("body").insert(0, "Title\n"))
        .await
        .unwrap();
    let document = space.create_document().unwrap();
    let before = units(device, id).await.len();
    document
        .edit(|doc| {
            many(doc, 0, lines)?;
            doc.get_text("tail").insert(0, &"t".repeat(tail))
        })
        .await
        .unwrap();
    units(device, id).await[before..]
        .iter()
        .map(Vec::len)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_at_the_limit_is_one_unit_and_one_byte_over_it_two() {
    let alice = device(1).await;
    // What a line costs, then as many as leave about 50 kilobytes, which
    // the tail then fills to the limit: each letter of it is one byte.
    let probe = first_edit(&alice, 10_000, 1000).await;
    assert_eq!(probe.len(), 1);
    let lines = 10_000 * (MAX_UNIT - 50_000) / probe[0];
    let base = first_edit(&alice, lines, 1000).await;
    assert_eq!(base.len(), 1);
    let room = MAX_UNIT - base[0];
    assert!(room > 20_000 && room < 100_000, "{room}");

    let under = first_edit(&alice, lines, 1000 + room - 64).await;
    assert_eq!(under.len(), 1, "{under:?}");
    assert!(
        under[0] <= MAX_UNIT && under[0] > MAX_UNIT - 256,
        "{under:?}"
    );

    let over = first_edit(&alice, lines, 1000 + room + 64).await;
    assert_eq!(over.len(), 2, "{over:?}");
    assert!(over.iter().all(|size| *size <= MAX_UNIT), "{over:?}");

    // Exactly at the limit: each letter of the tail is one byte, so as
    // many more as `under` lacks make a unit of 1,048,576 bytes; a letter
    // more is two units.
    let exact = 1000 + room - 64 + (MAX_UNIT - under[0]);
    assert_eq!(first_edit(&alice, lines, exact).await, [MAX_UNIT]);
    let past = first_edit(&alice, lines, exact + 1).await;
    assert_eq!(past.len(), 2, "{past:?}");
    assert!(past.iter().all(|size| *size <= MAX_UNIT), "{past:?}");
}

/// The units `device` signed in the space, in the order of its chain.
async fn own_units(device: &Device, space: EventId) -> Vec<Event> {
    let me = device.engine().device_id();
    let mut own: Vec<Event> = units(device, space)
        .await
        .iter()
        .filter_map(|signed| frasil_events::decode(signed).ok())
        .filter(|event| *event.author() == me)
        .collect();
    own.sort_by_key(Event::seq);
    own
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_divided_edit_that_is_a_devices_first_write_follows_its_key_set_statement() {
    let alice = device(1).await;
    let bob = device(2).await;
    let space = with_members(&alice, &[&bob]).await;
    let id = event_of(&space);
    let document = space.create_document().unwrap();
    document
        .edit(|doc| doc.get_text("body").insert(0, "Title\n"))
        .await
        .unwrap();
    carry(&alice, &bob, id).await;
    let theirs = bob.space(space.id()).await.unwrap();
    let theirs = theirs.document(document.id()).await.unwrap();
    assert!(own_units(&bob, id).await.is_empty());

    // Bob's first write in the space is the divided edit: the units that
    // carry his key-set and feature statements, then the edit's units, in
    // one commit (units.md, 3.11 "Feature statements").
    theirs.edit(|doc| many(doc, 0, LINES)).await.unwrap();
    let written = own_units(&bob, id).await;
    assert!(written.len() >= 5, "{} units", written.len());
    let system = bob
        .engine()
        .read(&id, |replica| replica.system_stream())
        .await
        .unwrap()
        .expect("a system stream");
    let streams: Vec<_> = written
        .iter()
        .map(|event| {
            frasil_units::Unit::from_event(event.clone())
                .expect("a unit")
                .body
                .stream
        })
        .collect();
    assert_eq!(streams[0], system, "the key-set statement first");
    assert_eq!(streams[1], system, "the feature statement next");
    assert!(
        streams[2..]
            .iter()
            .all(|stream| *stream != system && *stream == streams[2])
    );
    // Each the next of Bob's chain, after the one before it.
    assert_eq!(written[0].prev(), None);
    for pair in written.windows(2) {
        assert_eq!(pair[1].seq(), pair[0].seq() + 1);
        assert_eq!(pair[1].prev(), Some(pair[0].id()));
        assert!(pair[1].parents().contains(&pair[0].id()));
    }
    let signed = units(&bob, id).await;
    assert!(signed.iter().all(|unit| unit.len() <= MAX_UNIT));

    // Alice merges the whole edit.
    carry(&bob, &alice, id).await;
    let full = shown(&theirs).await;
    assert_eq!(full.0.lines().count(), LINES + 1);
    assert_eq!(shown(&document).await, full);
    assert_eq!(
        document.read().await.unwrap().get_deep_value(),
        theirs.read().await.unwrap().get_deep_value()
    );
}

/// Letters that do not compress away, `n` times sixteen of them.
fn letters(n: usize) -> String {
    (0..n).map(noise).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lent_documents_unit_over_the_limit_is_refused_with_nothing_written() {
    let alice = device(1).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    let document = space.create_document().unwrap();
    document
        .edit(|doc| doc.get_text("body").insert(0, "Title\n"))
        .await
        .unwrap();
    let lent = document.lend().await.unwrap();
    let events = alice.engine().events(&id).await;

    // One operation of more than a unit carries: the flush writes it as
    // one unit, which the limit on a signed unit refuses before the
    // commit.
    lent.doc()
        .get_text("body")
        .insert(6, &letters(70_000))
        .unwrap();
    lent.doc().commit();
    let refused = lent.flush().await;
    assert_eq!(
        refused.as_ref().err().and_then(Error::class_name),
        Some("TooLarge"),
        "{refused:?}"
    );
    assert_eq!(alice.engine().events(&id).await, events);
}

#[tokio::test]
async fn a_suggestion_over_the_limit_on_a_unit_is_refused_with_nothing_written() {
    let alice = device(1).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    let document = space.create_document().unwrap();
    document
        .edit(|doc| doc.get_text("body").insert(0, "Title\n"))
        .await
        .unwrap();
    let events = alice.engine().events(&id).await;

    // Many small operations, more than one unit carries: a suggestion is
    // one unit.
    let fork = document.read().await.unwrap().fork();
    let version = fork.oplog_vv();
    many(&fork, 0, 40_000).unwrap();
    fork.commit();
    let update = fork.export(ExportMode::updates(&version)).unwrap();
    assert!(update.len() > MAX_UNIT, "{} bytes", update.len());
    let refused = document.suggest(&update).await;
    assert_eq!(
        refused.as_ref().err().and_then(Error::class_name),
        Some("TooLarge"),
        "{refused:?}"
    );
    assert_eq!(alice.engine().events(&id).await, events);
    assert!(document.suggestions().await.unwrap().is_empty());
}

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

fn engine_units(events: &[Vec<u8>]) -> Vec<Vec<u8>> {
    events
        .iter()
        .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| e.kind() == kind::UNIT))
        .cloned()
        .collect()
}

fn frame(events: &[Vec<u8>]) -> Vec<Vec<u8>> {
    events
        .iter()
        .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| e.kind() != kind::UNIT))
        .cloned()
        .collect()
}

fn shape(doc: &LoroDoc) -> (usize, usize, usize) {
    (
        doc.get_text("body").len_unicode(),
        doc.get_map("meta").len(),
        doc.get_list("items").len(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_divided_edit_compacts_whole_or_in_part_and_loses_nothing() {
    let alice = engine(1).await;
    let bob = engine(2).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    alice
        .edit_document(space, &doc, |d| {
            d.get_text("body").insert(0, "Title\n").unwrap();
        })
        .await
        .unwrap();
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
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let before = engine_units(&alice.events(&space).await).len();
    alice
        .edit_document(space, &doc, |d| many(d, 0, LINES).unwrap())
        .await
        .unwrap();
    let written = engine_units(&alice.events(&space).await)[before..].to_vec();
    assert!(written.len() >= 3);
    let full = alice.document(&space, &doc.stream()).await.unwrap();

    // Bob holds the first unit only, and compacts: his snapshot holds what
    // he shows, the start of the edit.
    bob.ingest(space, vec![written[0].clone()]).await.unwrap();
    let part = shape(&bob.document(&space, &doc.stream()).await.unwrap());
    assert!(part.0 > 6 && part.0 < shape(&full).0);
    bob.compact(space, doc.stream()).await.unwrap();
    assert_eq!(
        shape(&bob.document(&space, &doc.stream()).await.unwrap()),
        part
    );
    bob.ingest(space, written[1..].to_vec()).await.unwrap();
    let bobs = bob.document(&space, &doc.stream()).await.unwrap();
    assert_eq!(bobs.get_deep_value(), full.get_deep_value());

    // Alice compacts over the whole edit; each takes the other's snapshot.
    alice.compact(space, doc.stream()).await.unwrap();
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    for engine in [&alice, &bob] {
        let seen = engine.document(&space, &doc.stream()).await.unwrap();
        assert_eq!(seen.get_deep_value(), full.get_deep_value());
        assert_eq!(seen.oplog_vv(), full.oplog_vv());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn newcomers_from_history_free_exports_end_with_the_whole_edit() {
    let alice = engine(1).await;
    let bob = engine(2).await;
    let carol = engine(3).await;
    let dave = engine(4).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    alice
        .edit_document(space, &doc, |d| {
            d.get_text("body").insert(0, "Title\n").unwrap();
        })
        .await
        .unwrap();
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
    // Bob admits Carol from now on, before the edit, which is sealed for
    // her.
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
    let before = engine_units(&alice.events(&space).await).len();
    alice
        .edit_document(space, &doc, |d| many(d, 0, LINES).unwrap())
        .await
        .unwrap();
    let written = engine_units(&alice.events(&space).await)[before..].to_vec();
    assert!(written.len() >= 3);
    let full = alice.document(&space, &doc.stream()).await.unwrap();

    // Bob holds the first unit only when he sends Carol his snapshot: its
    // history-free state holds the start of the edit, and the units after
    // it reach her as units.
    bob.ingest(space, vec![written[0].clone()]).await.unwrap();
    let snapshot = bob.newcomer_snapshot(&space, admitting).await.unwrap();
    carol
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carol
        .ingest(space, frame(&bob.events(&space).await))
        .await
        .unwrap();
    let part = shape(&carol.document(&space, &doc.stream()).await.unwrap());
    assert!(part.0 > 6 && part.0 < shape(&full).0, "{part:?}");
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    let carols = carol.document(&space, &doc.stream()).await.unwrap();
    assert_eq!(carols.get_deep_value(), full.get_deep_value());

    // Dave, from Alice's export over the whole edit.
    let admitting = alice
        .grant_device(
            space,
            dave.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    dave.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    dave.ingest(space, frame(&alice.events(&space).await))
        .await
        .unwrap();
    let daves = dave.document(&space, &doc.stream()).await.unwrap();
    assert_eq!(daves.get_deep_value(), full.get_deep_value());
}

/// A store whose disk fills once armed: after `spare` more commits of
/// over `above` bytes, every one fails.
#[derive(Default)]
struct FillingStore {
    inner: frasil_store::MemoryStore,
    armed: AtomicBool,
    above: AtomicUsize,
    spare: AtomicUsize,
}

impl FillingStore {
    /// Fills: after `spare` more commits of over `above` bytes, every one
    /// fails.
    fn fill(&self, above: usize, spare: usize) {
        self.above.store(above, Ordering::SeqCst);
        self.spare.store(spare, Ordering::SeqCst);
        self.armed.store(true, Ordering::SeqCst);
    }
}

impl frasil_store::Store for FillingStore {
    fn get<'a>(
        &'a self,
        address: &'a [u8],
    ) -> frasil_store::BoxFuture<'a, Result<Option<Vec<u8>>, frasil_store::StoreError>> {
        self.inner.get(address)
    }

    fn scan<'a>(
        &'a self,
        prefix: &'a [u8],
    ) -> frasil_store::BoxFuture<'a, Result<Vec<(Vec<u8>, Vec<u8>)>, frasil_store::StoreError>>
    {
        self.inner.scan(prefix)
    }

    fn commit<'a>(
        &'a self,
        commit: &'a frasil_store::Commit,
    ) -> frasil_store::BoxFuture<'a, Result<bool, frasil_store::StoreError>> {
        let size: usize = commit.puts.iter().map(|(_, record)| record.len()).sum();
        if self.armed.load(Ordering::SeqCst)
            && size > self.above.load(Ordering::SeqCst)
            && self
                .spare
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_err()
        {
            return Box::pin(async { Err(frasil_store::StoreError::full("the disk is full")) });
        }
        self.inner.commit(commit)
    }
}

/// Alice's device over a [`FillingStore`].
async fn filling() -> (Device, Arc<FillingStore>) {
    use frasil::advanced::MemorySlot;
    let store = Arc::new(FillingStore::default());
    let (engine, _) = Engine::create(
        Platform::new(store.clone(), Arc::new(MemorySlot::new())),
        &[1; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    let alice = Device::from_engine(engine, Options::new().loopback()).unwrap();
    (alice, store)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_that_fails_leaves_nothing_of_a_divided_edit() {
    let (alice, store) = filling().await;
    let bob = device(2).await;
    let space = with_members(&alice, &[&bob]).await;
    let id = event_of(&space);
    let document = space.create_document().unwrap();
    document
        .edit(|doc| doc.get_text("body").insert(0, "Title\n"))
        .await
        .unwrap();
    let events = alice.engine().events(&id).await;

    // The disk is full for a commit of more than a unit, as the edit's,
    // which holds all its units.
    store.fill(MAX_UNIT, 0);
    let failed = document.edit(|doc| many(doc, 0, LINES)).await;
    assert!(matches!(failed, Err(Error::StoreFull(_))), "{failed:?}");
    assert_eq!(alice.engine().events(&id).await, events);
    assert_eq!(document.text("body").await.unwrap(), "Title\n");

    // Space again: the edit is written whole, from the next `seq`.
    store.armed.store(false, Ordering::SeqCst);
    let last = seq_of(units(&alice, id).await.last().unwrap());
    document.edit(|doc| many(doc, 0, LINES)).await.unwrap();
    let all = units(&alice, id).await;
    let written: Vec<&Vec<u8>> = all.iter().filter(|unit| seq_of(unit) > last).collect();
    assert!(written.len() >= 3);
    assert_eq!(seq_of(written[0]), last + 1);
    carry(&alice, &bob, id).await;
    let theirs = bob.space(space.id()).await.unwrap();
    let theirs = theirs.document(document.id()).await.unwrap();
    assert_eq!(shown(&theirs).await, shown(&document).await);
    assert_eq!(shown(&theirs).await.0.lines().count(), LINES + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_divided_edit_after_a_change_of_a_text_cut_short_takes_a_free_incarnation() {
    let (alice, store) = filling().await;
    let bob = device(2).await;
    let space = with_members(&alice, &[&bob]).await;
    let id = event_of(&space);
    let document = space.create_document().unwrap();
    document
        .edit(|doc| doc.get_text("body").insert(0, "Title\n"))
        .await
        .unwrap();
    carry(&alice, &bob, id).await;

    // A change of the text in several units, its last division written
    // first, cut short by a full disk after that unit: it waits on the
    // operations of the incarnations after it.
    let text: String = (0..20_000).map(|i| format!("{}\n", noise(i))).collect();
    store.fill(32 * 1024, 1);
    let failed = document
        .set_text(
            "body",
            &format!("Title\n{text}"),
            SetText::default().limit(Duration::ZERO),
        )
        .await;
    assert!(matches!(failed, Err(Error::StoreFull(_))), "{failed:?}");
    store.armed.store(false, Ordering::SeqCst);
    assert_eq!(document.text("body").await.unwrap(), "Title\n");

    // The divided edit's first unit takes the next `seq`, whose peer the
    // stranded unit waits on: the edit goes under another incarnation,
    // and the stranded unit stays waiting.
    let before = own_units(&alice, id).await.len();
    document.edit(|doc| many(doc, 0, LINES)).await.unwrap();
    let written = own_units(&alice, id).await[before..].to_vec();
    assert!(written.len() >= 3, "{} units", written.len());
    let waited = Incarnation {
        space: event_of(&space).0,
        stream: *document.id().as_bytes(),
        author: alice.engine().device_id().0,
        incarnation: written[0].seq(),
    }
    .peer();
    let mine = document.read().await.unwrap();
    assert_eq!(mine.oplog_vv().get(&waited), None);
    let (text, entries, items) = shown(&document).await;
    assert!(text.starts_with("Title\n0000000 "));
    assert_eq!(text.lines().count(), LINES + 1);
    assert_eq!((entries, items), (LINES.div_ceil(4), LINES.div_ceil(7)));
    carry(&alice, &bob, id).await;
    let theirs = bob.space(space.id()).await.unwrap();
    let theirs = theirs.document(document.id()).await.unwrap();
    assert_eq!(
        theirs.read().await.unwrap().get_deep_value(),
        mine.get_deep_value()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_writers_edit_during_a_divided_edit_merges_with_it() {
    let alice = device(1).await;
    let bob = device(2).await;
    let space = with_members(&alice, &[&bob]).await;
    let id = event_of(&space);
    let (document, written) = divided(&alice, &space).await;
    let all = units(&alice, id).await;
    let first_edit = all[..all.len() - written.len()].to_vec();
    bob.engine().ingest(id, first_edit).await.unwrap();

    // Bob holds the first unit of Alice's edit, and writes over it.
    bob.engine()
        .ingest(id, vec![written[0].clone()])
        .await
        .unwrap();
    let theirs = bob.space(space.id()).await.unwrap();
    let theirs = theirs.document(document.id()).await.unwrap();
    theirs
        .edit(|doc| {
            doc.get_text("body").insert(0, "Bob's line\n")?;
            doc.get_map("meta").insert("k0", "Bob's")?;
            doc.get_list("items").insert(0, "Bob's item")
        })
        .await
        .unwrap();

    carry(&alice, &bob, id).await;
    carry(&bob, &alice, id).await;
    let mine = document.read().await.unwrap();
    let bobs = theirs.read().await.unwrap();
    assert_eq!(mine.get_deep_value(), bobs.get_deep_value());
    let text = mine.get_text("body").to_string();
    assert!(text.starts_with("Bob's line\nTitle\n"));
    assert_eq!(text.lines().count(), LINES + 2);
    assert_eq!(mine.get_list("items").len(), LINES.div_ceil(7) + 1);
    assert_eq!(mine.get_map("meta").len(), LINES.div_ceil(4));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_receipt_for_a_divided_edit_is_for_its_last_unit() {
    let alice = device(1).await;
    let space = alice.create_space().await.unwrap();
    let id = event_of(&space);
    let document = space.create_document().unwrap();
    document
        .edit(|doc| doc.get_text("body").insert(0, "Title\n"))
        .await
        .unwrap();
    let before = units(&alice, id).await.len();
    let receipt = document
        .edit_with_receipt(|doc| many(doc, 0, LINES))
        .await
        .unwrap();
    let written = units(&alice, id).await[before..].to_vec();
    assert!(written.len() >= 3);
    let last = written
        .iter()
        .max_by_key(|unit| seq_of(unit))
        .map(|unit| frasil_events::decode(unit).unwrap().id())
        .unwrap();
    assert_eq!(receipt.unit().as_bytes(), &last.0);
    assert!(!receipt.is_durable().await);

    // One that fits one unit is for that unit.
    let receipt = document
        .edit_with_receipt(|doc| doc.get_text("body").insert(0, "Top\n"))
        .await
        .unwrap();
    let after = units(&alice, id).await;
    assert_eq!(after.len(), before + written.len() + 1);
    let newest = after
        .iter()
        .max_by_key(|unit| seq_of(unit))
        .map(|unit| frasil_events::decode(unit).unwrap().id())
        .unwrap();
    assert_eq!(receipt.unit().as_bytes(), &newest.0);
}
