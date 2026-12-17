//! Which space snapshot a newcomer "from now on" takes again when it opens
//! (at-rest.md, 2.8 Held objects): among those its sender signed at its
//! base, the copy the device stored itself under no unit's name; else the
//! one whose documents it holds and opens, then the one the sender's
//! earliest unit names.

use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::snapshots::NewcomerSnapshot;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::snapshot::SpaceSnapshot;
use frasil_units::stream::Opening;

async fn append(device: &Engine, space: EventId, doc: &Opening, words: &str) {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), words).unwrap();
        })
        .await
        .unwrap();
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    match device.document(&space, &doc.stream()).await {
        Ok(doc) => doc.get_text("body").to_string(),
        Err(error) => format!("<{error}>"),
    }
}

/// What `from` holds of a space, events and objects, taken by `to`.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(bytes) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &bytes).await.unwrap();
        }
    }
}

/// Alice's note says "before" when she admits Carol from now on, then
/// publishes two snapshots she signed at Carol's base: the one she made for
/// Carol, and one without its documents. Carol takes the first, as a
/// message when `by_message`, or as a peer hands an object it fetched, with
/// no copy of her own; `thin_first` publishes the other before it. Alice
/// writes " after". What Carol reads once opened again, and whether she
/// misses her snapshot.
async fn reopened(by_message: bool, thin_first: bool) -> (String, bool) {
    let registry = AdapterRegistry::with_builtins();
    let platform = Platform::memory();
    let alice = Engine::create(Platform::memory(), &[1; 32], registry.clone())
        .await
        .unwrap()
        .0;
    let (carol, sealed) = Engine::create(platform.clone(), &[4; 32], registry.clone())
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "before").await;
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
    let made = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    let read = SpaceSnapshot::read(&made.signed, &space, &())
        .unwrap()
        .into_unverified();
    let thin = SpaceSnapshot {
        streams: Vec::new(),
        ..read
    };
    let thin = NewcomerSnapshot {
        signed: thin.sign(alice.signer()).unwrap(),
        objects: Vec::new(),
    };
    let order = if thin_first {
        [&thin, &made]
    } else {
        [&made, &thin]
    };
    for snapshot in order {
        alice
            .publish_newcomer_snapshot(&space, admitting, snapshot)
            .await
            .unwrap();
    }
    if by_message {
        carol
            .adopt_snapshot(space, &made.signed, made.parts())
            .await
            .unwrap();
    } else {
        carol.follow(space).await;
        let mut state = carol.lock().await;
        Engine::adopt_in(&mut state, space, &made.signed, made.parts())
            .await
            .unwrap();
    }
    append(&alice, space, &doc, " after").await;
    carry(&alice, &carol, space).await;
    assert_eq!(text(&carol, space, &doc).await, "before after");
    drop(carol);
    let carol = Engine::open(platform, &sealed, &[4; 32], registry)
        .await
        .unwrap();
    (
        text(&carol, space, &doc).await,
        carol
            .read(&space, crate::replica::Replica::snapshot_missing)
            .await
            .unwrap(),
    )
}

/// Whether Carol took her snapshot as a message, and so stored a copy
/// herself, or as a peer hands the object it fetched, and whichever of the
/// two snapshots Alice published first, Carol takes again the one she
/// adopted: the other leaves out the documents she holds.
#[tokio::test]
async fn a_newcomer_takes_again_the_snapshot_whose_documents_it_holds() {
    for by_message in [true, false] {
        for thin_first in [true, false] {
            assert_eq!(
                reopened(by_message, thin_first).await,
                ("before after".to_owned(), false),
                "as a message: {by_message}; the other published first: {thin_first}"
            );
        }
    }
}

/// Two newcomers admitted before either snapshot is made share a base, and
/// the second's snapshot hands every body key the first's does, from the
/// same sender: the first's qualifies for the second newcomer too. Each
/// holds both snapshots, the documents of its own only, and takes its own
/// again.
#[tokio::test]
async fn two_newcomers_at_one_base_each_take_their_own_again() {
    let registry = AdapterRegistry::with_builtins();
    let alice = Engine::create(Platform::memory(), &[1; 32], registry.clone())
        .await
        .unwrap()
        .0;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "before").await;
    let mut newcomers = Vec::new();
    for key in [4, 5] {
        let platform = Platform::memory();
        let (device, sealed) = Engine::create(platform.clone(), &[key; 32], registry.clone())
            .await
            .unwrap();
        let admitting = alice
            .grant_device(
                space,
                device.public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .unwrap();
        newcomers.push((device, sealed, platform, key, admitting));
    }
    let mut made = Vec::new();
    for (.., admitting) in &newcomers {
        made.push(alice.newcomer_snapshot(&space, *admitting).await.unwrap());
    }
    let mut published = Vec::new();
    for ((.., admitting), snapshot) in newcomers.iter().zip(&made) {
        let (locator, _) = alice
            .publish_newcomer_snapshot(&space, *admitting, snapshot)
            .await
            .unwrap();
        published.push(locator);
    }
    // One base; the second hands every body key the first does.
    let read: Vec<SpaceSnapshot> = made
        .iter()
        .map(|m| {
            SpaceSnapshot::read(&m.signed, &space, &())
                .unwrap()
                .into_unverified()
        })
        .collect();
    assert_eq!(read[0].base, read[1].base);
    assert!(
        read[0]
            .body_keys
            .iter()
            .all(|k| read[1].body_keys.contains(k))
    );
    for ((device, _, _, _, _), snapshot) in newcomers.iter().zip(&made) {
        device.follow(space).await;
        let mut state = device.lock().await;
        Engine::adopt_in(&mut state, space, &snapshot.signed, snapshot.parts())
            .await
            .unwrap();
    }
    append(&alice, space, &doc, " after").await;
    for (device, sealed, platform, key, _) in newcomers {
        device
            .ingest(space, alice.events(&space).await)
            .await
            .unwrap();
        // Both space snapshots arrive, not the other one's documents.
        for locator in &published {
            let bytes = alice.stored_object(&space, locator).await.unwrap();
            device.receive_object(space, locator, &bytes).await.unwrap();
        }
        assert_eq!(text(&device, space, &doc).await, "before after");
        drop(device);
        let device = Engine::open(platform, &sealed, &[key; 32], registry.clone())
            .await
            .unwrap();
        assert_eq!(text(&device, space, &doc).await, "before after", "{key}");
    }
}
