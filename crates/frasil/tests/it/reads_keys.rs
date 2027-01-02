//! A key that arrives after the units it opens: a person's new device holds
//! a document's units it cannot read, then a member's delivery, an event of
//! no stream, makes them readable. An observed read of the document, and the
//! space's change feed, follow it.
#![cfg(feature = "adapter-loro")]

use frasil::advanced::maintenance::Maintained;
use frasil::advanced::platform::ManualClock;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil::{Device, Options, SpaceId, Status, StreamId};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use std::sync::Arc;
use std::time::Duration;

async fn engine(clock: &Arc<ManualClock>) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone());
    Engine::create(platform, &[7; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device")
        .0
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.ingest(space, from.events(&space).await).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_arrives_after_its_units_wakes_observers_and_feeds() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = engine(&clock).await;
    let bob = engine(&clock).await;
    let phone_engine = engine(&clock).await;
    let space = alice.create_space().await.unwrap();
    let person = bob.make_person(&[7; 32]).await.unwrap().person;
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    alice
        .grant_person(
            space,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice.publish_list(space, &person).await.unwrap();
    let doc = alice.new_document().unwrap();
    alice
        .edit_document(space, &doc, |d| {
            d.get_text("body").insert(0, "for bob").unwrap();
        })
        .await
        .unwrap();

    let (keys, proof) = phone_engine.list_keys(&person, &bob.device_id());
    bob.add_device(keys, proof).await.unwrap();
    phone_engine
        .adopt_person(person, bob.list_events(&person).await, &[7; 32])
        .await
        .unwrap();
    phone_engine.follow(space).await;
    let phone = Device::from_engine(phone_engine.clone(), Options::new()).unwrap();
    let phone_space = phone.space(SpaceId::from_bytes(space.0)).await.unwrap();
    let id = StreamId::from_bytes(doc.stream());
    let mut text = phone_space
        .observe(move |space| async move { space.document(id).await?.text("body").await });
    let mut changes = phone_space.changes();

    // The first batch: the document's units, which the phone cannot read.
    carry(&alice, &phone_engine, space).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_ne!(text.get().status, Status::Ready, "nothing to read yet");

    // A later batch: the delivery, an event of no stream.
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    let delivered = loop {
        let done = alice.maintain(space).await.unwrap();
        if done != Maintained::default() {
            break done;
        }
        clock.advance(1);
    };
    assert!(delivered.delivery.is_some(), "{delivered:?}");
    // What the first batch brought, seen by the feed before the delivery.
    while tokio::time::timeout(Duration::from_millis(100), changes.next())
        .await
        .is_ok()
    {}
    carry(&alice, &phone_engine, space).await;

    let read = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let now = text.get();
            if now.status == Status::Ready {
                break now.value.unwrap();
            }
            text.changed().await.unwrap();
        }
    })
    .await
    .expect("the observer reads again once the key arrives");
    assert_eq!(*read, "for bob");

    let change = tokio::time::timeout(Duration::from_secs(10), changes.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(change.space_events || change.members, "{change:?}");
}

/// Runs a device's maintenance until it makes a delivery, with the clock
/// moving: what it delivered.
#[cfg(feature = "adapter-blobs")]
async fn delivered(device: &Engine, clock: &ManualClock, space: EventId) -> Maintained {
    for _ in 0..600 {
        let done = device.maintain(space).await.unwrap();
        if done.delivery.is_some() {
            return done;
        }
        clock.advance(1);
    }
    panic!("no delivery");
}

/// A blob whose unit reached a person's new device before the key it is
/// sealed under: the phone knows the stream, from a delivery of the key
/// before, and Alice rotated the space's key and put the blob before she
/// knew of the phone. It waits for the key, and connecting changes
/// nothing, until her delivery opens the unit; with the bytes carried too,
/// the blob is here.
#[cfg(feature = "adapter-blobs")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blob_waits_for_its_key_then_is_here() {
    use frasil::Availability;
    use frasil_space::MemberRef;

    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = engine(&clock).await;
    let bob = engine(&clock).await;
    let carol = engine(&clock).await;
    let phone_engine = engine(&clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            carol.public_keys().clone(),
            Level::Write,
            None,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let person = bob.make_person(&[7; 32]).await.unwrap().person;
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    alice
        .grant_person(
            space,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice.publish_list(space, &person).await.unwrap();
    let alices = Device::from_engine(alice.clone(), Options::new()).unwrap();
    let alices_space = alices.space(SpaceId::from_bytes(space.0)).await.unwrap();
    let files = alices_space.create_blobs().unwrap();
    let before = files
        .put(Some("before"), b"under the first key")
        .await
        .unwrap();

    // Bob's phone, and his own device's delivery of the key it holds.
    let (keys, proof) = phone_engine.list_keys(&person, &bob.device_id());
    bob.add_device(keys, proof).await.unwrap();
    phone_engine
        .adopt_person(person, bob.list_events(&person).await, &[7; 32])
        .await
        .unwrap();
    phone_engine.follow(space).await;
    bob.follow(space).await;
    carry(&alice, &bob, space).await;
    delivered(&bob, &clock, space).await;
    carry(&bob, &phone_engine, space).await;
    let phone = Device::from_engine(phone_engine.clone(), Options::new()).unwrap();
    let phone_space = phone.space(SpaceId::from_bytes(space.0)).await.unwrap();
    let phones_files = phone_space.blobs(files.id()).await.unwrap();
    assert_eq!(
        phones_files.availability(before).await.unwrap(),
        Availability::NoSource,
        "opened, and nothing is connected that could send the bytes"
    );

    // Alice removes Carol, which rotates the space's key, and puts a blob
    // under the new key, sealed to the devices she knows.
    alice
        .remove(space, MemberRef::device(carol.device_id()))
        .await
        .unwrap();
    let id = files
        .put(Some("after"), b"under the second key")
        .await
        .unwrap();
    carry(&alice, &phone_engine, space).await;
    assert_eq!(
        phones_files.availability(id).await.unwrap(),
        Availability::KeyPending
    );

    // Alice learns of the phone, and delivers; then the blob's bytes.
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    delivered(&alice, &clock, space).await;
    carry(&alice, &phone_engine, space).await;
    assert_eq!(
        phones_files.availability(id).await.unwrap(),
        Availability::NoSource,
        "opened, and nothing is connected that could send the bytes"
    );
    let locator = files.info(id).await.unwrap().object;
    let stored = alice.stored_object(&space, &locator).await.unwrap();
    phone_engine
        .receive_object(space, &locator, &stored)
        .await
        .unwrap();
    assert_eq!(
        phones_files.availability(id).await.unwrap(),
        Availability::Here
    );
}
