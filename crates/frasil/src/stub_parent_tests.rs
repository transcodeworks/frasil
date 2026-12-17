//! A newcomer admitted from the checkpoint holds the units before its base
//! as stubs (units.md, "A base"). A grant that cites one of them, a writer's
//! unit after the checkpoint, as a parent other than its `prev`, follows the
//! checkpoint by the cuts the stub carries (roster.md, 3.15.1 What follows a
//! checkpoint): it is valid at the newcomer, as at the administrator that
//! holds the unit. A verdict the `event` record keeps is a cache
//! (at-rest.md, the `event` table): one that says `MixedCut` is judged
//! again when the device opens.

use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::checkpoints::CheckpointPolicy;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_store::TableValue;
use frasil_store::tables::{EventState, Table};
use frasil_units::stream::Opening;

async fn device(key: u8) -> Engine {
    let (device, _) = Engine::create(
        Platform::memory(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device");
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await)
        .await
        .expect("ingested");
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &stored)
                .await
                .expect("an object");
        }
    }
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

async fn class(device: &Engine, space: EventId, id: EventId) -> Option<&'static str> {
    device
        .read(&space, |r| r.status(&id).copied())
        .await
        .ok()
        .flatten()
        .and_then(|status| status.class())
        .map(frasil_base::errors::Class::name)
}

#[tokio::test]
async fn a_grant_citing_a_unit_the_newcomer_holds_as_a_stub_is_valid_there_and_after_it_opens() {
    let alice = device(1).await;
    let carol = device(3).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "before").await;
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
    carry(&alice, &carol, space).await;
    let c = alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &carol, space).await;

    // Carol edits after the checkpoint, and Alice holds the edit.
    write(&carol, space, &doc, ", after").await;
    carry(&carol, &alice, space).await;
    assert_eq!(text(&alice, space, &doc).await, "before, after");
    let carols_unit = carol
        .events(&space)
        .await
        .iter()
        .filter_map(|signed| frasil_events::decode(signed).ok())
        .filter(|event| {
            event.kind() == frasil_events::kind::UNIT && *event.author() == carol.device_id()
        })
        .map(|event| event.id())
        .next_back()
        .unwrap();

    // Alice admits Bob from now on: her grant cites Carol's unit.
    let platform = Platform::memory();
    let registry = AdapterRegistry::with_builtins();
    let (bob, sealed) = Engine::create(platform.clone(), &[2; 32], registry.clone())
        .await
        .unwrap();
    bob.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    let admitting = alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let grant = alice
        .read(&space, |r| r.event(admitting).cloned())
        .await
        .unwrap()
        .unwrap();
    assert!(grant.parents().contains(&carols_unit));
    assert_ne!(grant.prev(), Some(carols_unit));

    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    bob.follow(space).await;
    bob.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    let served: Vec<Vec<u8>> = alice
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| {
            frasil_events::decode(signed).is_ok_and(|event| {
                event.id() == space
                    || event.id() == c
                    || (event.kind() != frasil_events::kind::UNIT && !event.cuts().is_empty())
                    || event.kind() == frasil_events::kind::STORAGE
            })
        })
        .collect();
    bob.ingest(space, served).await.unwrap();
    for _ in 0..8 {
        let wanted = bob.read(&space, |r| r.wanted()).await.unwrap();
        if wanted.is_empty() {
            break;
        }
        bob.take_truncated(space, &wanted).await.unwrap();
    }
    for locator in bob.missing_objects(&space).await {
        if let Some(stored) = alice.stored_object(&space, &locator).await {
            bob.receive_object(space, &locator, &stored).await.unwrap();
        }
    }
    let stubbed = bob
        .read(&space, |r| {
            let log = r.log().unwrap();
            log.event(carols_unit).is_none() && log.stub(carols_unit).is_some()
        })
        .await
        .unwrap();
    assert!(stubbed, "Bob holds Carol's unit as a stub of his base");
    assert_eq!(class(&alice, space, admitting).await, None);
    assert_eq!(class(&bob, space, admitting).await, None, "valid at Bob");
    let me = MemberRef::device(bob.device_id());
    assert!(bob.read(&space, |r| r.roster().is_in(&me)).await.unwrap());
    assert_eq!(text(&bob, space, &doc).await, "before, after");

    // A record that kept `MixedCut` for the grant, as a device that judged
    // it so wrote it, is a cache: the device judges the grant again when it
    // opens.
    {
        let mut state = bob.lock().await;
        let Some(TableValue::Event(mut record)) = state
            .vault
            .get(&space.0, Table::Event, &admitting.0)
            .await
            .unwrap()
        else {
            panic!("the grant's record");
        };
        record.state = EventState::Refused;
        record.class = Some("MixedCut".to_owned());
        let mut batch = crate::at_rest::Batch::default();
        state
            .vault
            .put(
                &mut batch,
                &space.0,
                Table::Event,
                &admitting.0,
                &TableValue::Event(record),
            )
            .unwrap();
        state.vault.commit(batch).await.unwrap();
        let Some(TableValue::Event(record)) = state
            .vault
            .get(&space.0, Table::Event, &admitting.0)
            .await
            .unwrap()
        else {
            panic!("the grant's record");
        };
        assert_eq!(record.class.as_deref(), Some("MixedCut"), "at rest");
    }
    drop(bob);
    let bob = Engine::open(platform, &sealed, &[2; 32], registry)
        .await
        .unwrap();
    assert_eq!(
        class(&bob, space, admitting).await,
        None,
        "valid on opening"
    );
    assert!(bob.read(&space, |r| r.roster().is_in(&me)).await.unwrap());
    assert_eq!(text(&bob, space, &doc).await, "before, after");
}
