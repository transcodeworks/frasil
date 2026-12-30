//! The units that follow a device's key-set statement unit, its feature
//! statement unit and then its unit, when the device's last event before
//! them is a space event of the past of the checkpoint it follows
//! (crypto.md, 2.7 Key sets, "Its place in the chain"): the statement unit
//! takes that event as its `prev`, which may be any event, and the units
//! after it do not cite it, so that neither is `MixedCut` (roster.md, 3.15.1, "Mixed parents"; 3.15.7,
//! "Following").
//!
//! Names: Alice founds the space; Bob administers it for a while, then
//! writes in it; Carol writes in it.

use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::sync::Arc;

async fn device(clock: &Arc<ManualClock>, key: u8) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone());
    let (engine, _) = Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device");
    engine.set_checkpoint_policy(crate::CheckpointPolicy::MANUAL.forgetting(false));
    engine
}

/// `to` takes every event and object of `space` that `from` holds.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let _ = to.ingest(space, from.events(&space).await).await;
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &object).await;
        }
    }
}

async fn exchange(devices: &[&Engine], space: EventId) {
    for _ in 0..2 {
        for from in devices {
            for to in devices {
                if !std::ptr::eq(*from, *to) {
                    carry(from, to, space).await;
                }
            }
        }
    }
}

async fn write(device: &Engine, space: EventId, doc: &Opening, line: &str) -> EventId {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), line).unwrap();
        })
        .await
        .expect("a unit")
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    match device.document(&space, &doc.stream()).await {
        Ok(doc) => doc.get_text("body").to_string(),
        Err(_) => String::new(),
    }
}

/// The verdict on `id` at `device`: "Valid", or its class's name.
async fn class_of(device: &Engine, space: EventId, id: EventId) -> &'static str {
    device
        .read(&space, |r| match r.status(&id) {
            Some(status) => status
                .class()
                .map_or("Valid", frasil_base::errors::Class::name),
            None => "unjudged",
        })
        .await
        .unwrap()
}

/// Bob's only event in the space is a grant, signed before the space's
/// checkpoint, which he does not vote for. His first unit after the
/// checkpoint comes with his key-set and feature statement units: all
/// three are valid at every device, the two after the first cite no event
/// of the checkpoint's past, and its text shows everywhere.
#[tokio::test]
async fn a_first_unit_after_a_checkpoint_does_not_cite_the_writers_earlier_space_event() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = device(&clock, 1).await;
    let bob = device(&clock, 2).await;
    let carol = device(&clock, 3).await;
    let all = [&alice, &bob, &carol];
    let with = HistoryMode::WithHistory;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_administrator(space, bob.public_keys().clone(), 10, with, Via::Code)
        .await
        .unwrap();
    let note = alice.new_document().unwrap();
    write(&alice, space, &note, "start").await;
    exchange(&all[..2], space).await;
    bob.grant_device(
        space,
        carol.public_keys().clone(),
        Level::Write,
        with,
        Via::Code,
    )
    .await
    .unwrap();
    exchange(&all, space).await;
    let granted = bob
        .events(&space)
        .await
        .iter()
        .map(|signed| frasil_events::decode(signed).unwrap())
        .filter(|event| *event.author() == bob.device_id())
        .map(|event| (event.id(), event.kind()))
        .collect::<Vec<_>>();
    assert_eq!(granted.len(), 1, "Bob signed his grant only");
    let (grant, kind) = granted[0];
    assert_eq!(kind, frasil_events::kind::SPACE);

    // Bob administers no more, so the checkpoint waits for no vote of his.
    alice
        .set_level(space, MemberRef::device(bob.device_id()), Level::Write)
        .await
        .unwrap();
    exchange(&all, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    for _ in 0..3 {
        let _ = alice.acknowledge_checkpoint(space).await;
        exchange(&all, space).await;
    }
    for at in all {
        let in_effect = at.checkpoint_status(&space).await.unwrap().in_effect;
        assert!(in_effect.is_some(), "the checkpoint is in effect");
    }

    let unit = write(&bob, space, &note, " more").await;
    exchange(&all, space).await;
    let held = bob.events(&space).await;
    let event = |id: EventId| {
        held.iter()
            .map(|signed| frasil_events::decode(signed).unwrap())
            .find(|event| event.id() == id)
            .unwrap()
    };
    let unit_event = event(unit);
    // The unit follows his feature statement unit, which follows his
    // key-set statement unit (units.md, 3.11 "Feature statements").
    let features = event(
        unit_event
            .prev()
            .expect("the unit follows the feature statement unit"),
    );
    let statement = event(
        features
            .prev()
            .expect("the feature statement follows the key-set statement unit"),
    );
    assert_eq!(statement.prev(), Some(grant), "the statement unit's prev");
    for later in [&features, &unit_event] {
        assert!(
            !later.parents().contains(&grant),
            "neither cites an event of the checkpoint's past: {:?}",
            later.parents()
        );
    }
    for at in all {
        assert_eq!(class_of(at, space, statement.id()).await, "Valid");
        assert_eq!(class_of(at, space, features.id()).await, "Valid");
        assert_eq!(class_of(at, space, unit).await, "Valid");
        assert_eq!(text(at, space, &note).await, "start more");
    }
    // The next unit follows the first as any unit does.
    let next = write(&bob, space, &note, " and more").await;
    exchange(&all, space).await;
    for at in all {
        assert_eq!(class_of(at, space, next).await, "Valid");
        assert_eq!(text(at, space, &note).await, "start more and more");
    }
}
