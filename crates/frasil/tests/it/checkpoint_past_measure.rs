//! What the units of a checkpoint's past cost a replica that keeps
//! everything, ignored by default. Run it with
//!
//! ```text
//! cargo test --release -p frasil --test it checkpoint_past_measure:: -- --ignored --nocapture
//! ```
//!
//! A writer granted after the first checkpoint writes `UNITS` units, and a
//! second checkpoint takes effect: each of those units is read in the
//! world of the first (roster.md, 3.15.5, "Verdicts"). Measured at the
//! administrator's device, which kept everything: opening it again, each
//! unit that arrives while the world is resumed, and each unit that
//! arrives while a third checkpoint waits for a vote, which judges the
//! whole view again. A writer granted before the first checkpoint, whose
//! units are read alike either way, is the baseline.
#![cfg(feature = "adapter-loro")]

use frasil::CheckpointPolicy;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::stream::Opening;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

const UNITS: usize = 2_000;
const SAMPLES: usize = 20;
const OPENS: usize = 7;

async fn create(platform: Platform, key: u8) -> (Engine, Vec<u8>) {
    let (device, sealed) = Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device");
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    (device, sealed.to_vec())
}

async fn grant(by: &Engine, space: EventId, to: &Engine, level: Level) {
    by.grant_device_at(
        space,
        to.public_keys().clone(),
        level,
        (level == Level::Administer).then_some(255),
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .expect("a grant");
}

/// The events `from` holds that `to` lacks, in `from`'s order.
async fn lacking(from: &Engine, to: &Engine, space: EventId) -> Vec<Vec<u8>> {
    let held: BTreeSet<EventId> = to
        .events(&space)
        .await
        .iter()
        .filter_map(|signed| frasil_events::decode(signed).ok().map(|e| e.id()))
        .collect();
    from.events(&space)
        .await
        .into_iter()
        .filter(|signed| {
            frasil_events::decode(signed).is_ok_and(|event| !held.contains(&event.id()))
        })
        .collect()
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let events = lacking(from, to, space).await;
    to.ingest(space, events).await.expect("ingested");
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

fn median(mut samples: Vec<Duration>) -> f64 {
    samples.sort_unstable();
    samples[samples.len() / 2].as_secs_f64() * 1000.0
}

/// The time `to` takes to take each of `SAMPLES` units of `from`, one by
/// one.
async fn per_unit(from: &Engine, to: &Engine, space: EventId, doc: &Opening) -> f64 {
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        write(from, space, doc, " y").await;
        let events = lacking(from, to, space).await;
        let started = Instant::now();
        to.ingest(space, events).await.expect("ingested");
        samples.push(started.elapsed());
    }
    median(samples)
}

#[tokio::test]
#[ignore = "a measurement"]
async fn units_between_two_checkpoints() {
    measure(false).await;
}

/// The same units, of a writer granted before the first checkpoint: what
/// the measure above compares with, the units' content being applied
/// either way.
#[tokio::test]
#[ignore = "a measurement"]
async fn units_of_a_writer_granted_before_the_first_checkpoint() {
    measure(true).await;
}

async fn measure(granted_before: bool) {
    let platform = Platform::memory();
    let (alice, sealed) = create(platform.clone(), 1).await;
    let (dave, _) = create(Platform::memory(), 4).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "0").await;
    if granted_before {
        grant(&alice, space, &dave, Level::Write).await;
    }
    alice.propose_checkpoint(space).await.unwrap();
    if !granted_before {
        grant(&alice, space, &dave, Level::Write).await;
    }
    carry(&alice, &dave, space).await;
    for _ in 0..UNITS {
        write(&dave, space, &doc, " x").await;
    }
    carry(&dave, &alice, space).await;
    alice.acknowledge_checkpoint(space).await.unwrap();
    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &dave, space).await;
    let shown = |device: &Engine| {
        let device = device.clone();
        let doc = doc.clone();
        async move {
            device
                .document(&space, &doc.stream())
                .await
                .map(|d| d.get_text("body").len_unicode())
                .unwrap_or_default()
        }
    };
    println!("characters shown: {}", shown(&alice).await);
    drop(alice);

    let mut opened = Vec::new();
    let mut alice = None;
    for _ in 0..OPENS {
        drop(alice.take());
        let started = Instant::now();
        let device = Engine::open(
            platform.clone(),
            &sealed,
            &[1; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        let _ = shown(&device).await;
        opened.push(started.elapsed());
        device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        alice = Some(device);
    }
    let alice = alice.expect("opened");
    let fastest = opened.iter().min().expect("opened").as_secs_f64() * 1000.0;
    println!("open: {:.1} ms, fastest {fastest:.1} ms", median(opened));
    println!(
        "a unit, world resumed: {:.2} ms",
        per_unit(&dave, &alice, space, &doc).await
    );

    // A third checkpoint waits for Bob's vote: each unit judges the whole
    // view again.
    let (bob, _) = create(Platform::memory(), 2).await;
    grant(&alice, space, &bob, Level::Administer).await;
    alice.acknowledge_checkpoint(space).await.unwrap();
    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &dave, space).await;
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert_eq!(status.pending.len(), 1, "the third waits for Bob");
    println!(
        "a unit, a checkpoint pending: {:.2} ms",
        per_unit(&dave, &alice, space, &doc).await
    );
}
