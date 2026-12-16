//! A checkpoint's verdict reached while the record of the checkpoint before
//! it was missing is not kept once that record is held (roster.md, 3.15.2).

use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::checkpoints::CheckpointPolicy;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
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

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await)
        .await
        .expect("ingested");
    for _ in 0..4 {
        for locator in to.missing_objects(&space).await {
            if let Some(stored) = from.stored_object(&space, &locator).await {
                let _ = to.receive_object(space, &locator, &stored).await;
            }
        }
    }
}

async fn both(a: &Engine, b: &Engine, space: EventId) {
    carry(a, b, space).await;
    carry(b, a, space).await;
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

/// The checkpoints in effect, the checkpoints judged bad, `member`'s level,
/// and the document's text.
async fn shown(
    device: &Engine,
    space: EventId,
    doc: &Opening,
    member: &Engine,
) -> (Vec<EventId>, usize, Option<Level>, String) {
    let member = member.device_id();
    let (chain, bad, level) = device
        .read(&space, |r| {
            (
                r.checkpoints.facts.chain.clone(),
                r.checkpoints.facts.bad.len(),
                r.level_of(&member),
            )
        })
        .await
        .expect("a replica");
    let text = device
        .document(&space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_default();
    (chain, bad, level, text)
}

/// A reader holds every event, and the records of three checkpoints arrive
/// with the first one last: until it does, the second is held and the
/// third, judged on a predecessor not yet valid, reads as bad.
#[tokio::test]
async fn a_checkpoint_is_judged_again_once_the_record_before_its_predecessor_is_held() {
    let (alice, bob, carol) = (device(1).await, device(2).await, device(3).await);
    let (member, reader) = (device(4).await, device(5).await);
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "0").await;
    grant(&alice, space, &bob, Level::Administer).await;
    for device in [&carol, &member, &reader] {
        grant(&alice, space, device, Level::Write).await;
    }
    both(&alice, &bob, space).await;

    let mut checkpoints = Vec::new();
    for n in 1..=3 {
        for device in [&alice, &bob] {
            // Nothing to acknowledge before the first checkpoint.
            device.acknowledge_checkpoint(space).await.ok();
            both(&alice, &bob, space).await;
        }
        if n == 3 {
            // An edit the third checkpoint leaves out, and a removal beside
            // it: what a reader without the third shows otherwise.
            both(&alice, &carol, space).await;
            write(&carol, space, &doc, " late").await;
            bob.remove(space, MemberRef::device(member.device_id()))
                .await
                .unwrap();
        }
        checkpoints.push(alice.propose_checkpoint(space).await.unwrap());
        both(&alice, &bob, space).await;
        bob.acknowledge_checkpoint(space).await.unwrap();
        both(&alice, &bob, space).await;
        write(&alice, space, &doc, &format!(" a{n}")).await;
    }
    both(&carol, &alice, space).await;
    both(&alice, &bob, space).await;
    let expected = shown(&alice, space, &doc, &member).await;
    assert_eq!(expected.0, checkpoints, "each took effect at Alice");

    reader.follow(space).await;
    reader
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    let parts = alice
        .read(&space, |r| r.checkpoints.facts.parts.clone())
        .await
        .unwrap();
    for c in [checkpoints[1], checkpoints[2], checkpoints[0]] {
        let locator = parts[&c].locator;
        let stored = alice.stored_object(&space, &locator).await.unwrap();
        reader
            .receive_object(space, &locator, &stored)
            .await
            .unwrap();
    }
    assert_eq!(shown(&reader, space, &doc, &member).await, expected);
}
