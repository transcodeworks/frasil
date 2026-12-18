//! A space's first checkpoint that every device judges void
//! (`BadCheckpoint`, roster.md, 3.15.2), with a member removed after it.
//! Nothing is in effect and nothing waits, so no vote settles anything:
//! the view counts what follows the void checkpoint (3.15.5, "Verdicts"),
//! and the removed member is out of the member list, the levels and the
//! keys at once.

use crate::CheckpointPolicy;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::checkpoints::SHORT_RECORD;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::collections::BTreeSet;

async fn device(key: u8) -> Engine {
    let (device, _) = Engine::create(
        Platform::memory(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &object).await.unwrap();
        }
    }
}

async fn write(device: &Engine, space: EventId, doc: &Opening, line: &str) {
    device
        .edit_document(space, doc, |doc| {
            doc.get_text("body").insert(0, line).unwrap();
        })
        .await
        .unwrap();
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    match device.document(&space, &doc.stream()).await {
        Ok(doc) => doc.get_text("body").to_string(),
        Err(_) => String::new(),
    }
}

/// Whether `at` holds `who` out: no member, no level, and a state to seal
/// under that no wrap of the events `at` holds gives `who`.
async fn holds_out(at: &Engine, space: EventId, who: &Engine) -> bool {
    let id = who.device_id();
    let (member, level, state) = at
        .read(&space, |replica| {
            let member = replica
                .roster()
                .members_in()
                .any(|(member, _)| *member == MemberRef::device(id));
            let state: Vec<EventId> = replica
                .current()
                .map(|state| state.ids().to_vec())
                .unwrap_or_default();
            (member, replica.level_of(&id), state)
        })
        .await
        .unwrap();
    let given = who.states_wrapped_for_me(&space, &at.events(&space).await);
    let single: BTreeSet<EventId> = given
        .iter()
        .filter(|set| set.ids().len() == 1)
        .map(|set| set.ids()[0])
        .collect();
    let wrapped = given.iter().any(|set| set.ids() == state.as_slice())
        || state.iter().all(|id| single.contains(id));
    !member && level.is_none() && !state.is_empty() && !wrapped
}

#[tokio::test]
async fn a_member_removed_after_a_void_first_checkpoint_reads_nothing_more() {
    let alice = device(1).await;
    let bob = device(2).await;
    let carol = device(3).await;
    let space = alice.create_space().await.unwrap();
    for (to, level) in [(&bob, Level::Write), (&carol, Level::Administer)] {
        let keys = to.public_keys().clone();
        let history = HistoryMode::WithHistory;
        match level {
            Level::Administer => alice
                .grant_administrator(space, keys, 10, history, Via::Code)
                .await
                .unwrap(),
            _ => alice
                .grant_device(space, keys, level, history, Via::Code)
                .await
                .unwrap(),
        };
    }
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "before ").await;
    for other in [&bob, &carol] {
        carry(&alice, other, space).await;
    }
    SHORT_RECORD.lock().unwrap().insert(alice.device_id());
    let checkpoint = alice.propose_checkpoint(space).await;
    SHORT_RECORD.lock().unwrap().remove(&alice.device_id());
    let checkpoint = checkpoint.unwrap();
    let removal = alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, space).await;
    for (name, at) in [("Alice", &alice), ("Carol", &carol)] {
        let status = at.checkpoint_status(&space).await.unwrap();
        assert!(
            status.bad.iter().any(|c| *c.as_bytes() == checkpoint.0),
            "{name}: {status:?}"
        );
        assert!(status.in_effect.is_none() && status.pending.is_empty());
        let valid = at
            .read(&space, |replica| {
                replica.status(&removal).is_some_and(|s| s.is_valid())
            })
            .await
            .unwrap();
        assert!(valid, "{name}");
        assert!(holds_out(at, space, &bob).await, "{name}");
        write(at, space, &doc, &format!("SECRET-{name} ")).await;
        carry(at, &bob, space).await;
    }
    carry(&carol, &alice, space).await;
    carry(&alice, &carol, space).await;
    for (name, at) in [("Alice", &alice), ("Carol", &carol)] {
        let read = text(at, space, &doc).await;
        assert!(
            read.contains("SECRET-Alice") && read.contains("SECRET-Carol"),
            "{name} reads {read}"
        );
    }
    assert!(!text(&bob, space, &doc).await.contains("SECRET"));
}
