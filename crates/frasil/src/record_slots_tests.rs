//! A checkpoint's record names each administrator's slot (roster.md, 2.8
//! The checkpoint record, key 13), and a replica checks the checkpoint's
//! cut against it (3.15.8, "Twins and the skeleton", step 9). A device
//! proposes no checkpoint whose record does not name the slots its cut
//! carries: one whose record names another slot for an administrator would
//! be void at every replica (`BadTwin`), and one whose record names none
//! would leave that administrator without a slot once it took effect.
//!
//! Names: Alice founds the space; Bob and Carol administer it.

use crate::CheckpointPolicy;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};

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
    let _ = to.ingest(space, from.events(&space).await).await;
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &object).await;
        }
    }
}

async fn exchange(all: &[&Engine], space: EventId) {
    for _ in 0..2 {
        for from in all {
            for to in all {
                if !std::ptr::eq(*from, *to) {
                    carry(from, to, space).await;
                }
            }
        }
    }
}

/// How many events `at` holds of `space`.
async fn held(at: &Engine, space: EventId) -> usize {
    at.events(&space).await.len()
}

async fn in_effect(at: &Engine, space: EventId) -> Option<EventId> {
    let status = at.checkpoint_status(&space).await.unwrap();
    status.in_effect.map(|id| EventId(*id.as_bytes()))
}

/// `by` proposes a checkpoint, everyone votes, and it is in effect at
/// every device.
async fn checkpoint(by: &Engine, all: &[&Engine], space: EventId) -> EventId {
    let c = by.propose_checkpoint(space).await.expect("proposes");
    for _ in 0..3 {
        exchange(all, space).await;
        for at in all {
            at.acknowledge_checkpoint(space).await.unwrap();
        }
    }
    exchange(all, space).await;
    for at in all {
        assert_eq!(in_effect(at, space).await, Some(c), "in effect");
    }
    c
}

/// Alice's space with Bob and Carol at `administer`, everyone enrolled,
/// and a first checkpoint in effect.
async fn after_a_checkpoint() -> (Engine, Engine, Engine, EventId) {
    let alice = device(1).await;
    let bob = device(2).await;
    let carol = device(3).await;
    let space = alice.create_space().await.unwrap();
    for (to, rank) in [(&bob, 10), (&carol, 5)] {
        alice
            .grant_administrator(
                space,
                to.public_keys().clone(),
                rank,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let all = [&alice, &bob, &carol];
    exchange(&all, space).await;
    for at in all {
        at.enrol(&space).await.unwrap();
    }
    exchange(&all, space).await;
    checkpoint(&alice, &all, space).await;
    (alice, bob, carol, space)
}

/// An administrator lowered and raised again after a checkpoint holds a
/// new slot, which the next record does not name. Neither it nor another
/// administrator proposes a checkpoint then, and nothing is signed; once
/// it is lowered, the next checkpoint takes effect.
#[tokio::test]
async fn no_checkpoint_is_proposed_over_an_administrator_raised_again_after_the_last() {
    let (alice, bob, carol, space) = after_a_checkpoint().await;
    let all = [&alice, &bob, &carol];
    let first = in_effect(&alice, space).await;
    let member = MemberRef::device(bob.device_id());
    alice.set_level(space, member, Level::Write).await.unwrap();
    exchange(&all, space).await;
    alice.raise(space, member, 10).await.unwrap();
    exchange(&all, space).await;
    let _ = bob.enrol(&space).await.unwrap();
    exchange(&all, space).await;

    for by in all {
        let before = held(by, space).await;
        assert!(
            by.propose_checkpoint(space).await.is_err(),
            "proposes nothing"
        );
        assert_eq!(held(by, space).await, before, "and signs nothing");
    }

    alice.set_level(space, member, Level::Write).await.unwrap();
    exchange(&all, space).await;
    let second = checkpoint(&alice, &all, space).await;
    assert_ne!(Some(second), first);
}

/// Before the first checkpoint the record reads the whole skeleton: an
/// administrator lowered and raised again checkpoints as any other.
#[tokio::test]
async fn an_administrator_raised_again_before_the_first_checkpoint_proposes_it() {
    let alice = device(1).await;
    let bob = device(2).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            10,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let all = [&alice, &bob];
    exchange(&all, space).await;
    bob.enrol(&space).await.unwrap();
    exchange(&all, space).await;
    let member = MemberRef::device(bob.device_id());
    alice.set_level(space, member, Level::Write).await.unwrap();
    exchange(&all, space).await;
    alice.raise(space, member, 10).await.unwrap();
    exchange(&all, space).await;
    let _ = bob.enrol(&space).await.unwrap();
    exchange(&all, space).await;
    checkpoint(&bob, &all, space).await;
}
