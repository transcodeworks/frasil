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

/// Whether `at` holds `who` at `level` in `space`.
async fn level_of(at: &Engine, space: EventId, who: &Engine) -> Option<Level> {
    let id = who.device_id();
    at.read(&space, |replica| replica.level_of(&id))
        .await
        .unwrap()
}

/// Whether `event` is valid at `at`.
async fn valid(at: &Engine, space: EventId, event: EventId) -> bool {
    at.read(&space, |replica| {
        replica
            .status(&event)
            .is_some_and(frasil_space::Status::is_valid)
    })
    .await
    .unwrap()
}

/// `by` proposes a checkpoint as a client without the rule of roster.md,
/// 3.15.7, "A record that leaves out an administrator's slot", would.
async fn propose_leaving_slots_out(by: &Engine, space: EventId) -> EventId {
    crate::checkpoints::LEAVES_SLOTS_OUT
        .lock()
        .unwrap()
        .insert(by.device_id());
    let proposed = by.propose_checkpoint(space).await;
    crate::checkpoints::LEAVES_SLOTS_OUT
        .lock()
        .unwrap()
        .remove(&by.device_id());
    proposed.expect("proposes")
}

/// The administrators `at` reports that the pending checkpoint `c` leaves
/// out the slots of.
async fn left_out(at: &Engine, space: EventId, c: EventId) -> Vec<crate::MemberId> {
    at.checkpoint_status(&space)
        .await
        .unwrap()
        .pending
        .into_iter()
        .find(|pending| pending.id == crate::CheckpointId::from_bytes(c.0))
        .map(|pending| pending.slots_left_out)
        .unwrap_or_default()
}

/// After a checkpoint, Alice admits Dave as an administrator, and he
/// enrols. A checkpoint whose record gives Dave no slot entry, signed by a
/// client without the rule, waits for Bob, Carol and Dave: none of them
/// votes for it, each reports Dave as the administrator it leaves out, and
/// it never takes effect. A removal of Dave by Bob, who does not follow it,
/// stands; the checkpoint still waits for Bob after it, and each still
/// reports Dave.
#[tokio::test]
async fn no_vote_is_given_for_a_checkpoint_whose_record_leaves_out_an_administrators_slot() {
    let (alice, bob, carol, space) = after_a_checkpoint().await;
    let dave = device(204).await;
    let first = in_effect(&alice, space).await;
    alice
        .grant_administrator(
            space,
            dave.public_keys().clone(),
            7,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let all = [&alice, &bob, &carol, &dave];
    exchange(&all, space).await;
    dave.enrol(&space).await.unwrap();
    exchange(&all, space).await;

    let c = propose_leaving_slots_out(&alice, space).await;
    for _ in 0..3 {
        exchange(&all, space).await;
        for at in [&bob, &carol, &dave] {
            assert_eq!(at.acknowledge_checkpoint(space).await.unwrap(), None);
        }
    }
    exchange(&all, space).await;
    let id = crate::CheckpointId::from_bytes(c.0);
    for at in all {
        assert_eq!(in_effect(at, space).await, first, "it never takes effect");
        assert_eq!(
            left_out(at, space, c).await,
            vec![crate::MemberId::device(dave.device_id())]
        );
    }
    for at in [&bob, &carol, &dave] {
        let status = at.checkpoint_status(&space).await.unwrap();
        assert_ne!(status.following, Some(id), "it does not follow it");
        let waiting = status
            .pending
            .iter()
            .find(|pending| pending.id == id)
            .expect("it waits");
        assert!(
            waiting
                .waiting_for
                .contains(&crate::MemberId::device(at.device_id())),
            "and waits for this device"
        );
    }

    let removal = bob
        .remove(space, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    exchange(&all, space).await;
    for at in [&alice, &bob, &carol] {
        assert!(valid(at, space, removal).await, "the removal stands");
        assert_eq!(level_of(at, space, &dave).await, None);
        assert_eq!(in_effect(at, space).await, first);
        let status = at.checkpoint_status(&space).await.unwrap();
        let waiting = status
            .pending
            .iter()
            .find(|pending| pending.id == id)
            .expect("it still waits");
        assert!(
            waiting
                .waiting_for
                .contains(&crate::MemberId::device(bob.device_id())),
            "the removal is no vote"
        );
        assert_eq!(
            waiting.slots_left_out,
            vec![crate::MemberId::device(dave.device_id())],
            "read from the record, not from the roster"
        );
    }
}

/// Alice's checkpoint, signed by a client without the rule, waits for
/// Dave, an administrator admitted after the last checkpoint, and its
/// record gives him no slot entry. Alice follows it. She neither removes
/// Dave, nor lowers him, nor marks him dormant while it waits, and nothing
/// is signed; Dave votes for none of it, and it does not take effect.
#[tokio::test]
async fn an_administrator_a_followed_checkpoint_leaves_without_a_slot_is_not_lowered_while_it_waits()
 {
    let alice = device(201).await;
    let dave = device(204).await;
    let space = alice.create_space().await.unwrap();
    let all = [&alice, &dave];
    let first = checkpoint(&alice, &[&alice], space).await;
    alice
        .grant_administrator(
            space,
            dave.public_keys().clone(),
            10,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    exchange(&all, space).await;
    dave.enrol(&space).await.unwrap();
    exchange(&all, space).await;

    let c = propose_leaving_slots_out(&alice, space).await;
    exchange(&all, space).await;
    assert_eq!(dave.acknowledge_checkpoint(space).await.unwrap(), None);
    exchange(&all, space).await;
    let id = crate::CheckpointId::from_bytes(c.0);
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert_eq!(status.following, Some(id), "Alice follows her own");
    assert_eq!(in_effect(&alice, space).await, Some(first));
    assert_eq!(
        left_out(&alice, space, c).await,
        vec![crate::MemberId::device(dave.device_id())]
    );

    let member = MemberRef::device(dave.device_id());
    let before = held(&alice, space).await;
    for refused in [
        alice.remove(space, member).await,
        alice.set_level(space, member, Level::Write).await,
        alice.set_dormant(space, member, true).await.map(|_| space),
    ] {
        assert!(
            matches!(refused, Err(crate::Error::NotAllowed(why)) if why.contains("while that checkpoint waits")),
            "{refused:?}"
        );
    }
    assert_eq!(held(&alice, space).await, before, "nothing is signed");
    exchange(&all, space).await;
    for at in all {
        assert_eq!(in_effect(at, space).await, Some(first), "it still waits");
        assert_eq!(
            level_of(at, space, &dave).await,
            Some(Level::Administer),
            "Dave administers"
        );
    }
}
