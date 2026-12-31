//! A checkpoint's record names each administrator's slot (roster.md, 2.8
//! The checkpoint record, key 13), and a replica checks the checkpoint's
//! cut against it (3.15.8, "Twins and the skeleton", step 9). A device
//! writes the record in the second form with feature 4 when the first form
//! would not name the slots its cut carries (3.15.7, "The form of a
//! proposal"), and the next one in the first form again. A record a client
//! without that rule writes in the first form, leaving an administrator
//! without a slot, is voted for as any other, and that administrator takes
//! its slot back with the next checkpoint (3.15.7, "Repair").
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

/// The features the record of checkpoint `c` uses, as `at` read it.
async fn uses(at: &Engine, space: EventId, c: EventId) -> Vec<u16> {
    at.read(&space, |replica| {
        replica
            .checkpoints
            .records
            .get(&c)
            .map(|record| record.uses.clone())
    })
    .await
    .unwrap()
    .expect("the record is read")
}

/// The slot entry the record of checkpoint `c` gives `who`, as `at` read it.
async fn slot_entry(
    at: &Engine,
    space: EventId,
    c: EventId,
    who: &Engine,
) -> Option<frasil_space::checkpoint_record::SlotEntry> {
    let member = MemberRef::device(who.device_id());
    at.read(&space, move |replica| {
        replica
            .checkpoints
            .records
            .get(&c)
            .and_then(|record| record.entry(&member).and_then(|entry| entry.slot.clone()))
    })
    .await
    .unwrap()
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

/// `by` grants `to` administer at `rank`.
async fn grant_at(by: &Engine, to: &Engine, space: EventId, rank: u8) {
    by.grant_administrator(
        space,
        to.public_keys().clone(),
        rank,
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .unwrap();
}

/// The pending checkpoint `c` as `at` reports it.
async fn pending(at: &Engine, space: EventId, c: EventId) -> crate::PendingCheckpoint {
    at.checkpoint_status(&space)
        .await
        .unwrap()
        .pending
        .into_iter()
        .find(|p| p.id == crate::CheckpointId::from_bytes(c.0))
        .expect("pending")
}

/// How an administrator comes to hold a slot after a checkpoint that the
/// first form after it would not name (roster.md, 3.15.7, "The form of a
/// proposal").
#[derive(Clone, Copy, Debug)]
enum Shape {
    /// Admitted after the checkpoint, and enrolled.
    Admitted,
    /// Admitted before it, and enrolled only after it.
    Enrolled,
    /// Lowered after it and raised to `administer` again, and enrolled in
    /// the new slot.
    Raised,
}

/// Alice and Bob administer the space; Dave takes a slot in `shape` after
/// a checkpoint. The next checkpoint is in the second form with feature 4,
/// names the slot Dave holds, and takes effect; the one after it is in the
/// first form again.
async fn the_next_record_names_a_slot_made_after_a_checkpoint(shape: Shape) {
    let alice = device(1).await;
    let bob = device(2).await;
    let dave = device(204).await;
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
    if !matches!(shape, Shape::Admitted) {
        grant_at(&alice, &dave, space, 7).await;
    }
    let all = [&alice, &bob, &dave];
    // Dave hears of the space before the first checkpoint only when he
    // enrols before it.
    let before: &[&Engine] = if matches!(shape, Shape::Raised) {
        &all
    } else {
        &all[..2]
    };
    exchange(before, space).await;
    bob.enrol(&space).await.unwrap();
    if matches!(shape, Shape::Raised) {
        dave.enrol(&space).await.unwrap();
    }
    exchange(before, space).await;
    let first = if matches!(shape, Shape::Admitted) {
        checkpoint(&alice, before, space).await
    } else {
        checkpoint(&alice, &all, space).await
    };

    match shape {
        Shape::Admitted => {
            grant_at(&alice, &dave, space, 7).await;
            exchange(&all, space).await;
        }
        Shape::Enrolled => {}
        Shape::Raised => {
            let member = MemberRef::device(dave.device_id());
            alice.set_level(space, member, Level::Write).await.unwrap();
            exchange(&all, space).await;
            alice.raise(space, member, 7).await.unwrap();
            exchange(&all, space).await;
        }
    }
    dave.enrol(&space).await.unwrap();
    exchange(&all, space).await;
    if matches!(shape, Shape::Enrolled) {
        assert!(
            slot_entry(&alice, space, first, &dave)
                .await
                .is_some_and(|entry| entry.pseudonym.is_empty()),
            "the first cut carries Dave's slot with no pseudonym"
        );
    }

    let second = checkpoint(&alice, &all, space).await;
    assert_ne!(second, first);
    assert_eq!(
        uses(&alice, space, second).await,
        vec![4],
        "the second form"
    );
    let slot = slot_of(&dave, space).await.expect("Dave holds a slot");
    let named = slot_entry(&alice, space, second, &dave)
        .await
        .expect("Dave's slot is named");
    assert_eq!(
        (named.commitment, named.maker),
        (slot.reference.commitment, slot.maker),
        "the slot he holds"
    );
    let third = checkpoint(&bob, &all, space).await;
    assert!(
        uses(&alice, space, third).await.is_empty(),
        "the first form again"
    );
}

#[tokio::test]
async fn an_administrator_admitted_after_the_last_checkpoint_is_named_by_a_record_in_the_second_form()
 {
    the_next_record_names_a_slot_made_after_a_checkpoint(Shape::Admitted).await;
}

#[tokio::test]
async fn an_administrator_enrolled_after_the_last_checkpoint_is_named_by_a_record_in_the_second_form()
 {
    the_next_record_names_a_slot_made_after_a_checkpoint(Shape::Enrolled).await;
}

#[tokio::test]
async fn an_administrator_raised_again_after_the_last_checkpoint_is_named_by_a_record_in_the_second_form()
 {
    the_next_record_names_a_slot_made_after_a_checkpoint(Shape::Raised).await;
}

/// The administrator slot `at` holds in its view, if any.
async fn slot_of(at: &Engine, space: EventId) -> Option<frasil_peers::body::SlotId> {
    let me = at.device_id();
    at.read(&space, move |replica| {
        replica.slot_of(&me).map(|info| info.slot)
    })
    .await
    .unwrap()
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

/// `by` proposes a checkpoint in the first form, as a client without the
/// rule of roster.md, 3.15.7, "The form of a proposal", would.
async fn propose_leaving_slots_out(by: &Engine, space: EventId) -> EventId {
    by.propose_in_the_first_form(true);
    let proposed = by.propose_checkpoint(space).await;
    by.propose_in_the_first_form(false);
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
/// client without the rule, waits for Bob, Carol and Dave: each reports
/// Dave as the administrator it leaves out, votes for it, and it takes
/// effect. Dave, who holds no slot in its world, checkpoints next, in the
/// second form, signed by the pseudonym its cut enrols in his slot: his
/// record entry names that slot, everyone votes, and Dave administers with
/// a slot again: Bob removes him with a twin, and the removal stands.
#[tokio::test]
async fn an_administrator_a_checkpoint_leaves_without_a_slot_takes_it_back_with_the_next() {
    let (alice, bob, carol, space) = after_a_checkpoint().await;
    let dave = device(204).await;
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
    let slot = slot_of(&dave, space).await.expect("Dave holds a slot");

    let c = propose_leaving_slots_out(&alice, space).await;
    exchange(&all, space).await;
    for at in all {
        assert_eq!(
            left_out(at, space, c).await,
            vec![crate::MemberId::device(dave.device_id())]
        );
    }
    for _ in 0..3 {
        exchange(&all, space).await;
        for at in all {
            at.acknowledge_checkpoint(space).await.unwrap();
        }
    }
    exchange(&all, space).await;
    for at in all {
        assert_eq!(in_effect(at, space).await, Some(c), "it takes effect");
    }
    assert!(slot_entry(&alice, space, c, &dave).await.is_none());
    assert!(
        slot_of(&dave, space).await.is_none(),
        "Dave holds no slot in its world"
    );

    let repair = checkpoint(&dave, &all, space).await;
    assert_eq!(uses(&alice, space, repair).await, vec![4]);
    let named = slot_entry(&alice, space, repair, &dave)
        .await
        .expect("his slot is named");
    assert_eq!(
        (named.commitment, named.maker),
        (slot.reference.commitment, slot.maker),
        "the slot its cut carried"
    );
    let removal = bob
        .remove(space, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    exchange(&all, space).await;
    for at in [&alice, &bob, &carol] {
        assert!(valid(at, space, removal).await, "the removal stands");
        assert_eq!(level_of(at, space, &dave).await, None);
    }
}

/// Alice's checkpoint, signed by a client without the rule, waits for
/// Dave, an administrator admitted after the last checkpoint, and its
/// record gives him no slot entry. Alice follows it. A removal or demotion
/// of Dave would need a twin there that no slot passes, so she signs
/// neither while it waits, and nothing is signed. She marks him dormant,
/// which excuses him: the checkpoint takes effect, Dave takes his slot
/// back with the next one, and Alice then removes him.
#[tokio::test]
async fn an_administrator_a_followed_checkpoint_leaves_without_a_slot_is_lowered_once_it_takes_effect()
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
    // Her pseudonym votes for its cut.
    alice.acknowledge_checkpoint(space).await.unwrap();
    exchange(&all, space).await;
    let id = crate::CheckpointId::from_bytes(c.0);
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert_eq!(status.following, Some(id), "Alice follows her own");
    assert_eq!(in_effect(&alice, space).await, Some(first));

    let member = MemberRef::device(dave.device_id());
    let before = held(&alice, space).await;
    for refused in [
        alice.remove(space, member).await,
        alice.set_level(space, member, Level::Write).await,
    ] {
        assert!(
            matches!(refused, Err(crate::Error::NotAllowed(why)) if why.contains("once that checkpoint has taken effect")),
            "{refused:?}"
        );
    }
    assert_eq!(held(&alice, space).await, before, "nothing is signed");

    alice.set_dormant(space, member, true).await.unwrap();
    exchange(&all, space).await;
    for at in all {
        assert_eq!(in_effect(at, space).await, Some(c), "Dave is excused");
    }
    alice.set_dormant(space, member, false).await.unwrap();
    exchange(&all, space).await;
    let repair = checkpoint(&dave, &all, space).await;
    assert_eq!(uses(&alice, space, repair).await, vec![4]);
    assert!(slot_entry(&alice, space, repair, &dave).await.is_some());
    let removal = alice.remove(space, member).await.unwrap();
    exchange(&all, space).await;
    assert!(valid(&alice, space, removal).await, "the removal stands");
    assert_eq!(level_of(&alice, space, &dave).await, None);
}

/// After a checkpoint, Alice admits Dave as an administrator and he
/// enrols; a checkpoint signed by a client without the rule gives him no
/// slot entry and takes effect. Alice's next checkpoint, in the second form
/// with feature 4, gives him none either, and takes effect.
async fn a_world_that_uses_feature_4_and_holds_no_slot_for_dave()
-> (Engine, Engine, Engine, Engine, EventId) {
    let (alice, bob, carol, space) = after_a_checkpoint().await;
    let dave = device(204).await;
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
        for at in all {
            at.acknowledge_checkpoint(space).await.unwrap();
        }
    }
    exchange(&all, space).await;
    assert_eq!(in_effect(&alice, space).await, Some(c));
    let next = checkpoint(&alice, &all, space).await;
    assert_eq!(uses(&alice, space, next).await, vec![4]);
    assert!(slot_entry(&alice, space, next, &dave).await.is_none());
    (alice, bob, carol, dave, space)
}

/// The slots of the checkpoint in effect that are in at `at` and that no
/// entry of its record names.
async fn unnamed(at: &Engine, space: EventId) -> Vec<frasil_peers::body::SlotId> {
    at.read(&space, |replica| {
        replica
            .unnamed_slots()
            .iter()
            .map(|(slot, _)| *slot)
            .collect()
    })
    .await
    .unwrap()
}

/// In a world whose record uses feature 4 and holds no slot for Dave, Bob
/// removes him with no twin. Before it, Bob's pseudonym disowns the slot of
/// the cut that no entry names, since no other administrator lacks a slot:
/// the slot is out, and the removal stands.
#[tokio::test]
async fn an_administrator_with_no_slot_is_removed_with_no_twin_after_its_slot_is_disowned() {
    let (alice, bob, carol, dave, space) =
        a_world_that_uses_feature_4_and_holds_no_slot_for_dave().await;
    let all = [&alice, &bob, &carol, &dave];
    assert_eq!(unnamed(&bob, space).await.len(), 1, "Dave's slot, unnamed");
    let removal = bob
        .remove(space, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    exchange(&all, space).await;
    for at in [&alice, &bob, &carol] {
        assert!(valid(at, space, removal).await, "the removal stands");
        assert_eq!(level_of(at, space, &dave).await, None);
        assert!(unnamed(at, space).await.is_empty(), "the slot is out");
    }
}

/// In that world Dave checkpoints himself, and his checkpoint waits; Bob
/// votes for it and so follows it. Its record names Dave's slot, where the
/// world in effect asks no twin of a removal: Bob signs none while it
/// waits. Once it takes effect, Bob removes Dave with the twin that lowers
/// that slot, and the removal stands.
#[tokio::test]
async fn an_administrator_whose_own_checkpoint_waits_is_removed_once_it_takes_effect() {
    let (alice, bob, carol, dave, space) =
        a_world_that_uses_feature_4_and_holds_no_slot_for_dave().await;
    let all = [&alice, &bob, &carol, &dave];
    let repair = dave.propose_checkpoint(space).await.expect("proposes");
    dave.acknowledge_checkpoint(space).await.unwrap();
    exchange(&all, space).await;
    bob.acknowledge_checkpoint(space).await.unwrap();
    let status = bob.checkpoint_status(&space).await.unwrap();
    assert_eq!(
        status.following,
        Some(crate::CheckpointId::from_bytes(repair.0)),
        "Bob follows it"
    );
    let member = MemberRef::device(dave.device_id());
    let before = held(&bob, space).await;
    let refused = bob.remove(space, member).await;
    assert!(
        matches!(&refused, Err(crate::Error::NotAllowed(why)) if why.contains("once that checkpoint has taken effect")),
        "{refused:?}"
    );
    assert_eq!(held(&bob, space).await, before, "nothing is signed");

    for _ in 0..3 {
        exchange(&all, space).await;
        for at in all {
            at.acknowledge_checkpoint(space).await.unwrap();
        }
    }
    exchange(&all, space).await;
    for at in all {
        assert_eq!(in_effect(at, space).await, Some(repair), "in effect");
    }
    assert!(slot_entry(&alice, space, repair, &dave).await.is_some());
    let removal = bob.remove(space, member).await.unwrap();
    exchange(&all, space).await;
    for at in [&alice, &bob, &carol] {
        assert!(valid(at, space, removal).await, "the removal stands");
        assert_eq!(level_of(at, space, &dave).await, None);
    }
}

/// A pending checkpoint whose record uses feature 4 tells which features
/// it uses, and which administrators it waits for have stated none of
/// them: Dave, who has written nothing in the space, until he writes. He
/// writes before he holds the checkpoint, so his unit is no vote for it,
/// and it still waits for him.
#[tokio::test]
async fn a_pending_checkpoint_tells_the_features_it_uses_and_who_has_not_stated_them() {
    let (alice, bob, carol, space) = after_a_checkpoint().await;
    let dave = device(204).await;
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
    let doc = bob.new_document().unwrap();
    bob.edit_document(space, &doc, |d| {
        let body = d.get_text("body");
        body.insert(0, "Bob").unwrap();
    })
    .await
    .unwrap();
    exchange(&all, space).await;
    let c = alice.propose_checkpoint(space).await.expect("proposes");
    exchange(&all[..3], space).await;
    let seen = pending(&carol, space, c).await;
    assert_eq!(seen.uses, vec![4]);
    let dave_id = crate::MemberId::device(dave.device_id());
    let bob_id = crate::MemberId::device(bob.device_id());
    assert!(seen.waiting_for.contains(&dave_id) && seen.waiting_for.contains(&bob_id));
    assert!(seen.not_stated.contains(&dave_id), "{seen:?}");
    assert!(!seen.not_stated.contains(&bob_id), "{seen:?}");
    assert!(seen.not_stated.iter().all(|m| seen.waiting_for.contains(m)));

    let doc = dave.new_document().unwrap();
    dave.edit_document(space, &doc, |d| {
        let body = d.get_text("body");
        body.insert(0, "Dave").unwrap();
    })
    .await
    .unwrap();
    exchange(&all, space).await;
    let seen = pending(&carol, space, c).await;
    assert!(seen.waiting_for.contains(&dave_id), "{seen:?}");
    assert!(!seen.not_stated.contains(&dave_id), "{seen:?}");
}

/// Alice admits Dave as an administrator, and a checkpoint signed by a
/// client without the rule gives him no slot entry, its cut carrying his
/// slot with no pseudonym. Dave enrols only then, everyone votes, and it
/// takes effect. Dave checkpoints next, signed by the pseudonym he
/// enrolled: his record entry names that slot.
#[tokio::test]
async fn an_administrator_enrolled_after_a_checkpoint_that_left_it_out_takes_its_slot_back_with_the_next()
 {
    let (alice, bob, carol, space) = after_a_checkpoint().await;
    let dave = device(204).await;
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
    exchange(&all[..3], space).await;
    let c = propose_leaving_slots_out(&alice, space).await;
    assert!(
        slot_entry(&alice, space, c, &dave).await.is_none(),
        "no entry for Dave"
    );
    exchange(&all, space).await;
    dave.acknowledge_checkpoint(space).await.unwrap();
    dave.enrol(&space).await.unwrap();
    for _ in 0..3 {
        exchange(&all, space).await;
        for at in all {
            at.acknowledge_checkpoint(space).await.unwrap();
        }
    }
    exchange(&all, space).await;
    for at in all {
        assert_eq!(in_effect(at, space).await, Some(c), "it takes effect");
    }
    assert!(slot_entry(&alice, space, c, &dave).await.is_none());
    let repair = checkpoint(&dave, &all, space).await;
    assert_eq!(uses(&alice, space, repair).await, vec![4]);
    assert!(
        slot_entry(&alice, space, repair, &dave).await.is_some(),
        "his slot is named"
    );
}

/// With the automatic policy, an administrator a checkpoint in effect
/// leaves without a slot proposes the next checkpoint at its next upkeep,
/// whatever the history since: its record names the slot.
#[tokio::test]
async fn an_administrator_left_without_a_slot_proposes_the_next_checkpoint_at_its_upkeep() {
    let (alice, bob, carol, space) = after_a_checkpoint().await;
    let dave = device(204).await;
    grant_at(&alice, &dave, space, 7).await;
    let all = [&alice, &bob, &carol, &dave];
    exchange(&all, space).await;
    dave.enrol(&space).await.unwrap();
    exchange(&all, space).await;
    let c = propose_leaving_slots_out(&alice, space).await;
    for _ in 0..3 {
        exchange(&all, space).await;
        for at in all {
            at.acknowledge_checkpoint(space).await.unwrap();
        }
    }
    exchange(&all, space).await;
    assert_eq!(in_effect(&dave, space).await, Some(c));

    dave.set_checkpoint_policy(CheckpointPolicy::AUTOMATIC.forgetting(false));
    let work = dave.maintain_checkpoints(space).await.unwrap();
    let repair = work.proposed.expect("Dave proposes at once");
    exchange(&all, space).await;
    assert_eq!(uses(&alice, space, repair).await, vec![4]);
    assert!(slot_entry(&alice, space, repair, &dave).await.is_some());
}

/// A step of the vote for a checkpoint that leaves Dave without a slot.
#[derive(Clone, Copy)]
enum Step {
    /// The device at this index of Alice, Bob, Carol and Dave votes for
    /// it, by its device and then by its pseudonym, and everyone syncs.
    Vote(usize),
    /// Alice marks Dave dormant, which excuses him, and everyone syncs.
    Dormant,
}

/// After a checkpoint, Alice admits Dave as an administrator and he enrols.
/// Alice's checkpoint, signed by a client without the rule, gives Dave no
/// slot entry, and the votes for it come in the order of `steps`, ending
/// with it in effect in the view of the device that voted last. While the
/// skeleton and the roster differ only by Dave, each administrator's
/// pseudonym still votes for its cut (peers.md, 3.15), so Dave takes his
/// slot back with the next checkpoint and a further checkpoint takes
/// effect after that, whichever device voted last.
async fn the_repair_holds_in_this_order(steps: &[Step]) {
    let (alice, bob, carol, space) = after_a_checkpoint().await;
    let dave = device(204).await;
    grant_at(&alice, &dave, space, 7).await;
    let all = [&alice, &bob, &carol, &dave];
    exchange(&all, space).await;
    dave.enrol(&space).await.unwrap();
    exchange(&all, space).await;
    let slot = slot_of(&dave, space).await.expect("Dave holds a slot");
    let member = MemberRef::device(dave.device_id());

    let c = propose_leaving_slots_out(&alice, space).await;
    exchange(&all, space).await;
    let mut dormant = false;
    for step in steps {
        match *step {
            Step::Vote(at) => {
                all[at].acknowledge_checkpoint(space).await.unwrap();
            }
            Step::Dormant => {
                alice.set_dormant(space, member, true).await.unwrap();
                dormant = true;
            }
        }
        exchange(&all, space).await;
    }
    for at in all {
        assert_eq!(in_effect(at, space).await, Some(c), "it takes effect");
    }
    // Each administrator's upkeep votes again with what it owes.
    for at in [&alice, &bob, &carol] {
        at.acknowledge_checkpoint(space).await.unwrap();
    }
    exchange(&all, space).await;
    if dormant {
        alice.set_dormant(space, member, false).await.unwrap();
        exchange(&all, space).await;
    }

    let repair = checkpoint(&dave, &all, space).await;
    assert_eq!(uses(&alice, space, repair).await, vec![4]);
    let named = slot_entry(&alice, space, repair, &dave)
        .await
        .expect("his slot is named");
    assert_eq!(
        (named.commitment, named.maker),
        (slot.reference.commitment, slot.maker),
        "the slot its cut carried"
    );
    for at in all {
        assert!(
            !at.read(&space, crate::replica::Replica::skeleton_differs)
                .await
                .unwrap(),
            "the skeleton and the roster agree again"
        );
    }
    let further = checkpoint(&bob, &all, space).await;
    assert_eq!(in_effect(&dave, space).await, Some(further));
}

/// Alice, Bob and Dave vote; Carol votes last.
#[tokio::test]
async fn a_slot_holder_that_votes_last_for_a_checkpoint_leaving_a_slot_out_still_votes_by_its_pseudonym()
 {
    the_repair_holds_in_this_order(&[Step::Vote(0), Step::Vote(1), Step::Vote(3), Step::Vote(2)])
        .await;
}

/// Dave never votes; Alice, Bob and Carol vote, and Alice then marks Dave
/// dormant.
#[tokio::test]
async fn a_checkpoint_leaving_a_slot_out_that_an_excuse_completes_after_every_vote_is_repaired() {
    the_repair_holds_in_this_order(&[Step::Vote(0), Step::Vote(1), Step::Vote(2), Step::Dormant])
        .await;
}

/// Dave never votes; Bob and Carol vote, and Alice, who proposed the
/// checkpoint, marks Dave dormant before her pseudonym has voted.
#[tokio::test]
async fn a_checkpoint_leaving_a_slot_out_that_its_author_completes_by_an_excuse_is_repaired() {
    the_repair_holds_in_this_order(&[Step::Vote(1), Step::Vote(2), Step::Dormant]).await;
}

/// Dave never votes; Alice marks him dormant first, and Bob, then Carol,
/// vote.
#[tokio::test]
async fn a_checkpoint_leaving_a_slot_out_whose_absent_administrator_is_excused_first_is_repaired() {
    the_repair_holds_in_this_order(&[Step::Dormant, Step::Vote(1), Step::Vote(2)]).await;
}

/// Carol votes last for the checkpoint that leaves Dave without a slot,
/// after Bob wrote a unit and his pseudonym signed a skeleton event that
/// follow it. Her pseudonym's vote for its cut cites the checkpoint and
/// her pseudonym's own last event alone: neither Bob's unit nor his
/// skeleton event is in its past, so it acknowledges nothing else
/// (peers.md, 3.15).
#[tokio::test]
async fn the_vote_for_the_cut_in_effect_acknowledges_nothing_else() {
    let (alice, bob, carol, space) = after_a_checkpoint().await;
    let dave = device(204).await;
    grant_at(&alice, &dave, space, 7).await;
    let all = [&alice, &bob, &carol, &dave];
    exchange(&all, space).await;
    dave.enrol(&space).await.unwrap();
    exchange(&all, space).await;
    let c = propose_leaving_slots_out(&alice, space).await;
    exchange(&all, space).await;
    for at in [&alice, &bob, &dave] {
        at.acknowledge_checkpoint(space).await.unwrap();
        exchange(&all, space).await;
    }
    let doc = bob.new_document().unwrap();
    let unit = bob
        .edit_document(space, &doc, |d| {
            d.get_text("body").insert(0, "Bob").unwrap();
        })
        .await
        .unwrap();
    let other = bob
        .sign_skeleton(space, &frasil_peers::body::StorageBody::Ack)
        .await
        .expect("Bob's pseudonym signs after the checkpoint");
    exchange(&all, space).await;

    let pseudonym = {
        let state = carol.lock().await;
        *state
            .pseudonyms
            .get(&space)
            .and_then(|held| held.last())
            .expect("Carol is enrolled")
            .1
            .device_id()
    };
    let newest = async || {
        carol
            .events(&space)
            .await
            .into_iter()
            .filter_map(|signed| frasil_events::decode(&signed).ok())
            .filter(|event| *event.author() == pseudonym)
            .max_by_key(frasil_events::Event::seq)
            .expect("an event of Carol's pseudonym")
    };
    let before = newest().await.id();
    carol.acknowledge_checkpoint(space).await.unwrap();
    assert_eq!(
        in_effect(&carol, space).await,
        Some(c),
        "in effect at Carol"
    );
    assert!(
        carol
            .read(&space, crate::replica::Replica::skeleton_differs)
            .await
            .unwrap(),
        "the skeleton and the roster differ in her view"
    );
    let vote = newest().await;
    assert_ne!(vote.id(), before, "her pseudonym voted");
    let mut cited = vote.parents().to_vec();
    cited.sort_unstable();
    let mut expected = vec![before, c];
    expected.sort_unstable();
    assert_eq!(cited, expected, "the checkpoint and her own last event");
    let vote = vote.id();
    let (holds_unit, holds_other) = carol
        .read(&space, move |replica| {
            let log = replica.log().expect("a log");
            (log.precedes(unit, vote), log.precedes(other, vote))
        })
        .await
        .unwrap();
    assert!(!holds_unit, "Bob's unit is not in its past");
    assert!(!holds_other, "Bob's skeleton event is not in its past");
}

/// Everyone votes for what it follows, three rounds, and syncs.
async fn everyone_votes(all: &[&Engine], space: EventId) {
    for _ in 0..3 {
        exchange(all, space).await;
        for at in all {
            at.acknowledge_checkpoint(space).await.unwrap();
        }
    }
    exchange(all, space).await;
}

/// A checkpoint signed by a client without the rule leaves Dave and Erin
/// without a slot. With the automatic policy, both reach their upkeep at
/// once: their rank delay, counted among the administrators with no slot,
/// lets one of them propose and holds the other back, so they make no
/// rival checkpoints. Once that one's repair is in effect, the other
/// proposes at its next upkeep and takes its slot back too.
#[tokio::test]
async fn administrators_left_without_a_slot_repair_themselves_one_after_another_at_their_upkeep() {
    let (alice, bob, carol, space) = after_a_checkpoint().await;
    let (dave, erin) = (device(204).await, device(205).await);
    grant_at(&alice, &dave, space, 7).await;
    grant_at(&alice, &erin, space, 6).await;
    let all = [&alice, &bob, &carol, &dave, &erin];
    exchange(&all, space).await;
    dave.enrol(&space).await.unwrap();
    erin.enrol(&space).await.unwrap();
    exchange(&all, space).await;
    let c = propose_leaving_slots_out(&alice, space).await;
    everyone_votes(&all, space).await;
    for at in all {
        assert_eq!(in_effect(at, space).await, Some(c), "it takes effect");
    }

    for at in [&dave, &erin] {
        assert!(slot_of(at, space).await.is_none(), "no slot");
        at.set_checkpoint_policy(CheckpointPolicy::AUTOMATIC.forgetting(false));
    }
    let proposed = [
        dave.maintain_checkpoints(space).await.unwrap().proposed,
        erin.maintain_checkpoints(space).await.unwrap().proposed,
    ];
    let (first, second, repair) = match proposed {
        [Some(repair), None] => (&dave, &erin, repair),
        [None, Some(repair)] => (&erin, &dave, repair),
        other => panic!("one of them proposes, not {other:?}"),
    };
    exchange(&all, space).await;
    assert_eq!(
        second.maintain_checkpoints(space).await.unwrap().proposed,
        None,
        "none while the first repair waits"
    );
    everyone_votes(&all, space).await;
    for at in all {
        assert_eq!(in_effect(at, space).await, Some(repair), "in effect");
    }
    assert!(slot_entry(&alice, space, repair, first).await.is_some());
    assert!(slot_entry(&alice, space, repair, second).await.is_none());

    let next = second
        .maintain_checkpoints(space)
        .await
        .unwrap()
        .proposed
        .expect("the other proposes at its next upkeep");
    everyone_votes(&all, space).await;
    for at in all {
        assert_eq!(in_effect(at, space).await, Some(next), "in effect");
    }
    for at in [&dave, &erin] {
        assert!(slot_entry(&alice, space, next, at).await.is_some());
    }
}

/// In a world whose record uses feature 4 and holds no slot for Dave, Bob
/// removes Dave with no twin, his pseudonym disowning Dave's slot first.
/// Dave holds the disown and not yet the removal: he still administers in
/// his view, but his slot is out, so he finds no slot to take back and
/// proposes nothing at his upkeep.
#[tokio::test]
async fn an_administrator_whose_unnamed_slot_was_disowned_does_not_propose_to_take_it_back() {
    let (alice, bob, carol, dave, space) =
        a_world_that_uses_feature_4_and_holds_no_slot_for_dave().await;
    {
        let state = dave.lock().await;
        assert!(dave.unnamed_slot(&state, &space).is_some(), "his slot, in");
    }
    let removal = bob
        .remove(space, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    exchange(&[&alice, &bob, &carol], space).await;
    let without_removal: Vec<Vec<u8>> = bob
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).is_ok_and(|event| event.id() != removal))
        .collect();
    dave.ingest(space, without_removal).await.unwrap();
    assert_eq!(
        level_of(&dave, space, &dave).await,
        Some(Level::Administer),
        "the removal has not reached him"
    );
    {
        let state = dave.lock().await;
        assert!(
            dave.unnamed_slot(&state, &space).is_none(),
            "his slot is out"
        );
    }
    dave.set_checkpoint_policy(CheckpointPolicy::AUTOMATIC.forgetting(false));
    let work = dave.maintain_checkpoints(space).await.unwrap();
    assert_eq!(work.proposed, None, "he proposes nothing");
}

/// The events of `space` that `device` dropped, those it keeps the
/// envelope of included.
async fn dropped_by(device: &Engine, space: EventId) -> std::collections::BTreeSet<EventId> {
    device
        .read(&space, |replica| {
            replica
                .log()
                .map(|log| {
                    log.dropped_ids()
                        .chain(log.kept_envelopes().map(frasil_events::Event::id))
                        .collect()
                })
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default()
}

/// `to` takes the events `from` holds, but those it dropped, and the
/// objects it lacks: a device never asks for what it forgot (roster.md,
/// 3.15.6, "What a replica forgot").
async fn carry_kept(from: &Engine, to: &Engine, space: EventId) {
    let forgot = dropped_by(to, space).await;
    to.follow(space).await;
    let events = from
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| {
            frasil_events::decode(signed).is_ok_and(|event| !forgot.contains(&event.id()))
        })
        .collect();
    let _ = to.ingest(space, events).await;
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &object).await;
        }
    }
}

/// As [`exchange`] among `all`, with [`carry_kept`]; then `newcomer`, which
/// started from checkpoint `c`, is served by `from`, which forgot under it:
/// the genesis, `c`, the skeleton events and the events after a
/// checkpoint, and what it then asks for (roster.md, 3.15.6).
async fn exchange_kept(
    all: &[&Engine],
    from: &Engine,
    newcomer: &Engine,
    c: EventId,
    space: EventId,
) {
    for _ in 0..2 {
        for from in all {
            for to in all {
                if !std::ptr::eq(*from, *to) {
                    carry_kept(from, to, space).await;
                }
            }
        }
    }
    newcomer.follow(space).await;
    let served: Vec<Vec<u8>> = from
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| {
            frasil_events::decode(signed).is_ok_and(|event| {
                event.id() == space
                    || event.id() == c
                    || !event.cuts().is_empty()
                    || event.kind() == frasil_events::kind::STORAGE
            })
        })
        .collect();
    let _ = newcomer.ingest(space, served).await;
    for _ in 0..8 {
        let wanted = newcomer.read(&space, |r| r.wanted()).await.unwrap();
        if wanted.is_empty() {
            break;
        }
        newcomer.take_truncated(space, &wanted).await.unwrap();
    }
    for locator in newcomer.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            let _ = newcomer.receive_object(space, &locator, &object).await;
        }
    }
}

/// "An author with no slot" reaching a slot the predecessor's cut carries
/// with no pseudonym (roster.md, 2.8). Alice's checkpoint, signed by a
/// client without the rule, gives Dave no slot entry, its cut carrying his
/// slot with no pseudonym; Dave enrols only then, and it takes effect.
/// Frank, who writes, forgets under it with the automatic policy; Gina,
/// admitted from now on, starts from it. Dave's repair, signed by the
/// pseudonym he enrolled after that cut, is in effect at Alice, who kept
/// everything, at Frank and at Gina alike, each reading his slot named.
#[tokio::test]
async fn replicas_that_kept_forgot_or_joined_agree_on_a_repair_by_a_pseudonym_enrolled_after_the_cut()
 {
    let (alice, bob, carol, space) = after_a_checkpoint().await;
    let (dave, frank, gina) = (device(204).await, device(206).await, device(207).await);
    grant_at(&alice, &dave, space, 7).await;
    alice
        .grant_device(
            space,
            frank.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let voters = [&alice, &bob, &carol, &dave];
    exchange(&[&alice, &bob, &carol, &frank], space).await;
    let c = propose_leaving_slots_out(&alice, space).await;
    exchange(&voters, space).await;
    dave.acknowledge_checkpoint(space).await.unwrap();
    dave.enrol(&space).await.unwrap();
    everyone_votes(&voters, space).await;
    exchange(&[&alice, &frank], space).await;
    for at in [&alice, &frank] {
        assert_eq!(in_effect(at, space).await, Some(c), "it takes effect");
    }

    frank.set_checkpoint_policy(CheckpointPolicy::AUTOMATIC);
    let held = frank.outbox(&space).await;
    frank
        .acknowledge(space, crate::advanced::Acknowledger::Peer([1; 32]), &held)
        .await
        .unwrap();
    let work = frank.maintain_checkpoints(space).await.unwrap();
    assert!(work.forgotten > 0, "Frank forgets under it");
    let grant = alice
        .grant_device(
            space,
            gina.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&space, grant).await.unwrap();
    gina.follow(space).await;
    gina.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    let all = [&alice, &bob, &carol, &dave, &frank];
    exchange_kept(&all, &frank, &gina, c, space).await;
    assert_eq!(
        in_effect(&gina, space).await,
        Some(c),
        "Gina starts from it"
    );

    let repair = dave.propose_checkpoint(space).await.expect("proposes");
    for _ in 0..3 {
        exchange_kept(&all, &frank, &gina, c, space).await;
        for at in voters {
            at.acknowledge_checkpoint(space).await.unwrap();
        }
    }
    exchange_kept(&all, &frank, &gina, c, space).await;
    let named = slot_entry(&alice, space, repair, &dave)
        .await
        .expect("his slot is named");
    for (who, at) in [("Alice", &alice), ("Frank", &frank), ("Gina", &gina)] {
        assert_eq!(
            in_effect(at, space).await,
            Some(repair),
            "in effect at {who}"
        );
        assert!(valid(at, space, repair).await, "valid at {who}");
        assert_eq!(
            slot_entry(at, space, repair, &dave).await.as_ref(),
            Some(&named),
            "the same slot named at {who}"
        );
    }
}
