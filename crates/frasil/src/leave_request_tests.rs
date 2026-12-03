//! What an administering device keeps of the leave requests for one member
//! (admission.md, 3.17 Leave requests, "When it signs"): one waiting
//! request, however many distinct valid requests the member signs.

use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use frasil_admission::leave::{LeaveRequest, leave_trigger};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use std::sync::Arc;

/// The wall clock the devices start at: 2026-10-21.
const NOW: u64 = 1_792_540_800;

async fn device(key: u8, clock: &Arc<ManualClock>) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone());
    Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device")
        .0
}

/// Bob signs many leave requests for his device member, each with its own
/// request ID and so its own trigger: Alice keeps one, the first, and
/// removes Bob once.
#[tokio::test]
async fn many_requests_for_one_member_wait_as_one_and_remove_it_once() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let member = MemberRef::device(bob.device_id());
    let grants: Vec<EventId> = alice
        .read(&space, |r| {
            r.roster()
                .state(&member)
                .map(|s| s.grants.iter().copied().collect())
                .unwrap_or_default()
        })
        .await
        .unwrap();
    let signed: Vec<Vec<u8>> = (0..32u8)
        .map(|i| {
            LeaveRequest {
                space: space.0,
                member,
                grants: grants.clone(),
                request: [i; 16],
                device: bob.device_id(),
            }
            .sign(bob.signer())
        })
        .collect();
    for request in &signed {
        alice.take_leave_request(space, request).await.unwrap();
    }
    assert_eq!(alice.leave_requests_waiting(space).await, 1);
    {
        let state = alice.lock().await;
        let waiting = &state.leaves.waiting[&space];
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].trigger, leave_trigger(&signed[0]));
    }
    assert!(alice.act_on_leave_requests(space).await.unwrap().is_some());
    assert!(alice.act_on_leave_requests(space).await.unwrap().is_none());
    let out = alice
        .read(&space, |r| !r.roster().is_in(&member))
        .await
        .unwrap();
    assert!(out);
    assert_eq!(alice.leave_requests_waiting(space).await, 0);
}

/// A leave request for `space` that reads, naming a device no one holds
/// the keys of.
fn unverifiable(space: EventId, signer: &Engine) -> Vec<u8> {
    let device = frasil_crypto::device::DeviceId([7; 32]);
    LeaveRequest {
        space: space.0,
        member: MemberRef::device(device),
        grants: vec![EventId([7; 32])],
        request: [7; 16],
        device,
    }
    .sign(signer.signer())
}

/// A request an administering device cannot verify yet, kept for a space it
/// then forgets, goes at its next upkeep of any space.
#[tokio::test]
async fn a_request_waiting_for_keys_in_a_space_the_device_forgot_is_dropped() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let kept = alice.create_space().await.unwrap();
    let forgotten = alice.create_space().await.unwrap();
    for space in [kept, forgotten] {
        let taken = alice
            .take_leave_request(space, &unverifiable(space, &bob))
            .await;
        assert_eq!(taken.unwrap_err(), crate::Error::Class("NoHybridKey"));
    }
    assert_eq!(alice.lock().await.leaves.unverified.len(), 2);
    alice.forget_space(&forgotten).await.unwrap();
    alice.act_on_leave_requests(kept).await.unwrap();
    let state = alice.lock().await;
    let spaces: Vec<EventId> = state.leaves.unverified.iter().map(|k| k.space).collect();
    assert_eq!(spaces, [kept]);
}

/// A device that does not administer keeps no request it cannot verify.
#[tokio::test]
async fn a_device_that_does_not_administer_keeps_no_request_it_cannot_verify() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let carol = device(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carol.follow(space).await;
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    let taken = carol
        .take_leave_request(space, &unverifiable(space, &alice))
        .await;
    assert_eq!(taken.unwrap_err(), crate::Error::Class("NoHybridKey"));
    assert!(carol.lock().await.leaves.unverified.is_empty());
}

/// A leave request for `space` that reads, naming the device `id` no one
/// holds the keys of.
fn unverifiable_from(space: EventId, signer: &Engine, id: u8) -> Vec<u8> {
    let device = frasil_crypto::device::DeviceId([id; 32]);
    LeaveRequest {
        space: space.0,
        member: MemberRef::device(device),
        grants: vec![EventId([id; 32])],
        request: [id; 16],
        device,
    }
    .sign(signer.signer())
}

/// Five spaces each send requests an administering device cannot verify
/// yet: it keeps 64 in all, and the first space's oldest goes for the
/// fifth space's first.
#[tokio::test]
async fn past_the_bound_for_the_device_the_oldest_request_of_all_goes() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let mut spaces = Vec::new();
    for _ in 0..5 {
        spaces.push(alice.create_space().await.unwrap());
    }
    for (at, space) in spaces[..4].iter().enumerate() {
        for i in 0..16u8 {
            let id = u8::try_from(at).unwrap() * 16 + i;
            let taken = alice
                .take_leave_request(*space, &unverifiable_from(*space, &bob, id))
                .await;
            assert_eq!(taken.unwrap_err(), crate::Error::Class("NoHybridKey"));
        }
    }
    let first = unverifiable_from(spaces[0], &bob, 0);
    {
        let state = alice.lock().await;
        assert_eq!(state.leaves.unverified.len(), 64);
        assert_eq!(state.leaves.unverified[0].signed, first);
    }
    let last = unverifiable_from(spaces[4], &bob, 200);
    let taken = alice.take_leave_request(spaces[4], &last).await;
    assert_eq!(taken.unwrap_err(), crate::Error::Class("NoHybridKey"));
    let state = alice.lock().await;
    let kept = &state.leaves.unverified;
    assert_eq!(kept.len(), 64);
    assert!(kept.iter().all(|k| k.signed != first));
    assert_eq!(kept.iter().filter(|k| k.space == spaces[0]).count(), 15);
    assert_eq!(kept[63].signed, last);
}

/// A request taken again, as at an upkeep, that the device no longer keeps
/// is not kept anew: one that arrives is.
#[tokio::test]
async fn a_request_taken_again_that_is_kept_no_more_is_not_kept_anew() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    let signed = unverifiable(space, &bob);
    let taken = alice.take_request(space, &signed, true).await;
    assert_eq!(taken.unwrap_err(), crate::Error::Class("NoHybridKey"));
    assert!(alice.lock().await.leaves.unverified.is_empty());
    let taken = alice.take_request(space, &signed, false).await;
    assert_eq!(taken.unwrap_err(), crate::Error::Class("NoHybridKey"));
    let first = alice.lock().await.leaves.unverified[0].first;
    clock.advance(5);
    let taken = alice.take_request(space, &signed, true).await;
    assert_eq!(taken.unwrap_err(), crate::Error::Class("NoHybridKey"));
    let state = alice.lock().await;
    assert_eq!(state.leaves.unverified.len(), 1);
    assert_eq!(state.leaves.unverified[0].first, first);
}
