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
