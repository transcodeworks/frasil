//! What a device that follows a checkpoint still waiting for votes seals
//! under (roster.md, 3.15.7, "Following"): the current state of that
//! checkpoint's world, even before the device holds its key. Falling back
//! to the checkpoint's own rotation, which it holds, would seal under a key
//! a member removed after the checkpoint was given.

use super::following_state;
use frasil_events::EventId;
use frasil_keys::RotationSet;

fn state(byte: u8) -> RotationSet {
    RotationSet::single(EventId([byte; 32]))
}

#[test]
fn the_worlds_state_stands_when_its_key_is_missing() {
    let world = state(2);
    let own = state(1);
    let chosen = following_state(Some(world.clone()), None, Some(own.clone()), |s| *s == own);
    assert_eq!(chosen, Some(world));
}

#[test]
fn with_no_world_the_first_held_state_stands() {
    let view = state(3);
    let own = state(1);
    let held = |s: &RotationSet| *s == own;
    assert_eq!(
        following_state(None, Some(view.clone()), Some(own.clone()), held),
        Some(own.clone())
    );
    assert_eq!(
        following_state(None, Some(view.clone()), Some(own), |_| true),
        Some(view)
    );
    assert_eq!(following_state(None, None, Some(state(1)), |_| false), None);
}
