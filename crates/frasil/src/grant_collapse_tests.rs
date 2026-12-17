//! A collapse of a granted team's grant state has every rotation of that
//! state in its past (keys.md, 3.12 Collapsing, "A grant state under a
//! grant"): a device whose next event would not, here because it has not
//! accepted one of them in full, leaves the collapse until it would.

use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use std::sync::Arc;

async fn device(clock: &Arc<ManualClock>, key: u8) -> Engine {
    Engine::create(
        Platform::memory().with_clock(clock.clone()),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device")
    .0
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
}

#[tokio::test]
async fn a_device_whose_event_would_not_follow_the_whole_state_does_not_collapse() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = device(&clock, 1).await;
    let carol = device(&clock, 2).await;
    let dave = device(&clock, 3).await;
    let bob = device(&clock, 4).await;
    let erin = device(&clock, 5).await;
    let team = alice.create_space().await.unwrap();
    for admin in [&carol, &dave] {
        alice
            .grant_administrator(
                team,
                admin.public_keys().clone(),
                10,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    for writer in [&bob, &erin] {
        alice
            .grant_device(
                team,
                writer.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let project = alice.create_space().await.unwrap();
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    for other in [&carol, &dave, &erin] {
        for space in [team, project] {
            carry(&alice, other, space).await;
        }
    }
    let mut removals = Vec::new();
    for admin in [&carol, &dave] {
        removals.push(
            admin
                .remove(team, MemberRef::device(bob.device_id()))
                .await
                .unwrap(),
        );
        carry(admin, &erin, team).await;
    }
    let several = erin
        .read(&team, |r| r.grant_current().map(|g| g.ids().len()))
        .await
        .unwrap();
    assert_eq!(several, Some(2));

    // Erin has not accepted the second removal in full: her next event
    // would not have it in its past.
    {
        let mut state = erin.lock().await;
        let replica = state.replicas.get_mut(&team).unwrap();
        replica.hold_status(&removals[1]);
        assert!(!replica.parents(None).contains(&removals[1]));
    }
    for _ in 0..400 {
        let done = erin.maintain(team).await.unwrap();
        assert!(
            done.rotation.is_none(),
            "no rotation that would not collapse"
        );
        clock.advance(1);
    }

    // Once she has, after a refresh, she collapses the state, alone.
    let doc = alice.new_document().unwrap();
    alice
        .edit_document(team, &doc, |d| {
            d.get_text("body").insert(0, "x").unwrap();
        })
        .await
        .unwrap();
    carry(&alice, &erin, team).await;
    let mut collapsed = None;
    for _ in 0..400 {
        if let Some(rotation) = erin.maintain(team).await.unwrap().rotation {
            collapsed = Some(rotation);
            break;
        }
        clock.advance(1);
    }
    assert!(collapsed.is_some(), "she collapses");
    let single = erin
        .read(&team, |r| r.grant_current().map(|g| g.ids().len()))
        .await
        .unwrap();
    assert_eq!(single, Some(1));
}

/// A device that claimed an invite to the team signs no key change there
/// until its successor is durable (ext-invite-links.md, "Claiming", step
/// 11), so it cannot make the collapse meanwhile: it writes in the project
/// as any device that cannot, and signs nothing in the team.
#[cfg(feature = "ext-invite-links")]
#[tokio::test]
async fn a_claimant_whose_successor_is_not_durable_writes_meanwhile() {
    use crate::invite_links::Claimant;
    use frasil_admission::ext_invite_links::{open_drop, read_fragment};

    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = device(&clock, 1).await;
    let carol = device(&clock, 2).await;
    let dave = device(&clock, 3).await;
    let bob = device(&clock, 4).await;
    let erin = device(&clock, 5).await;
    let team = alice.create_space().await.unwrap();
    for admin in [&carol, &dave] {
        alice
            .grant_administrator(
                team,
                admin.public_keys().clone(),
                10,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    alice
        .grant_device(
            team,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let project = alice.create_space().await.unwrap();
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    alice
        .grant_device(
            project,
            erin.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let made = alice
        .make_invite(
            team,
            Level::Write,
            HistoryMode::WithHistory,
            Claimant::Device,
            3600,
            Vec::new(),
        )
        .await
        .unwrap();
    for admin in [&carol, &dave] {
        carry(&alice, admin, team).await;
    }
    carry(&alice, &erin, project).await;

    // Erin claims, with no peer to take the successor.
    erin.begin_claim(&made.fragment, &made.drop).await.unwrap();
    let link = read_fragment(&made.fragment).unwrap();
    if let Some(snapshot) = open_drop(&link.secret, &made.drop).unwrap().snapshot {
        let stored = alice.stored_object(&team, &snapshot).await.unwrap();
        erin.receive_object(team, &snapshot, &stored).await.unwrap();
    }
    carry(&alice, &erin, team).await;
    erin.claim(team).await.unwrap();
    assert!(erin.publishes_claim(&team).await);

    for admin in [&carol, &dave] {
        admin
            .remove(team, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        carry(admin, &erin, team).await;
    }
    let several = erin
        .read(&team, |r| r.grant_current().map(|g| g.ids().len()))
        .await
        .unwrap();
    assert_eq!(several, Some(2));

    let doc = erin.new_document().unwrap();
    for _ in 0..60 {
        erin.edit_document(project, &doc, |d| {
            d.get_text("body").insert(0, "e").unwrap();
        })
        .await
        .unwrap();
        let done = erin.maintain(team).await.unwrap();
        assert!(
            done.rotation.is_none(),
            "no collapse before the claim is durable"
        );
        clock.advance(1);
    }
}
