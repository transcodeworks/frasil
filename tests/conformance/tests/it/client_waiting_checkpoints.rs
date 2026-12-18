//! A member removed while the space's first checkpoint waits for an
//! administrator that is away, through a live peer on loopback. The view
//! counts what follows the checkpoint (roster.md, 3.15.5, "Verdicts"), and
//! the devices that follow it seal under the current state of its world
//! (3.15.7, "Following"): the removed member, still connected, reads
//! nothing written after the removal, in the space and in a restricted
//! space below it; the member list, the levels and the keys agree; and
//! once the absent administrator votes, every administrator holds the same.
//! A device that does not follow the checkpoint, because it is contested
//! there, gives the removed member no key of a restricted space below.

use std::time::{Duration, Instant};

use frasil::{CheckpointPolicy, Device, Document, Level, Options, Space, Storage, StreamId};
use frasil_conformance::spawn_loopback;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Via};

async fn open(key: u8) -> Device {
    let device = Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
        .await
        .unwrap();
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

fn event(space: &Space) -> EventId {
    EventId(*space.id().as_bytes())
}

/// `by` grants `to` in `space` and hands it what `by` holds.
async fn share(by: &Device, space: EventId, to: &Device, level: Level) {
    let rank = (level == Level::Administer).then_some(255);
    let keys = to.engine().public_keys().clone();
    by.engine()
        .grant_device_at(
            space,
            keys,
            level,
            rank,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    to.engine().follow(space).await;
    let events = by.engine().events(&space).await;
    to.engine().ingest(space, events).await.unwrap();
}

async fn add(document: &Document, text: &str) {
    document
        .edit(|doc| {
            let body = doc.get_text("body");
            body.insert(body.len_unicode(), text)
        })
        .await
        .unwrap();
}

async fn text(device: &Device, space: &Space, document: StreamId) -> String {
    let Ok(space) = device.space(space.id()).await else {
        return String::new();
    };
    match space.document(document).await {
        Ok(document) => document.text("body").await.unwrap_or_default(),
        Err(_) => String::new(),
    }
}

async fn until(what: &str, mut holds: impl AsyncFnMut() -> bool) {
    let begin = Instant::now();
    while !holds().await {
        assert!(begin.elapsed() < Duration::from_secs(60), "{what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn in_effect(device: &Device, space: EventId) -> Option<frasil::CheckpointId> {
    device
        .engine()
        .checkpoint_status(&space)
        .await
        .unwrap()
        .in_effect
}

/// `at`'s member list, its levels and the state it seals under agree that
/// `who` is out.
async fn agree_out(at: &Device, space: &Space, who: &Device, name: &str) {
    let mine = at.space(space.id()).await.unwrap();
    let members = mine.members().await.unwrap();
    assert!(
        members.iter().all(|member| member.id != who.id()),
        "{name}: the member list still holds them"
    );
    let id = who.engine().device_id();
    let state = at
        .engine()
        .read(&event(space), |replica| {
            assert_eq!(replica.level_of(&id), None, "{name}: they keep a level");
            replica
                .current()
                .map(|state| state.ids().to_vec())
                .unwrap_or_default()
        })
        .await
        .unwrap();
    assert!(!state.is_empty(), "{name}: no current state");
    let mut lacks = false;
    for &rotation in &state {
        lacks |= !who
            .engine()
            .read(&event(space), |replica| replica.secrets_held(&rotation))
            .await
            .unwrap();
    }
    assert!(lacks, "{name} seals under a state they hold");
    // Who the state was wrapped for, read from the wraps alone.
    let given = who
        .engine()
        .states_wrapped_for_me(&event(space), &at.engine().events(&event(space)).await);
    let wrapped = given.iter().any(|set| set.ids() == state.as_slice())
        || state
            .iter()
            .all(|id| given.iter().any(|set| set.ids() == [*id]));
    assert!(!wrapped, "{name} seals under a state wrapped for them");
}

/// Hands `to` everything `from` holds of `space`, beside what the peer
/// serves it.
async fn hand(from: &Device, to: &Device, space: EventId) {
    let events = from.engine().events(&space).await;
    to.engine().ingest(space, events).await.unwrap();
}

/// Alice, Carol and Erin administer and Bob writes. Alice proposes the
/// space's first checkpoint, Carol votes for it, and Erin is away. Alice
/// removes Bob, who stays connected, and Alice and Carol write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_removed_while_the_first_checkpoint_waits_reads_nothing_more() {
    let peer = spawn_loopback().await.unwrap();
    let (alice, bob, carol, erin) = (open(1).await, open(2).await, open(3).await, open(5).await);
    let space = alice.create_space().await.unwrap();
    let id = event(&space);
    share(&alice, id, &bob, Level::Write).await;
    share(&alice, id, &carol, Level::Administer).await;
    share(&alice, id, &erin, Level::Administer).await;
    for device in [&alice, &bob, &carol] {
        device.connect(&peer.origin).await.unwrap();
    }
    let document = space.create_document().unwrap();
    add(&document, "start ").await;
    until("Bob reads the start", async || {
        text(&bob, &space, document.id()).await == "start "
    })
    .await;

    let checkpoint = space.propose_checkpoint().await.unwrap();
    until("Carol votes", async || {
        carol
            .engine()
            .acknowledge_checkpoint(id)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    space.remove(bob.id()).await.unwrap();
    add(&document, "SECRET-Alice ").await;
    space.flush().await.unwrap();
    until("Carol reads Alice's line", async || {
        text(&carol, &space, document.id())
            .await
            .contains("SECRET-Alice")
    })
    .await;
    let at_carol = carol.space(space.id()).await.unwrap();
    let carols = at_carol.document(document.id()).await.unwrap();
    add(&carols, "SECRET-Carol ").await;
    at_carol.flush().await.unwrap();
    until("Alice reads Carol's line", async || {
        text(&alice, &space, document.id())
            .await
            .contains("SECRET-Carol")
    })
    .await;
    assert_eq!(in_effect(&alice, id).await, None);
    for (name, at) in [("Alice", &alice), ("Carol", &carol)] {
        agree_out(at, &space, &bob, name).await;
    }
    // What the peer gives Bob, and everything Alice and Carol hold besides.
    tokio::time::sleep(Duration::from_secs(1)).await;
    hand(&alice, &bob, id).await;
    hand(&carol, &bob, id).await;
    assert_eq!(text(&bob, &space, document.id()).await, "start ");

    // Erin comes back and votes; the checkpoint takes effect everywhere,
    // with the same members.
    erin.connect(&peer.origin).await.unwrap();
    until("the checkpoint takes effect", async || {
        for device in [&alice, &carol, &erin] {
            let _ = device.engine().acknowledge_checkpoint(id).await;
            let _ = device.space(space.id()).await.unwrap().flush().await;
        }
        let mut all = true;
        for device in [&alice, &carol, &erin] {
            all &= in_effect(device, id).await == Some(checkpoint);
        }
        all
    })
    .await;
    let members = space.members().await.unwrap();
    for (name, at) in [("Carol", &carol), ("Erin", &erin)] {
        let theirs = at.space(space.id()).await.unwrap().members().await.unwrap();
        assert_eq!(theirs, members, "{name}");
        agree_out(at, &space, &bob, name).await;
    }
    until("Erin reads both lines", async || {
        let read = text(&erin, &space, document.id()).await;
        read.contains("SECRET-Alice") && read.contains("SECRET-Carol")
    })
    .await;
    hand(&erin, &bob, id).await;
    assert_eq!(text(&bob, &space, document.id()).await, "start ");
    peer.shutdown().await;
}

/// As above, with a restricted space under the space that Bob was granted:
/// removed from the space while its first checkpoint waits, he gets no key
/// of the restricted space and reads nothing written there after.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restricted_space_gives_nothing_more_to_a_member_removed_while_a_checkpoint_waits() {
    let peer = spawn_loopback().await.unwrap();
    let (alice, bob, carol, erin) = (open(1).await, open(2).await, open(3).await, open(5).await);
    let space = alice.create_space().await.unwrap();
    let id = event(&space);
    share(&alice, id, &bob, Level::Write).await;
    share(&alice, id, &carol, Level::Administer).await;
    share(&alice, id, &erin, Level::Administer).await;
    let restricted = space.create_restricted().await.unwrap();
    let below = event(&restricted);
    share(&alice, below, &bob, Level::Write).await;
    share(&alice, below, &carol, Level::Administer).await;
    for device in [&alice, &bob, &carol] {
        device.connect(&peer.origin).await.unwrap();
    }
    let plan = restricted.create_document().unwrap();
    add(&plan, "start ").await;
    until("Bob reads the start", async || {
        text(&bob, &restricted, plan.id()).await == "start "
    })
    .await;

    space.propose_checkpoint().await.unwrap();
    until("Carol votes", async || {
        carol
            .engine()
            .acknowledge_checkpoint(id)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    space.remove(bob.id()).await.unwrap();
    space.flush().await.unwrap();
    // Alice changes the restricted space's keys for the removal, and
    // writes there.
    let heal = alice.engine().heal(below).await.unwrap();
    add(&plan, "SECRET ").await;
    restricted.flush().await.unwrap();
    until("Carol reads the line", async || {
        text(&carol, &restricted, plan.id())
            .await
            .contains("SECRET")
    })
    .await;
    assert_eq!(in_effect(&alice, id).await, None);
    agree_out(&alice, &space, &bob, "Alice").await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    hand(&alice, &bob, id).await;
    hand(&alice, &bob, below).await;
    let holds = bob
        .engine()
        .read(&below, |replica| replica.secrets_held(&heal))
        .await
        .unwrap();
    assert!(!holds, "Bob holds the restricted space's new key");
    assert_eq!(text(&bob, &restricted, plan.id()).await, "start ");
    peer.shutdown().await;
}

/// Carol proposes the space's first checkpoint while Alice, before she
/// receives it, removes Erin, an administrator Carol's record keeps: the
/// checkpoint is contested at Alice, who never follows it. Carol then
/// removes Bob after it, and everyone connects. Alice holds Bob out of
/// the member list and the levels, and a key change she makes in the
/// restricted space below leaves him out: he reads nothing written there
/// after it.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_does_not_follow_the_checkpoint_gives_nothing_below_to_a_member_removed_after_it()
 {
    let peer = spawn_loopback().await.unwrap();
    let (alice, bob, carol, erin) = (open(1).await, open(2).await, open(3).await, open(5).await);
    let space = alice.create_space().await.unwrap();
    let id = event(&space);
    share(&alice, id, &bob, Level::Write).await;
    share(&alice, id, &carol, Level::Administer).await;
    share(&alice, id, &erin, Level::Administer).await;
    let restricted = space.create_restricted().await.unwrap();
    let below = event(&restricted);
    share(&alice, below, &bob, Level::Write).await;
    share(&alice, below, &carol, Level::Administer).await;
    hand(&alice, &carol, id).await;
    hand(&alice, &bob, id).await;
    let plan = restricted.create_document().unwrap();
    add(&plan, "start ").await;
    // No peer yet: the line stays on Alice's device until handed over.
    let _ = restricted.flush().await;
    hand(&alice, &bob, below).await;
    hand(&alice, &carol, below).await;
    assert_eq!(text(&bob, &restricted, plan.id()).await, "start ");

    // Apart: Carol proposes, Alice removes Erin, Carol removes Bob.
    let at_carol = carol.space(space.id()).await.unwrap();
    let checkpoint = at_carol.propose_checkpoint().await.unwrap();
    space.remove(erin.id()).await.unwrap();
    at_carol.remove(bob.id()).await.unwrap();
    for device in [&alice, &bob, &carol] {
        device.connect(&peer.origin).await.unwrap();
    }
    let bob_id = bob.engine().device_id();
    until("Alice holds Carol's removal of Bob", async || {
        let _ = at_carol.flush().await;
        alice
            .engine()
            .read(&id, |replica| replica.level_of(&bob_id).is_none())
            .await
            .unwrap()
    })
    .await;
    let status = alice.engine().checkpoint_status(&id).await.unwrap();
    assert_ne!(status.following, Some(checkpoint), "{status:?}");
    assert!(
        status.contested.iter().any(|c| c.id == checkpoint),
        "{status:?}"
    );
    let members = space.members().await.unwrap();
    assert!(members.iter().all(|member| member.id != bob.id()));

    // Alice changes the restricted space's keys and writes there.
    let heal = alice.engine().heal(below).await.unwrap();
    add(&plan, "SECRET ").await;
    restricted.flush().await.unwrap();
    until("Carol reads the line", async || {
        text(&carol, &restricted, plan.id())
            .await
            .contains("SECRET")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    hand(&alice, &bob, below).await;
    let holds = bob
        .engine()
        .read(&below, |replica| replica.secrets_held(&heal))
        .await
        .unwrap();
    assert!(!holds, "Bob holds the restricted space's new key");
    let given = bob
        .engine()
        .states_wrapped_for_me(&below, &alice.engine().events(&below).await);
    assert!(
        given.iter().all(|state| !state.ids().contains(&heal)),
        "a wrap of the new key for Bob"
    );
    assert_eq!(text(&bob, &restricted, plan.id()).await, "start ");
    peer.shutdown().await;
}
