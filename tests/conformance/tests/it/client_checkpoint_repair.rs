//! An administrator the record of the checkpoint in effect gives no `slot`
//! entry, through a live peer on loopback (roster.md, 3.15.7, "Repair"). A
//! checkpoint in the first form gives such an administrator, Dave, no
//! `slot` entry, and every device votes for it as for any other.
//! Dave's device proposes the next checkpoint in the second
//! form with feature 4 and takes the slot back, also when he is the only
//! administrator left; several such administrators repair themselves in
//! turn; and when Dave's device is silent another administrator marks him
//! dormant, has a second-form checkpoint take effect, and removes him with
//! no twin, disowning his slot first.

use std::time::{Duration, Instant};

use frasil::{CheckpointId, CheckpointPolicy, Device, Level, MemberId, Options, Space, Storage};
use frasil_conformance::spawn_loopback;
use frasil_events::EventId;
use frasil_space::{HistoryMode, MemberRef, Via};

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

/// `by` makes `to` an administrator of `space` at `rank` and hands it what
/// `by` holds.
async fn admit(by: &Device, space: EventId, to: &Device, rank: u8) {
    let keys = to.engine().public_keys().clone();
    by.engine()
        .grant_device_at(
            space,
            keys,
            Level::Administer,
            Some(rank),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    to.engine().follow(space).await;
    let events = by.engine().events(&space).await;
    to.engine().ingest(space, events).await.unwrap();
}

async fn until(what: &str, mut holds: impl AsyncFnMut() -> bool) {
    let begin = Instant::now();
    while !holds().await {
        assert!(begin.elapsed() < Duration::from_secs(60), "{what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn in_effect(device: &Device, space: EventId) -> Option<CheckpointId> {
    device
        .engine()
        .checkpoint_status(&space)
        .await
        .unwrap()
        .in_effect
}

/// The pending checkpoint `c` as `at` reports it: the features its record
/// uses and the administrators whose slots it leaves out.
async fn pending(
    at: &Device,
    space: EventId,
    c: CheckpointId,
) -> Option<(Vec<u16>, Vec<MemberId>)> {
    at.engine()
        .checkpoint_status(&space)
        .await
        .unwrap()
        .pending
        .into_iter()
        .find(|pending| pending.id == c)
        .map(|pending| (pending.uses, pending.slots_left_out))
}

/// Every device in `voters` votes for what it follows and flushes, until
/// `c` is in effect at each of them.
async fn takes_effect(voters: &[&Device], space: &Space, c: CheckpointId) {
    let id = event(space);
    until("the checkpoint takes effect", async || {
        for device in voters {
            let _ = device.engine().acknowledge_checkpoint(id).await;
            let _ = device.space(space.id()).await.unwrap().flush().await;
        }
        let mut all = true;
        for device in voters {
            all &= in_effect(device, id).await == Some(c);
        }
        all
    })
    .await;
}

/// `at` sees the pending checkpoint `c`.
async fn sees(at: &Device, space: EventId, c: CheckpointId) {
    until("the checkpoint arrives", async || {
        pending(at, space, c).await.is_some()
    })
    .await;
}

/// The enrolments `at` holds in `space`.
async fn enrolments(at: &Device, space: EventId) -> Vec<Vec<u8>> {
    at.engine()
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| {
            frasil_events::decode(signed).is_ok_and(|event| {
                event.kind() == frasil_events::kind::STORAGE
                    && matches!(
                        frasil_peers::body::StorageBody::read(event.unverified_body()),
                        Ok(frasil_peers::body::StorageBody::Enrol { .. })
                    )
            })
        })
        .collect()
}

/// `who`, connected, enrols its slot, and `at` holds the enrolment.
async fn enrols(who: &Device, at: &Device, space: &Space) {
    let id = event(space);
    let before = enrolments(at, id).await;
    let mut signed = None;
    until("an enrolment", async || {
        let _ = who.engine().enrol(&id).await;
        signed = enrolments(who, id)
            .await
            .into_iter()
            .find(|e| !before.contains(e));
        signed.is_some()
    })
    .await;
    let signed = signed.unwrap();
    at.engine().ingest(id, vec![signed.clone()]).await.unwrap();
    until("the enrolment arrives", async || {
        let _ = who.space(space.id()).await.unwrap().flush().await;
        at.engine().events(&id).await.contains(&signed)
    })
    .await;
}

/// `by` proposes a checkpoint in the first form, as a client without the
/// rule of roster.md, 3.15.7, "The form of a proposal".
async fn propose_in_the_first_form(by: &Device, space: &Space) -> CheckpointId {
    by.engine().propose_in_the_first_form(true);
    let proposed = by
        .space(space.id())
        .await
        .unwrap()
        .propose_checkpoint()
        .await;
    by.engine().propose_in_the_first_form(false);
    proposed.unwrap()
}

async fn level(at: &Device, space: EventId, who: &Device) -> Option<Level> {
    let id = who.engine().device_id();
    at.engine()
        .read(&space, |replica| replica.level_of(&id))
        .await
        .unwrap()
}

async fn valid(at: &Device, space: EventId, event: EventId) -> bool {
    at.engine()
        .read(&space, |replica| {
            replica
                .status(&event)
                .is_some_and(frasil_space::Status::is_valid)
        })
        .await
        .unwrap()
}

/// Alice and Carol administer a space with a first checkpoint in effect;
/// each of `newcomers` is made an administrator after it and enrols; Alice
/// then proposes in the first form, leaving each of them without a slot,
/// and everyone votes, so the checkpoint takes effect.
async fn left_out(
    peer: &frasil_relay::testing::TestPeer,
    newcomers: &[&Device],
) -> (Device, Device, Space, CheckpointId) {
    let (alice, carol) = (open(1).await, open(3).await);
    let space = alice.create_space().await.unwrap();
    let id = event(&space);
    admit(&alice, id, &carol, 200).await;
    for device in [&alice, &carol] {
        device.connect(&peer.origin).await.unwrap();
    }
    enrols(&carol, &alice, &space).await;
    let first = space.propose_checkpoint().await.unwrap();
    takes_effect(&[&alice, &carol], &space, first).await;
    for (i, newcomer) in newcomers.iter().enumerate() {
        admit(&alice, id, newcomer, 100 - i as u8).await;
        newcomer.connect(&peer.origin).await.unwrap();
        enrols(newcomer, &alice, &space).await;
    }
    let mut voters = vec![&alice, &carol];
    voters.extend(newcomers);
    let c = propose_in_the_first_form(&alice, &space).await;
    sees(&carol, id, c).await;
    let (uses, out) = pending(&carol, id, c).await.unwrap();
    assert!(uses.is_empty(), "the first form");
    let mut want: Vec<MemberId> = newcomers.iter().map(|d| d.id()).collect();
    want.sort();
    let mut out = out;
    out.sort();
    assert_eq!(out, want, "it leaves out each newcomer's slot");
    takes_effect(&voters, &space, c).await;
    (alice, carol, space, c)
}

/// `who` proposes the next checkpoint itself: in the second form with
/// feature 4, leaving out no slot, and it takes effect.
async fn repairs(who: &Device, voters: &[&Device], space: &Space) -> CheckpointId {
    let id = event(space);
    let c = who
        .space(space.id())
        .await
        .unwrap()
        .propose_checkpoint()
        .await
        .unwrap();
    sees(voters[0], id, c).await;
    let (uses, out) = pending(voters[0], id, c).await.unwrap();
    assert_eq!(uses, vec![4], "the second form");
    assert!(
        !out.contains(&who.id()),
        "its record names the proposer's slot"
    );
    takes_effect(voters, space, c).await;
    c
}

/// Dave's device works: he proposes the next checkpoint and takes his slot
/// back with it; Carol then removes him with a twin, and it stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_left_without_a_slot_takes_it_back_through_a_peer() {
    let peer = spawn_loopback().await.unwrap();
    let dave = open(4).await;
    let (alice, carol, space, _) = left_out(&peer, &[&dave]).await;
    let id = event(&space);
    let all = [&alice, &carol, &dave];
    repairs(&dave, &all, &space).await;
    let removal = carol
        .engine()
        .remove(id, MemberRef::device(dave.engine().device_id()))
        .await
        .unwrap();
    until("the removal stands everywhere", async || {
        let _ = carol.space(space.id()).await.unwrap().flush().await;
        valid(&alice, id, removal).await && level(&alice, id, &dave).await.is_none()
    })
    .await;
    peer.shutdown().await;
}

/// Dave is the only administrator left: Alice and Carol step down to
/// `write` after the checkpoint that leaves him out takes effect, and Dave
/// takes his slot back with a checkpoint only he votes for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_only_administrator_left_without_a_slot_takes_it_back_through_a_peer() {
    let peer = spawn_loopback().await.unwrap();
    let dave = open(4).await;
    let (alice, carol, space, _) = left_out(&peer, &[&dave]).await;
    let id = event(&space);
    for (by, who) in [(&alice, &carol), (&alice, &alice)] {
        by.engine()
            .set_level(
                id,
                MemberRef::device(who.engine().device_id()),
                Level::Write,
            )
            .await
            .unwrap();
        let _ = by.space(space.id()).await.unwrap().flush().await;
    }
    until("Dave is the only administrator", async || {
        level(&dave, id, &alice).await == Some(Level::Write)
            && level(&dave, id, &carol).await == Some(Level::Write)
    })
    .await;
    let c = dave
        .space(space.id())
        .await
        .unwrap()
        .propose_checkpoint()
        .await
        .unwrap();
    takes_effect(&[&dave, &alice, &carol], &space, c).await;
    // A raise signs a twin by a pseudonym in the raiser's slot: Dave holds
    // one again.
    let raise = dave
        .engine()
        .raise(id, MemberRef::device(carol.engine().device_id()), 50)
        .await
        .unwrap();
    until("Carol administers again", async || {
        let _ = dave.space(space.id()).await.unwrap().flush().await;
        valid(&alice, id, raise).await && level(&alice, id, &carol).await == Some(Level::Administer)
    })
    .await;
    peer.shutdown().await;
}

/// Dave and Erin are both left without a slot; each repairs itself in
/// turn, one checkpoint each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn several_administrators_left_without_a_slot_repair_themselves_in_turn() {
    let peer = spawn_loopback().await.unwrap();
    let (dave, erin) = (open(4).await, open(5).await);
    let (alice, carol, space, _) = left_out(&peer, &[&dave, &erin]).await;
    let all = [&alice, &carol, &dave, &erin];
    repairs(&dave, &all, &space).await;
    repairs(&erin, &all, &space).await;
    peer.shutdown().await;
}

/// Dave's device falls silent once the checkpoint that leaves him out is
/// in effect. The next checkpoint would wait for him, so Alice marks him
/// dormant; her checkpoint, in the second form with feature 4, gives him no
/// slot either and takes effect. Alice removes him with no twin, her
/// pseudonym disowning his slot first, and the removal stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_administrator_left_without_a_slot_is_marked_dormant_and_removed_through_a_peer() {
    let peer = spawn_loopback().await.unwrap();
    let dave = open(4).await;
    let (alice, carol, space, _) = left_out(&peer, &[&dave]).await;
    let id = event(&space);
    dave.close().await.unwrap();

    let dave_id = MemberRef::device(dave.engine().device_id());
    alice.engine().set_dormant(id, dave_id, true).await.unwrap();
    let next = space.propose_checkpoint().await.unwrap();
    sees(&carol, id, next).await;
    let (uses, out) = pending(&carol, id, next).await.unwrap();
    assert_eq!(uses, vec![4], "the second form");
    assert_eq!(out, vec![dave.id()], "Dave has no slot there");
    takes_effect(&[&alice, &carol], &space, next).await;

    let removal = alice.engine().remove(id, dave_id).await.unwrap();
    until("the removal stands at Carol", async || {
        let _ = space.flush().await;
        valid(&carol, id, removal).await && level(&carol, id, &dave).await.is_none()
    })
    .await;
    peer.shutdown().await;
}

/// `to`, connected to no peer, takes every event and object `from` holds.
async fn hand(from: &Device, to: &Device, space: EventId) {
    let (from, to) = (from.engine(), to.engine());
    let _ = to.ingest(space, from.events(&space).await).await;
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &object).await;
        }
    }
}

/// Carol holds a slot and votes last for the checkpoint that leaves Dave
/// out: her connection is closed while Alice and Dave vote for it through
/// the peer, she takes their votes from Alice by hand and votes offline,
/// her device first, so the checkpoint is in effect in her view before her
/// pseudonym votes. Her pseudonym still votes for its cut, so once she is
/// connected again Dave takes his slot back with the next checkpoint, and
/// a further checkpoint takes effect after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slot_holder_that_votes_last_still_votes_for_the_cut_and_the_repair_follows_through_a_peer()
 {
    let peer = spawn_loopback().await.unwrap();
    let (alice, carol, dave) = (open(1).await, open(3).await, open(4).await);
    let space = alice.create_space().await.unwrap();
    let id = event(&space);
    admit(&alice, id, &carol, 200).await;
    alice.connect(&peer.origin).await.unwrap();
    let link = carol.connect(&peer.origin).await.unwrap();
    enrols(&carol, &alice, &space).await;
    let first = space.propose_checkpoint().await.unwrap();
    takes_effect(&[&alice, &carol], &space, first).await;
    admit(&alice, id, &dave, 100).await;
    dave.connect(&peer.origin).await.unwrap();
    enrols(&dave, &alice, &space).await;
    until("Carol holds Dave's enrolment", async || {
        hand(&alice, &carol, id).await;
        enrolments(&carol, id).await.len() == enrolments(&alice, id).await.len()
    })
    .await;
    link.close();

    let c = propose_in_the_first_form(&alice, &space).await;
    sees(&dave, id, c).await;
    let carol_id = carol.id();
    until("only Carol is waited for", async || {
        let mut only_carol = true;
        for device in [&alice, &dave] {
            let _ = device.engine().acknowledge_checkpoint(id).await;
            let _ = device.space(space.id()).await.unwrap().flush().await;
        }
        for device in [&alice, &dave] {
            let waiting = device
                .engine()
                .checkpoint_status(&id)
                .await
                .unwrap()
                .pending
                .into_iter()
                .find(|pending| pending.id == c)
                .map(|pending| pending.waiting_for);
            only_carol &= waiting == Some(vec![carol_id]);
        }
        only_carol
    })
    .await;
    assert_ne!(in_effect(&carol, id).await, Some(c), "Carol has not voted");
    hand(&alice, &carol, id).await;
    hand(&dave, &carol, id).await;
    carol.engine().acknowledge_checkpoint(id).await.unwrap();
    assert_eq!(in_effect(&carol, id).await, Some(c), "Carol votes last");
    carol.connect(&peer.origin).await.unwrap();
    takes_effect(&[&alice, &carol, &dave], &space, c).await;

    let all = [&alice, &carol, &dave];
    let mut repair = None;
    until("Dave proposes the repair", async || {
        for device in all {
            let _ = device.space(space.id()).await.unwrap().flush().await;
        }
        repair = dave
            .space(space.id())
            .await
            .unwrap()
            .propose_checkpoint()
            .await
            .ok();
        repair.is_some()
    })
    .await;
    let repair = repair.unwrap();
    sees(&alice, id, repair).await;
    let (uses, out) = pending(&alice, id, repair).await.unwrap();
    assert_eq!(uses, vec![4], "the second form");
    assert!(out.is_empty(), "its record names Dave's slot");
    takes_effect(&all, &space, repair).await;
    let further = space.propose_checkpoint().await.unwrap();
    takes_effect(&all, &space, further).await;
    peer.shutdown().await;
}
