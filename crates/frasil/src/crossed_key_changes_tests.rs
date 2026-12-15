//! A key change that crosses an admission "with history": its author had
//! not seen the admission, so its own delivery wraps nothing for the
//! newcomer. The newcomer is entitled to it (keys.md, 3.7 Entitlement and
//! the link gate, rule 3; ext-invite-links.md, 3.5 Keys, the successor as
//! a grant) and a writer that holds it delivers it (keys.md, 3.13
//! Deliveries, item 2), whether it stayed the current state or became an
//! input of a merge. Every replica counts whom such a delivery reached
//! (keys.md, 3.9 Healing, "Whom a delivery reached"), so the first one ends
//! the lack everywhere. A member admitted "from now on", a removed member
//! and a reader gain nothing they are not entitled to.

use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use crate::invite_links::{Claimant, MadeInvite};
use crate::maintenance::Maintained;
use crate::writer::Recipient;
use frasil_admission::ext_invite_links::{open_drop, read_fragment};
use frasil_events::EventId;
use frasil_keys::RotationSet;
use frasil_space::{Change, HistoryMode, Level, MemberRef, Via};
use std::sync::Arc;

/// Devices on one clock, which each round of upkeep moves past every rank
/// delay.
struct World {
    clock: Arc<ManualClock>,
}

impl World {
    fn new() -> Self {
        Self {
            clock: Arc::new(ManualClock::new(0, Some(1_792_540_800))),
        }
    }

    async fn device(&self, key: u8) -> Engine {
        Engine::create(
            Platform::memory().with_clock(self.clock.clone()),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("a device")
        .0
    }

    /// One round of upkeep: the clock moves past every rank delay, each of
    /// `writers` runs its maintenance once, and everyone takes everyone's
    /// events. Returns what the round signed.
    async fn round(&self, space: EventId, writers: &[&Engine], all: &[&Engine]) -> Signed {
        self.clock.advance(20);
        let mut signed = Signed::default();
        for writer in writers {
            signed.add(space, writer.maintain_all().await.unwrap());
        }
        sync(space, all).await;
        signed
    }

    /// Upkeep as a running client makes it: every `rotation_step` (5
    /// seconds) each of `writers` runs its maintenance, and what it signed
    /// reaches everyone before the next step. `steps` steps; returns what
    /// they signed.
    async fn steps(
        &self,
        space: EventId,
        writers: &[&Engine],
        all: &[&Engine],
        steps: usize,
    ) -> Signed {
        let mut signed = Signed::default();
        for _ in 0..steps {
            self.clock.advance(crate::maintenance::rotation_step());
            for writer in writers {
                signed.add(space, writer.maintain_all().await.unwrap());
                sync(space, all).await;
            }
        }
        signed
    }

    /// Eight rounds of upkeep.
    async fn upkeep(&self, space: EventId, writers: &[&Engine], all: &[&Engine]) {
        for _ in 0..8 {
            self.round(space, writers, all).await;
        }
    }
}

/// What upkeep signed in one space.
#[derive(Debug, Default)]
struct Signed {
    rotations: Vec<EventId>,
    deliveries: Vec<EventId>,
}

impl Signed {
    fn add(&mut self, space: EventId, maintained: Vec<(EventId, Maintained)>) {
        for (_, maintained) in maintained.into_iter().filter(|(s, _)| *s == space) {
            self.rotations.extend(maintained.rotation);
            self.deliveries.extend(maintained.delivery);
        }
    }
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.ingest(space, from.events(&space).await).await.unwrap();
}

async fn sync(space: EventId, all: &[&Engine]) {
    for _ in 0..2 {
        for to in all {
            for from in all {
                carry(from, to, space).await;
            }
        }
    }
}

/// A space of Alice's with Carol in it "with history", at `write` or
/// administering.
async fn space_with_carol(alice: &Engine, carol: &Engine, administers: bool) -> EventId {
    let space = alice.create_space().await.unwrap();
    if administers {
        alice
            .grant_administrator(
                space,
                carol.public_keys().clone(),
                0,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    } else {
        grant(alice, space, carol, Level::Write).await;
    }
    carol.follow(space).await;
    carry(alice, carol, space).await;
    space
}

/// `admin` grants `device` "with history" at `level`.
async fn grant(admin: &Engine, space: EventId, device: &Engine, level: Level) -> EventId {
    admin
        .grant_device(
            space,
            device.public_keys().clone(),
            level,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap()
}

/// How the newcomer is admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum By {
    Link,
    Device,
}

/// An admission that has been signed and that the newcomer has yet to take.
struct Admission {
    made: Option<MadeInvite>,
    grant: EventId,
}

/// `admin` signs the newcomer's admission at `level`.
async fn sign_admission(
    admin: &Engine,
    space: EventId,
    newcomer: &Engine,
    by: By,
    history: HistoryMode,
    level: Level,
) -> Admission {
    match by {
        By::Link => {
            let made = admin
                .make_invite(space, level, history, Claimant::Device, 3600, Vec::new())
                .await
                .unwrap();
            Admission {
                grant: made.entry,
                made: Some(made),
            }
        }
        By::Device => Admission {
            made: None,
            grant: admin
                .grant_device(
                    space,
                    newcomer.public_keys().clone(),
                    level,
                    history,
                    Via::Code,
                )
                .await
                .unwrap(),
        },
    }
}

/// The newcomer takes its admission from `admin` as it stands, with the
/// snapshot a member "from now on" starts from, and claims a link.
async fn take_admission(
    admin: &Engine,
    space: EventId,
    newcomer: &Engine,
    admission: &Admission,
    history: HistoryMode,
) {
    if let Some(made) = &admission.made {
        newcomer
            .begin_claim(&made.fragment, &made.drop)
            .await
            .unwrap();
        let link = read_fragment(&made.fragment).unwrap();
        if let Some(snapshot) = open_drop(&link.secret, &made.drop).unwrap().snapshot {
            let stored = admin.stored_object(&space, &snapshot).await.unwrap();
            newcomer
                .receive_object(space, &snapshot, &stored)
                .await
                .unwrap();
        }
        carry(admin, newcomer, space).await;
        newcomer.claim(space).await.unwrap();
    } else {
        newcomer.follow(space).await;
        if history == HistoryMode::FromNowOn {
            let snapshot = admin
                .newcomer_snapshot(&space, admission.grant)
                .await
                .unwrap();
            newcomer
                .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
                .await
                .unwrap();
        }
        carry(admin, newcomer, space).await;
    }
}

/// `admin` admits the newcomer "with history" at `write`, and the newcomer
/// takes its admission at once.
async fn admit(admin: &Engine, space: EventId, newcomer: &Engine, by: By) {
    let history = HistoryMode::WithHistory;
    let admission = sign_admission(admin, space, newcomer, by, history, Level::Write).await;
    take_admission(admin, space, newcomer, &admission, history).await;
}

/// Whether `engine` judges `event` valid.
async fn reads(engine: &Engine, space: EventId, event: EventId) -> bool {
    engine
        .read(&space, |r| r.status(&event).is_some_and(|s| s.is_valid()))
        .await
        .unwrap()
}

/// Whether `engine` holds the content key of `rotation`.
async fn holds(engine: &Engine, space: EventId, rotation: EventId) -> bool {
    engine
        .read(&space, |r| r.secrets_held(&rotation))
        .await
        .unwrap()
}

/// Whether `engine` holds the upload seed of the state of `rotation`.
async fn holds_upload(engine: &Engine, space: EventId, rotation: EventId) -> bool {
    engine
        .read(&space, |r| {
            r.state_upload(&RotationSet::single(rotation)).is_some()
        })
        .await
        .unwrap()
}

/// A roster event of Alice's that every member must come to read.
async fn roster_event(alice: &Engine, space: EventId, carol: &Engine) -> EventId {
    alice
        .set_suggester(space, MemberRef::device(carol.device_id()), true)
        .await
        .unwrap()
        .expect("a roster event")
}

/// Who makes the second key change, without Carol's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Second {
    Newcomer,
    Alice,
}

/// What the newcomer of [`crossed`] holds at the end.
struct Outcome {
    /// It reads a roster event Alice signed after everything.
    reads: bool,
    /// It holds Carol's key change, which crossed its admission.
    crossing: bool,
    /// It holds the space's first state, from before its admission.
    genesis: bool,
}

/// Carol changes the key without the newcomer's admission; the newcomer
/// joins; a second key change is made without Carol's; then everyone meets
/// and runs upkeep.
async fn crossed(by: By, second: Second, history: HistoryMode) -> Outcome {
    let world = World::new();
    let alice = world.device(1).await;
    let carol = world.device(3).await;
    let dave = world.device(4).await;
    let space = space_with_carol(&alice, &carol, false).await;
    let admission = sign_admission(&alice, space, &dave, by, history, Level::Write).await;
    let crossing = carol.heal(space).await.unwrap();
    take_admission(&alice, space, &dave, &admission, history).await;
    match second {
        Second::Newcomer => {
            dave.heal(space).await.unwrap();
        }
        Second::Alice => {
            carry(&dave, &alice, space).await;
            alice.heal(space).await.unwrap();
        }
    }
    let all = [&alice, &carol, &dave];
    sync(space, &all).await;
    world.upkeep(space, &all, &all).await;
    let after = roster_event(&alice, space, &carol).await;
    sync(space, &all).await;
    world.upkeep(space, &all, &all).await;
    Outcome {
        reads: reads(&dave, space, after).await,
        crossing: holds(&dave, space, crossing).await,
        genesis: holds(&dave, space, space).await,
    }
}

#[tokio::test]
async fn a_claimant_reads_on_after_a_key_change_crossed_its_invite_and_it_changed_the_key() {
    let out = crossed(By::Link, Second::Newcomer, HistoryMode::WithHistory).await;
    assert!(out.reads);
    assert!(out.crossing);
}

#[tokio::test]
async fn a_claimant_reads_on_after_a_key_change_crossed_its_invite_and_another_followed() {
    let out = crossed(By::Link, Second::Alice, HistoryMode::WithHistory).await;
    assert!(out.reads);
    assert!(out.crossing);
}

#[tokio::test]
async fn a_granted_device_reads_on_after_a_key_change_crossed_its_grant_and_it_changed_the_key() {
    let out = crossed(By::Device, Second::Newcomer, HistoryMode::WithHistory).await;
    assert!(out.reads);
    assert!(out.crossing);
}

#[tokio::test]
async fn a_granted_device_reads_on_after_a_key_change_crossed_its_grant_and_another_followed() {
    let out = crossed(By::Device, Second::Alice, HistoryMode::WithHistory).await;
    assert!(out.reads);
    assert!(out.crossing);
}

/// A member admitted "from now on", by a grant or by a link, reads on too,
/// and gains neither the key change that crossed its admission nor any key
/// from before it.
#[tokio::test]
async fn a_member_from_now_on_gains_no_key_from_a_crossed_key_change() {
    for by in [By::Link, By::Device] {
        for second in [Second::Newcomer, Second::Alice] {
            let out = crossed(by, second, HistoryMode::FromNowOn).await;
            assert!(out.reads, "{by:?} {second:?}");
            assert!(!out.crossing, "{by:?} {second:?}");
            assert!(!out.genesis, "{by:?} {second:?}");
        }
    }
}

/// Two members each change the key without the admission and without each
/// other's change: the newcomer lacks two inputs of a merge of three.
#[tokio::test]
async fn a_newcomer_reads_on_after_two_key_changes_crossed_its_admission() {
    for by in [By::Link, By::Device] {
        let world = World::new();
        let alice = world.device(1).await;
        let bob = world.device(2).await;
        let carol = world.device(3).await;
        let dave = world.device(4).await;
        let space = space_with_carol(&alice, &carol, false).await;
        grant(&alice, space, &bob, Level::Write).await;
        bob.follow(space).await;
        carry(&alice, &bob, space).await;
        carry(&alice, &carol, space).await;
        let history = HistoryMode::WithHistory;
        let admission = sign_admission(&alice, space, &dave, by, history, Level::Write).await;
        let first = carol.heal(space).await.unwrap();
        let second = bob.heal(space).await.unwrap();
        take_admission(&alice, space, &dave, &admission, history).await;
        dave.heal(space).await.unwrap();
        let all = [&alice, &bob, &carol, &dave];
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        let after = roster_event(&alice, space, &carol).await;
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        assert!(reads(&dave, space, after).await, "{by:?}");
        assert!(holds(&dave, space, first).await, "{by:?}");
        assert!(holds(&dave, space, second).await, "{by:?}");
    }
}

/// Two people join by link close together. Carol's key change crosses the
/// first invite; the first claimant changes the key itself; the second
/// invite is made under Carol's key change, and its successor delivers
/// that state to the second claimant alone, which every replica counts as
/// a delivery to that claimant only. Both claimants read on: the first
/// lacks Carol's key change, the second the first claimant's.
#[tokio::test]
async fn two_claimants_read_on_after_key_changes_crossed_both_invites() {
    let world = World::new();
    let alice = world.device(1).await;
    let carol = world.device(3).await;
    let dave = world.device(4).await;
    let erin = world.device(5).await;
    let space = space_with_carol(&alice, &carol, false).await;
    admit(&alice, space, &dave, By::Link).await;
    let daves = dave.heal(space).await.unwrap();
    // Carol has not seen the first invite; Alice takes Carol's key change
    // and has not seen Dave's claim.
    let carols = carol.heal(space).await.unwrap();
    carry(&carol, &alice, space).await;
    let history = HistoryMode::WithHistory;
    let second = sign_admission(&alice, space, &erin, By::Link, history, Level::Write).await;
    let made = second.made.as_ref().unwrap();
    erin.begin_claim(&made.fragment, &made.drop).await.unwrap();
    carry(&alice, &erin, space).await;
    carry(&dave, &erin, space).await;
    erin.claim(space).await.unwrap();
    let all = [&alice, &carol, &dave, &erin];
    sync(space, &all).await;
    world.upkeep(space, &all, &all).await;
    let after = roster_event(&alice, space, &carol).await;
    sync(space, &all).await;
    world.upkeep(space, &all, &all).await;
    assert!(reads(&dave, space, after).await, "the first claimant");
    assert!(reads(&erin, space, after).await, "the second claimant");
    assert!(holds(&dave, space, carols).await);
    assert!(holds(&erin, space, daves).await);
}

/// A newcomer that lacks the current merged state, and one of its inputs,
/// still receives them when another member is admitted before any writer's
/// upkeep ran: the later grant's deliveries count for its own newcomer.
#[tokio::test]
async fn a_later_admission_does_not_hide_what_an_earlier_newcomer_lacks() {
    for by in [By::Link, By::Device] {
        let world = World::new();
        let alice = world.device(1).await;
        let carol = world.device(3).await;
        let dave = world.device(4).await;
        let erin = world.device(5).await;
        let space = space_with_carol(&alice, &carol, false).await;
        let history = HistoryMode::WithHistory;
        let admission = sign_admission(&alice, space, &dave, by, history, Level::Write).await;
        let crossing = carol.heal(space).await.unwrap();
        take_admission(&alice, space, &dave, &admission, history).await;
        dave.heal(space).await.unwrap();
        sync(space, &[&alice, &carol, &dave]).await;
        admit(&alice, space, &erin, By::Device).await;
        let all = [&alice, &carol, &dave, &erin];
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        let after = roster_event(&alice, space, &carol).await;
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        assert!(reads(&dave, space, after).await, "{by:?}");
        assert!(reads(&erin, space, after).await, "{by:?}");
        assert!(holds(&dave, space, crossing).await, "{by:?}");
    }
}

/// An administrator admitted "from now on" admits a newcomer "with
/// history": it holds nothing from before its own break, so it cannot wrap
/// that state, and a member that holds it delivers it.
#[tokio::test]
async fn a_newcomer_whose_granter_lacks_history_receives_it_from_another_member() {
    let world = World::new();
    let alice = world.device(1).await;
    let bob = world.device(2).await;
    let dave = world.device(4).await;
    let space = alice.create_space().await.unwrap();
    let admitting = alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            0,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    bob.follow(space).await;
    bob.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(&alice, &bob, space).await;
    let granted = grant(&bob, space, &dave, Level::Write).await;
    dave.follow(space).await;
    carry(&bob, &dave, space).await;
    let all = [&alice, &bob, &dave];
    sync(space, &all).await;
    world.upkeep(space, &all, &all).await;
    assert!(reads(&dave, space, granted).await);
    // The first state, from before the granter's own admission.
    assert!(holds(&dave, space, space).await);
    // Bob, admitted "from now on", gained nothing from before its break.
    assert!(!holds(&bob, space, space).await);
}

/// The granter goes away as soon as it has granted, and takes no part in
/// what follows: another member that holds the key change delivers it.
#[tokio::test]
async fn a_newcomer_whose_granter_went_away_receives_it_from_another_member() {
    for by in [By::Link, By::Device] {
        let world = World::new();
        let alice = world.device(1).await;
        let carol = world.device(3).await;
        let dave = world.device(4).await;
        let space = space_with_carol(&alice, &carol, true).await;
        let history = HistoryMode::WithHistory;
        let admission = sign_admission(&alice, space, &dave, by, history, Level::Write).await;
        let crossing = carol.heal(space).await.unwrap();
        take_admission(&alice, space, &dave, &admission, history).await;
        dave.heal(space).await.unwrap();
        // Alice is gone: only Carol and Dave meet and run upkeep.
        let here = [&carol, &dave];
        sync(space, &here).await;
        world.upkeep(space, &here, &here).await;
        let after = carol
            .set_suggester(space, MemberRef::device(dave.device_id()), true)
            .await
            .unwrap()
            .expect("a roster event");
        sync(space, &here).await;
        world.upkeep(space, &here, &here).await;
        assert!(reads(&dave, space, after).await, "{by:?}");
        assert!(holds(&dave, space, crossing).await, "{by:?}");
    }
}

/// The key change that crosses the admission is a removal by another
/// administrator: the newcomer opens it, and its roster drops the removed
/// member.
#[tokio::test]
async fn a_newcomer_reads_a_removal_that_crossed_its_admission() {
    for by in [By::Link, By::Device] {
        let world = World::new();
        let alice = world.device(1).await;
        let bob = world.device(2).await;
        let carol = world.device(3).await;
        let dave = world.device(4).await;
        let space = space_with_carol(&alice, &carol, true).await;
        grant(&alice, space, &bob, Level::Write).await;
        carry(&alice, &carol, space).await;
        let history = HistoryMode::WithHistory;
        let admission = sign_admission(&alice, space, &dave, by, history, Level::Write).await;
        let removal = carol
            .remove(space, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        take_admission(&alice, space, &dave, &admission, history).await;
        dave.heal(space).await.unwrap();
        let all = [&alice, &carol, &dave];
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        let after = roster_event(&alice, space, &carol).await;
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        assert!(reads(&dave, space, after).await, "{by:?}");
        assert!(reads(&dave, space, removal).await, "{by:?}");
        let bobs = bob.device_id();
        assert!(
            dave.read(&space, |r| r.level_of(&bobs).is_none())
                .await
                .unwrap(),
            "{by:?}"
        );
    }
}

/// The admission is in a roster event that also removes a member, so it
/// rotates; Carol's key change crosses it and the two merge.
#[tokio::test]
async fn a_newcomer_admitted_in_an_event_that_rotates_reads_on_after_a_crossed_key_change() {
    let world = World::new();
    let alice = world.device(1).await;
    let bob = world.device(2).await;
    let carol = world.device(3).await;
    let dave = world.device(4).await;
    let space = space_with_carol(&alice, &carol, false).await;
    grant(&alice, space, &bob, Level::Write).await;
    carry(&alice, &carol, space).await;
    alice
        .sign_roster(
            space,
            vec![
                Change::remove(MemberRef::device(bob.device_id())),
                Change::grant_device(
                    dave.public_keys().clone(),
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                ),
            ],
        )
        .await
        .unwrap();
    let crossing = carol.heal(space).await.unwrap();
    dave.follow(space).await;
    carry(&alice, &dave, space).await;
    let all = [&alice, &carol, &dave];
    sync(space, &all).await;
    world.upkeep(space, &all, &all).await;
    let after = roster_event(&alice, space, &carol).await;
    sync(space, &all).await;
    world.upkeep(space, &all, &all).await;
    assert!(reads(&dave, space, after).await);
    assert!(holds(&dave, space, crossing).await);
}

/// A newcomer that lacks a crossed key change changes the key a second
/// time before any delivery reaches it.
#[tokio::test]
async fn a_newcomer_that_changes_the_key_twice_before_it_holds_everything_reads_on() {
    for by in [By::Link, By::Device] {
        let world = World::new();
        let alice = world.device(1).await;
        let carol = world.device(3).await;
        let dave = world.device(4).await;
        let space = space_with_carol(&alice, &carol, false).await;
        let history = HistoryMode::WithHistory;
        let admission = sign_admission(&alice, space, &dave, by, history, Level::Write).await;
        let crossing = carol.heal(space).await.unwrap();
        take_admission(&alice, space, &dave, &admission, history).await;
        dave.heal(space).await.unwrap();
        let all = [&alice, &carol, &dave];
        sync(space, &all).await;
        dave.heal(space).await.unwrap();
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        let after = roster_event(&alice, space, &carol).await;
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        assert!(reads(&dave, space, after).await, "{by:?}");
        assert!(holds(&dave, space, crossing).await, "{by:?}");
    }
}

/// A person of two devices is admitted "with history", by a grant or by a
/// link one device claims, and a key change crosses the admission: both
/// devices read on.
#[tokio::test]
async fn both_devices_of_a_person_read_on_after_a_crossed_key_change() {
    for by_link in [false, true] {
        let world = World::new();
        let alice = world.device(1).await;
        let carol = world.device(3).await;
        let laptop = world.device(5).await;
        let phone = world.device(6).await;
        let person = laptop.make_person(&[50; 32]).await.unwrap().person;
        let (keys, proof) = phone.list_keys(&person, &laptop.device_id());
        laptop.add_device(keys, proof).await.unwrap();
        phone
            .adopt_person(person, laptop.list_events(&person).await, &[6; 32])
            .await
            .unwrap();
        let space = space_with_carol(&alice, &carol, false).await;
        let mut made = None;
        if by_link {
            made = Some(
                alice
                    .make_invite(
                        space,
                        Level::Write,
                        HistoryMode::WithHistory,
                        Claimant::Person,
                        3600,
                        Vec::new(),
                    )
                    .await
                    .unwrap(),
            );
        } else {
            alice
                .receive_list(laptop.list_events(&person).await)
                .await
                .unwrap();
            alice
                .grant_person(
                    space,
                    person,
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
        }
        let crossing = carol.heal(space).await.unwrap();
        if let Some(made) = &made {
            laptop
                .begin_claim(&made.fragment, &made.drop)
                .await
                .unwrap();
            carry(&alice, &laptop, space).await;
            laptop.claim(space).await.unwrap();
        } else {
            laptop.follow(space).await;
            carry(&alice, &laptop, space).await;
        }
        phone.follow(space).await;
        carry(&laptop, &alice, space).await;
        alice.heal(space).await.unwrap();
        let all = [&alice, &carol, &laptop, &phone];
        for member in all {
            let _ = member.receive_list(laptop.list_events(&person).await).await;
        }
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        let after = roster_event(&alice, space, &carol).await;
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        for (name, device) in [("laptop", &laptop), ("phone", &phone)] {
            assert!(
                reads(device, space, after).await,
                "by_link={by_link} {name}"
            );
            assert!(
                holds(device, space, crossing).await,
                "by_link={by_link} {name}"
            );
        }
    }
}

/// A member removed before any delivery reached it gains nothing: neither
/// the key change that crossed its admission nor the removal's key.
#[tokio::test]
async fn a_removed_member_gains_no_key_from_a_crossed_key_change() {
    for by in [By::Link, By::Device] {
        let world = World::new();
        let alice = world.device(1).await;
        let carol = world.device(3).await;
        let dave = world.device(4).await;
        let space = space_with_carol(&alice, &carol, false).await;
        let history = HistoryMode::WithHistory;
        let admission = sign_admission(&alice, space, &dave, by, history, Level::Write).await;
        let crossing = carol.heal(space).await.unwrap();
        take_admission(&alice, space, &dave, &admission, history).await;
        dave.heal(space).await.unwrap();
        let members = [&alice, &carol];
        carry(&dave, &alice, space).await;
        sync(space, &members).await;
        let removal = alice
            .remove(space, MemberRef::device(dave.device_id()))
            .await
            .unwrap();
        let all = [&alice, &carol, &dave];
        sync(space, &all).await;
        world.upkeep(space, &members, &all).await;
        let after = roster_event(&alice, space, &carol).await;
        sync(space, &all).await;
        world.upkeep(space, &members, &all).await;
        assert!(!holds(&dave, space, crossing).await, "{by:?}");
        assert!(!holds(&dave, space, removal).await, "{by:?}");
        assert!(!reads(&dave, space, after).await, "{by:?}");
        assert!(reads(&carol, space, after).await, "{by:?}");
    }
}

/// A member "from now on" admitted while a newcomer "with history" still
/// lacks a crossed key change: the delivery that repairs the newcomer
/// wraps nothing for the member "from now on", which is entitled to none
/// of it.
#[tokio::test]
async fn a_member_from_now_on_gains_nothing_from_a_delivery_to_a_newcomer_with_history() {
    let world = World::new();
    let alice = world.device(1).await;
    let carol = world.device(3).await;
    let dave = world.device(4).await;
    let frank = world.device(7).await;
    let space = space_with_carol(&alice, &carol, false).await;
    let history = HistoryMode::WithHistory;
    let admission = sign_admission(&alice, space, &dave, By::Link, history, Level::Write).await;
    let crossing = carol.heal(space).await.unwrap();
    take_admission(&alice, space, &dave, &admission, history).await;
    let daves = dave.heal(space).await.unwrap();
    sync(space, &[&alice, &carol, &dave]).await;
    let from_now_on = HistoryMode::FromNowOn;
    let later = sign_admission(&alice, space, &frank, By::Device, from_now_on, Level::Write).await;
    take_admission(&alice, space, &frank, &later, from_now_on).await;
    let all = [&alice, &carol, &dave, &frank];
    sync(space, &all).await;
    world.upkeep(space, &all, &all).await;
    let after = roster_event(&alice, space, &carol).await;
    sync(space, &all).await;
    world.upkeep(space, &all, &all).await;
    assert!(reads(&dave, space, after).await);
    assert!(holds(&dave, space, crossing).await);
    assert!(reads(&frank, space, after).await);
    assert!(!holds(&frank, space, crossing).await);
    assert!(!holds(&frank, space, daves).await);
    assert!(!holds(&frank, space, space).await);
}

/// A reader admitted "with history", by a grant or by a link at `read`,
/// receives the key change that crossed its admission, as it is entitled
/// to, and with it no upload seed; neither does a reader already in the
/// space, for which the same deliveries wrap the state again.
#[tokio::test]
async fn readers_receive_a_crossed_key_change_without_its_upload_seed() {
    for by in [By::Link, By::Device] {
        let world = World::new();
        let alice = world.device(1).await;
        let bob = world.device(2).await;
        let carol = world.device(3).await;
        let dave = world.device(4).await;
        let space = space_with_carol(&alice, &carol, false).await;
        grant(&alice, space, &bob, Level::Read).await;
        bob.follow(space).await;
        carry(&alice, &bob, space).await;
        carry(&alice, &carol, space).await;
        let history = HistoryMode::WithHistory;
        let admission = sign_admission(&alice, space, &dave, by, history, Level::Read).await;
        let crossing = carol.heal(space).await.unwrap();
        take_admission(&alice, space, &dave, &admission, history).await;
        carry(&dave, &alice, space).await;
        let second = alice.heal(space).await.unwrap();
        let all = [&alice, &bob, &carol, &dave];
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        let after = roster_event(&alice, space, &carol).await;
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        assert!(reads(&dave, space, after).await, "{by:?}");
        assert!(holds(&dave, space, crossing).await, "{by:?}");
        for (name, reader) in [("newcomer", &dave), ("bob", &bob)] {
            for (state, rotation) in [("first", space), ("crossing", crossing), ("second", second)]
            {
                // A claimant holds the upload seed of the state its invite
                // key received, whatever its level, to store its successor
                // (ext-invite-links.md, "Keys", receipt).
                if by == By::Link && name == "newcomer" && state == "first" {
                    continue;
                }
                assert!(
                    !holds_upload(reader, space, rotation).await,
                    "{by:?} {name} {state}"
                );
            }
        }
        assert!(holds_upload(&carol, space, crossing).await, "{by:?}");
    }
}

/// A newcomer already stuck: no upkeep ran while the key changes crossed,
/// and a writer delivered it the merged state whole, to it alone, in a key
/// event every replica counts for no one. One writer's upkeep then repairs
/// it, with nothing asked of the newcomer.
#[tokio::test]
async fn one_writers_upkeep_repairs_a_newcomer_already_stuck() {
    for by in [By::Link, By::Device] {
        let world = World::new();
        let alice = world.device(1).await;
        let carol = world.device(3).await;
        let dave = world.device(4).await;
        let space = space_with_carol(&alice, &carol, false).await;
        let history = HistoryMode::WithHistory;
        let admission = sign_admission(&alice, space, &dave, by, history, Level::Write).await;
        let crossing = carol.heal(space).await.unwrap();
        take_admission(&alice, space, &dave, &admission, history).await;
        dave.heal(space).await.unwrap();
        let all = [&alice, &carol, &dave];
        sync(space, &all).await;
        // The merged state whole, for the newcomer alone.
        carol
            .deliver(
                space,
                vec![Recipient {
                    keys: dave.public_keys().clone(),
                    writes: true,
                    propagates: true,
                }],
            )
            .await
            .unwrap();
        let after = roster_event(&alice, space, &carol).await;
        sync(space, &all).await;
        assert!(!reads(&dave, space, after).await, "{by:?}: stuck");
        assert!(!holds(&dave, space, crossing).await, "{by:?}: stuck");
        // Only Alice runs upkeep.
        world.upkeep(space, &[&alice], &all).await;
        assert!(reads(&dave, space, after).await, "{by:?}");
        assert!(holds(&dave, space, crossing).await, "{by:?}");
    }
}

/// Upkeep ends: once every member holds what it is entitled to, further
/// rounds sign nothing.
#[tokio::test]
async fn upkeep_signs_nothing_once_every_member_holds_its_keys() {
    for by in [By::Link, By::Device] {
        let world = World::new();
        let alice = world.device(1).await;
        let carol = world.device(3).await;
        let dave = world.device(4).await;
        let space = space_with_carol(&alice, &carol, false).await;
        let history = HistoryMode::WithHistory;
        let admission = sign_admission(&alice, space, &dave, by, history, Level::Write).await;
        carol.heal(space).await.unwrap();
        take_admission(&alice, space, &dave, &admission, history).await;
        dave.heal(space).await.unwrap();
        let all = [&alice, &carol, &dave];
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        world.upkeep(space, &all, &all).await;
        let held = alice.events(&space).await.len();
        for _ in 0..6 {
            let signed = world.round(space, &all, &all).await;
            assert!(
                signed.rotations.is_empty() && signed.deliveries.is_empty(),
                "{by:?}: {signed:?}"
            );
        }
        assert_eq!(alice.events(&space).await.len(), held, "{by:?}");
    }
}

/// A laptop closed while a colleague joins "with history": it changes the
/// key while away, and the colleague's claim is followed by a key change
/// of its own. Once the laptop is back and the key changes merge, the
/// colleague reads within one round of upkeep.
#[tokio::test]
async fn a_newcomer_reads_within_one_round_after_a_device_away_during_its_join_returns() {
    for by in [By::Link, By::Device] {
        let world = World::new();
        let alice = world.device(1).await;
        let carol = world.device(3).await;
        let dave = world.device(4).await;
        let space = space_with_carol(&alice, &carol, false).await;
        let here = [&alice, &dave];
        // The laptop is away: it changes the key, and sees nothing else.
        let crossing = carol.heal(space).await.unwrap();
        admit(&alice, space, &dave, by).await;
        sync(space, &here).await;
        alice.heal(space).await.unwrap();
        sync(space, &here).await;
        world.upkeep(space, &here, &here).await;
        // The laptop is back. Within one round, 20 seconds of upkeep every
        // 5 seconds, the colleague holds its key change.
        let all = [&alice, &carol, &dave];
        sync(space, &all).await;
        world.steps(space, &all, &all, 4).await;
        assert!(holds(&dave, space, crossing).await, "{by:?}");
        let after = roster_event(&alice, space, &carol).await;
        sync(space, &all).await;
        assert!(reads(&dave, space, after).await, "{by:?}");
    }
}

/// A person's device that the space's list copies lack receives the
/// current state in a delivery made for every inside device, which no
/// writer then repeats. When the person adds a device later, the device
/// that adds it delivers the current state to it in the same full form,
/// and no writer delivers it again.
#[tokio::test]
async fn a_persons_new_device_receives_the_current_state_once() {
    let world = World::new();
    let alice = world.device(1).await;
    let carol = world.device(3).await;
    let laptop = world.device(5).await;
    let phone = world.device(6).await;
    let person = laptop.make_person(&[50; 32]).await.unwrap().person;
    let space = space_with_carol(&alice, &carol, false).await;
    alice
        .receive_list(laptop.list_events(&person).await)
        .await
        .unwrap();
    alice
        .grant_person(
            space,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    laptop.follow(space).await;
    let all = [&alice, &carol, &laptop];
    sync(space, &all).await;
    // The space's list copies lack the laptop's add: one writer delivers
    // the current state to it, for every inside device, and publishes the
    // list.
    let first = world.steps(space, &all, &all, 40).await.deliveries;
    assert_eq!(first.len(), 1, "{first:?}");
    // The phone joins the person; the laptop's copy of the list holds it,
    // and the space's copies do not.
    let (keys, proof) = phone.list_keys(&person, &laptop.device_id());
    laptop.add_device(keys, proof).await.unwrap();
    phone
        .adopt_person(person, laptop.list_events(&person).await, &[6; 32])
        .await
        .unwrap();
    phone.follow(space).await;
    let all = [&alice, &carol, &laptop, &phone];
    sync(space, &all).await;
    let current = alice
        .read(&space, |r| r.current().cloned())
        .await
        .unwrap()
        .expect("a current state");
    assert!(
        phone
            .read(&space, |r| r.state_key(&current).is_some())
            .await
            .unwrap()
    );
    let deliveries = world.steps(space, &all, &all, 40).await.deliveries;
    assert!(deliveries.is_empty(), "{deliveries:?}");
    let quiet = world.steps(space, &all, &all, 12).await;
    assert!(
        quiet.deliveries.is_empty() && quiet.rotations.is_empty(),
        "{quiet:?}"
    );
}

/// A key event that only delivers the current state, made for every inside
/// device while a claimed invite key was still in the roster at its place:
/// it wraps the state for the invite key, as that key was inside for its
/// author. The heal the claim calls for comes once, and no other.
#[tokio::test]
async fn a_delivery_made_while_a_claimed_invite_key_was_in_the_roster_heals_only_once() {
    for full in [false, true] {
        let world = World::new();
        let alice = world.device(1).await;
        let carol = world.device(3).await;
        let dave = world.device(4).await;
        let space = space_with_carol(&alice, &carol, false).await;
        let history = HistoryMode::WithHistory;
        let admission = sign_admission(&alice, space, &dave, By::Link, history, Level::Write).await;
        sync(space, &[&alice, &carol]).await;
        take_admission(&alice, space, &dave, &admission, history).await;
        if full {
            // Carol has not seen the claim: for it the invite key is inside.
            let state = carol.lock().await;
            let replica = state.replicas.get(&space).unwrap();
            let everyone = carol.recipients_after(replica, &[], &state.lists, &state.replicas);
            drop(state);
            assert_eq!(everyone.len(), 3);
            carol.deliver(space, everyone).await.unwrap();
        }
        let all = [&alice, &carol, &dave];
        sync(space, &all).await;
        let rotations = world.steps(space, &all, &all, 40).await.rotations;
        assert_eq!(rotations.len(), 1, "full={full}: {rotations:?}");
        let after = roster_event(&alice, space, &carol).await;
        sync(space, &all).await;
        assert!(reads(&dave, space, after).await, "full={full}");
    }
}

/// The content states each delivery of `event` names, as `engine` holds it.
async fn delivered_by(engine: &Engine, space: EventId, event: EventId) -> Vec<RotationSet> {
    engine
        .read(&space, |r| {
            let Some(event) = r.log().and_then(|log| log.event(event)) else {
                return Vec::new();
            };
            crate::replica::visible(event)
                .map(|v| {
                    v.deliveries
                        .iter()
                        .filter_map(|d| match &d.key_name {
                            Some(frasil_keys::KeyName::Set(set)) => Some(set.clone()),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default()
        })
        .await
        .unwrap()
}

/// A space of Alice's with Bob and Carol writing, where Carol's key change
/// crossed Dave's admission and stays current: Dave lacks it, and Carol's
/// upkeep is due to deliver it.
async fn dave_lacks_carols_key_change(world: &World) -> (Engine, Engine, Engine, Engine, EventId) {
    let alice = world.device(1).await;
    let bob = world.device(2).await;
    let carol = world.device(3).await;
    let dave = world.device(4).await;
    let space = space_with_carol(&alice, &carol, false).await;
    grant(&alice, space, &bob, Level::Write).await;
    bob.follow(space).await;
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    carol.heal(space).await.unwrap();
    admit(&alice, space, &dave, By::Device).await;
    sync(space, &[&alice, &bob, &carol, &dave]).await;
    world.clock.advance(200);
    let lacks = carol
        .read(&space, |r| r.lacking().map(|l| l.devices.clone()))
        .await
        .unwrap();
    assert_eq!(lacks, Some(vec![dave.device_id().0]));
    (alice, bob, carol, dave, space)
}

/// Carol runs its upkeep with `events` waiting for the device behind it,
/// or taken first.
async fn upkeep_with(carol: &Engine, space: EventId, events: Vec<Vec<u8>>, queued: bool) {
    if queued {
        let guard = carol.lock().await;
        let (maintained, ingested, ()) =
            tokio::join!(carol.maintain(space), carol.ingest(space, events), async {
                drop(guard)
            });
        ingested.unwrap();
        maintained.unwrap();
    } else {
        carol.ingest(space, events).await.unwrap();
        carol.maintain(space).await.unwrap();
    }
}

/// A member removed while another member's upkeep runs, with the removal
/// waiting for the device behind it, receives neither the key its removal
/// made nor anything after: the delivery is planned and signed against the
/// roster in one step (keys.md, 3.13 Deliveries). So whether the removed
/// member is any member or the one that lacks the state upkeep delivers.
#[tokio::test]
async fn a_member_removed_while_upkeep_runs_receives_nothing_from_its_removal() {
    for queued in [false, true] {
        for lacking in [false, true] {
            let world = World::new();
            let (alice, bob, carol, dave, space) = dave_lacks_carols_key_change(&world).await;
            let removed = if lacking { &dave } else { &bob };
            let removal = alice
                .remove(space, MemberRef::device(removed.device_id()))
                .await
                .unwrap();
            upkeep_with(&carol, space, alice.events(&space).await, queued).await;
            let all = [&alice, &bob, &carol, &dave];
            sync(space, &all).await;
            world.upkeep(space, &all, &all).await;
            let after = roster_event(&alice, space, &carol).await;
            sync(space, &all).await;
            let case = format!("queued={queued} lacking={lacking}");
            assert!(!holds(removed, space, removal).await, "{case}");
            assert!(!reads(removed, space, after).await, "{case}");
            let stays = if lacking { &bob } else { &dave };
            assert!(reads(stays, space, after).await, "{case}");
        }
    }
}

/// A member lowered to `read` while another member's upkeep runs receives
/// no upload seed of the key its lowering made, nor of any after.
#[tokio::test]
async fn a_member_lowered_while_upkeep_runs_receives_no_upload_seed() {
    for queued in [false, true] {
        let world = World::new();
        let (alice, bob, carol, dave, space) = dave_lacks_carols_key_change(&world).await;
        let lowering = alice
            .set_level(space, MemberRef::device(bob.device_id()), Level::Read)
            .await
            .unwrap();
        upkeep_with(&carol, space, alice.events(&space).await, queued).await;
        let all = [&alice, &bob, &carol, &dave];
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        let later = alice.heal(space).await.unwrap();
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        assert!(holds(&bob, space, lowering).await, "queued={queued}");
        assert!(
            !holds_upload(&bob, space, lowering).await,
            "queued={queued}"
        );
        assert!(holds(&bob, space, later).await, "queued={queued}");
        assert!(!holds_upload(&bob, space, later).await, "queued={queued}");
        assert!(holds_upload(&dave, space, later).await, "queued={queued}");
    }
}

/// A person's device that its list revokes while another member's upkeep
/// runs, with the list's revocation waiting for the device behind it,
/// reads nothing after the space's response to the revocation.
#[tokio::test]
async fn a_persons_device_revoked_while_upkeep_runs_reads_nothing_after() {
    for queued in [false, true] {
        let world = World::new();
        let alice = world.device(1).await;
        let carol = world.device(3).await;
        let dave = world.device(4).await;
        let laptop = world.device(5).await;
        let phone = world.device(6).await;
        let person = laptop.make_person(&[50; 32]).await.unwrap().person;
        let (keys, proof) = phone.list_keys(&person, &laptop.device_id());
        laptop.add_device(keys, proof).await.unwrap();
        phone
            .adopt_person(person, laptop.list_events(&person).await, &[6; 32])
            .await
            .unwrap();
        let space = space_with_carol(&alice, &carol, false).await;
        for engine in [&alice, &carol] {
            engine
                .receive_list(laptop.list_events(&person).await)
                .await
                .unwrap();
        }
        alice
            .grant_person(
                space,
                person,
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        laptop.follow(space).await;
        phone.follow(space).await;
        let all = [&alice, &carol, &dave, &laptop, &phone];
        sync(space, &all[..2]).await;
        sync(space, &[&alice, &carol, &laptop, &phone]).await;
        // Carol's key change crosses Dave's admission and stays current.
        carol.heal(space).await.unwrap();
        admit(&alice, space, &dave, By::Device).await;
        sync(space, &all).await;
        world.clock.advance(200);
        let lacks = carol
            .read(&space, |r| r.lacking().map(|l| l.devices.clone()))
            .await
            .unwrap();
        assert_eq!(lacks, Some(vec![dave.device_id().0]), "queued={queued}");
        // The laptop revokes the phone, and Alice makes the space's
        // cascaded rotation; both reach Carol while its upkeep runs.
        laptop.revoke_device(phone.device_id()).await.unwrap();
        alice
            .receive_list(laptop.list_events(&person).await)
            .await
            .unwrap();
        carry(&laptop, &alice, space).await;
        let mut cascade = None;
        for _ in 0..4 {
            cascade = alice.maintain(space).await.unwrap().rotation;
            if cascade.is_some() {
                break;
            }
            world.clock.advance(200);
        }
        let cascade = cascade.expect("the cascaded rotation");
        upkeep_with(&carol, space, alice.events(&space).await, queued).await;
        sync(space, &all).await;
        world.upkeep(space, &all, &all).await;
        let after = roster_event(&alice, space, &carol).await;
        sync(space, &all).await;
        assert!(!holds(&phone, space, cascade).await, "queued={queued}");
        assert!(!reads(&phone, space, after).await, "queued={queued}");
        assert!(reads(&laptop, space, after).await, "queued={queued}");
        assert!(reads(&dave, space, after).await, "queued={queued}");
    }
}

/// A delivery planned for every inside device before a removal, a
/// lowering or a list's revocation, and signed after it, as a list add's
/// or a person's new device's is, wraps for the removed member nothing,
/// and for the lowered one no upload seed (keys.md, 3.13 Deliveries).
#[tokio::test]
async fn a_delivery_planned_before_a_removal_or_lowering_wraps_by_the_roster_at_signing() {
    for lower in [false, true] {
        let world = World::new();
        let alice = world.device(1).await;
        let bob = world.device(2).await;
        let carol = world.device(3).await;
        let space = space_with_carol(&alice, &carol, false).await;
        grant(&alice, space, &bob, Level::Write).await;
        bob.follow(space).await;
        let all = [&alice, &bob, &carol];
        sync(space, &all).await;
        let planned = {
            let state = carol.lock().await;
            let replica = state.replicas.get(&space).unwrap();
            carol.recipients_after(replica, &[], &state.lists, &state.replicas)
        };
        assert!(
            planned
                .iter()
                .any(|r| r.keys.device_id() == bob.device_id() && r.writes)
        );
        let change = if lower {
            alice
                .set_level(space, MemberRef::device(bob.device_id()), Level::Read)
                .await
                .unwrap()
        } else {
            alice
                .remove(space, MemberRef::device(bob.device_id()))
                .await
                .unwrap()
        };
        carry(&alice, &carol, space).await;
        let (_, wraps) = carol
            .deliver_if(space, planned, false)
            .await
            .unwrap()
            .expect("a delivery");
        assert_eq!(wraps.contains_key(&bob.device_id()), lower);
        sync(space, &all).await;
        assert_eq!(holds(&bob, space, change).await, lower);
        assert!(!holds_upload(&bob, space, change).await);
    }
}

/// A state lacked a second time, by a later newcomer, is delivered by one
/// writer: the rank delay counts from the first sight of this lack, not of
/// the earlier one (keys.md, 3.11 The rank and the delay).
#[tokio::test]
async fn a_state_lacked_again_is_delivered_by_one_writer() {
    let world = World::new();
    let alice = world.device(1).await;
    let carol = world.device(3).await;
    let dave = world.device(4).await;
    let erin = world.device(5).await;
    let frank = world.device(6).await;
    let space = space_with_carol(&alice, &carol, false).await;
    let history = HistoryMode::WithHistory;
    let admission = sign_admission(&alice, space, &dave, By::Device, history, Level::Write).await;
    let crossing = carol.heal(space).await.unwrap();
    take_admission(&alice, space, &dave, &admission, history).await;
    dave.heal(space).await.unwrap();
    let three = [&alice, &carol, &dave];
    sync(space, &three).await;
    world.upkeep(space, &three, &three).await;
    assert!(holds(&dave, space, crossing).await);
    // Frank administers "from now on": it holds nothing from before.
    let admitting = alice
        .grant_administrator(
            space,
            frank.public_keys().clone(),
            0,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    frank.follow(space).await;
    frank
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(&alice, &frank, space).await;
    let four = [&alice, &carol, &dave, &frank];
    sync(space, &four).await;
    world.upkeep(space, &four, &four).await;
    // Frank admits Erin "with history"; no time passes, and every writer
    // runs its upkeep at the same instant.
    grant(&frank, space, &erin, Level::Write).await;
    erin.follow(space).await;
    carry(&frank, &erin, space).await;
    let all = [&alice, &carol, &dave, &erin, &frank];
    sync(space, &all).await;
    let mut delivered: Vec<RotationSet> = Vec::new();
    for writer in all {
        for (_, maintained) in writer.maintain_all().await.unwrap() {
            if let Some(delivery) = maintained.delivery {
                delivered.extend(delivered_by(writer, space, delivery).await);
            }
        }
    }
    assert!(!delivered.is_empty());
    let mut once = delivered.clone();
    once.sort();
    once.dedup();
    assert_eq!(once.len(), delivered.len(), "{delivered:?}");
    sync(space, &all).await;
    world.upkeep(space, &all, &all).await;
    assert!(holds(&erin, space, crossing).await);
    assert!(holds(&erin, space, space).await);
    let after = roster_event(&alice, space, &carol).await;
    sync(space, &all).await;
    assert!(reads(&erin, space, after).await);
}

/// A delivery beside a roster event that grants one member and changes
/// another's label reached the member it grants: the changed member
/// receives nothing beside it and is not counted (keys.md, 3.9 Healing,
/// "Whom a delivery reached"), so upkeep delivers nothing again.
#[tokio::test]
async fn a_grant_beside_another_members_change_is_counted_for_the_newcomer() {
    let world = World::new();
    let alice = world.device(1).await;
    let bob = world.device(2).await;
    let carol = world.device(3).await;
    let space = space_with_carol(&alice, &carol, false).await;
    let label = Change {
        label: Some("editor".to_owned()),
        ..Change::new(
            frasil_space::change::Op::Change,
            Some(MemberRef::device(carol.device_id())),
        )
    };
    let grant = Change::grant_device(
        bob.public_keys().clone(),
        Level::Write,
        HistoryMode::WithHistory,
        Via::Code,
    );
    alice.sign_roster(space, vec![grant, label]).await.unwrap();
    bob.follow(space).await;
    let all = [&alice, &bob, &carol];
    sync(space, &all).await;
    let signed = world.steps(space, &all, &all, 12).await;
    assert!(signed.deliveries.is_empty(), "{signed:?}");
    assert!(signed.rotations.is_empty(), "{signed:?}");
    let after = roster_event(&alice, space, &carol).await;
    sync(space, &all).await;
    assert!(reads(&bob, space, after).await);
}
