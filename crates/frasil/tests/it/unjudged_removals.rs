//! A device that holds a space event it cannot judge yet, by an
//! administrator, hands out no keys, and goes on writing (roster.md, 3.18
//! Handing out keys while an event waits): the event may remove a member
//! its view still names. The events of one administrator hold it back for
//! a minute at most, those of all that administer three minutes, and those
//! of all that no longer do a minute more, with time coming back a second
//! in every ten.
#![cfg(feature = "adapter-loro")]

use std::sync::Arc;

use frasil::advanced::maintenance::Maintained;
use frasil::advanced::platform::ManualClock;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil::{CheckpointPolicy, Error};
use frasil_events::{EventId, kind};
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;

async fn device_on(platform: Platform, key: u8) -> Engine {
    let (device, _) = Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .unwrap();
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

async fn device_at(key: u8, clock: &Arc<ManualClock>) -> Engine {
    device_on(Platform::memory().with_clock(clock.clone()), key).await
}

async fn write(device: &Engine, space: EventId, doc: &Opening, line: &str) {
    device
        .edit_document(space, doc, |doc| {
            doc.get_text("body").insert(0, line).unwrap();
        })
        .await
        .unwrap();
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    match device.document(&space, &doc.stream()).await {
        Ok(doc) => doc.get_text("body").to_string(),
        Err(_) => String::new(),
    }
}

async fn grant(
    by: &Engine,
    to: &Engine,
    space: EventId,
    level: Level,
    history: HistoryMode,
) -> frasil::Result<EventId> {
    let keys = to.public_keys().clone();
    match level {
        Level::Administer => {
            by.grant_administrator(space, keys, 10, history, Via::Code)
                .await
        }
        _ => {
            by.grant_device(space, keys, level, history, Via::Code)
                .await
        }
    }
}

async fn events(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
}

async fn objects(from: &Engine, to: &Engine, space: EventId) {
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &object).await.unwrap();
        }
    }
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    events(from, to, space).await;
    objects(from, to, space).await;
}

/// The one event `id` of `from`'s log, alone, so that `to` holds it
/// without its parents.
async fn alone(from: &Engine, to: &Engine, space: EventId, id: EventId) {
    let one: Vec<Vec<u8>> = from
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).unwrap().id() == id)
        .collect();
    assert_eq!(one.len(), 1);
    to.ingest(space, one).await.unwrap();
}

async fn holds(device: &Engine, space: EventId, rotation: EventId) -> bool {
    device
        .read(&space, |replica| replica.secrets_held(&rotation))
        .await
        .unwrap()
}

async fn valid(device: &Engine, space: EventId, event: EventId) -> bool {
    device
        .read(&space, |replica| {
            replica
                .status(&event)
                .is_some_and(|status| status.is_valid())
        })
        .await
        .unwrap()
}

fn waits<T: core::fmt::Debug>(signed: frasil::Result<T>) -> bool {
    matches!(signed, Err(Error::SyncBeforeWriting))
}

struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    bob: Engine,
    carol: Engine,
    dave: Engine,
    space: EventId,
    doc: Opening,
}

/// Alice and Carol administer and Bob writes; Carol's device is made on
/// `carol_platform`.
async fn scene_with(carol_platform: impl FnOnce(Platform) -> Platform) -> Scene {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = device_at(1, &clock).await;
    let bob = device_at(2, &clock).await;
    let carol = device_on(
        carol_platform(Platform::memory().with_clock(clock.clone())),
        3,
    )
    .await;
    let dave = device_at(4, &clock).await;
    let space = alice.create_space().await.unwrap();
    let history = HistoryMode::WithHistory;
    grant(&alice, &bob, space, Level::Write, history)
        .await
        .unwrap();
    grant(&alice, &carol, space, Level::Administer, history)
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "start ").await;
    for other in [&bob, &carol] {
        carry(&alice, other, space).await;
    }
    Scene {
        clock,
        alice,
        bob,
        carol,
        dave,
        space,
        doc,
    }
}

async fn scene() -> Scene {
    scene_with(|platform| platform).await
}

impl Scene {
    /// Alice proposes a checkpoint and removes Bob after it. Carol receives
    /// both, and not the checkpoint's record.
    async fn removed_without_the_record(&self) -> EventId {
        let space = self.space;
        self.alice.propose_checkpoint(space).await.unwrap();
        let removal = self
            .alice
            .remove(space, MemberRef::device(self.bob.device_id()))
            .await
            .unwrap();
        events(&self.alice, &self.carol, space).await;
        assert!(!valid(&self.carol, space, removal).await);
        removal
    }

    /// Alice writes, then heals; Carol receives the heal alone, without
    /// the edit it rests on.
    async fn heal_without_its_parent(&self) -> EventId {
        write(&self.alice, self.space, &self.doc, "parent ").await;
        let heal = self.alice.heal(self.space).await.unwrap();
        alone(&self.alice, &self.carol, self.space, heal).await;
        heal
    }

    async fn admit(&self) -> frasil::Result<EventId> {
        let (carol, dave) = (&self.carol, &self.dave);
        grant(
            carol,
            dave,
            self.space,
            Level::Write,
            HistoryMode::FromNowOn,
        )
        .await
    }
}

/// The record of a checkpoint is missing, and a removal follows the
/// checkpoint. Carol admits no one, heals not, removes no one and her
/// upkeep signs nothing; she writes meanwhile. Once the record arrives she
/// signs again at once, and Bob gets nothing of it.
#[tokio::test]
async fn a_checkpoint_without_its_record_holds_back_what_hands_out_keys() {
    let scene = scene().await;
    let (space, carol, bob) = (scene.space, &scene.carol, &scene.bob);
    let removal = scene.removed_without_the_record().await;

    assert!(!carol.may_sign(&space).await);
    assert!(waits(scene.admit().await));
    assert!(waits(carol.heal(space).await));
    assert!(waits(carol.propose_checkpoint(space).await));
    let member = MemberRef::device(bob.device_id());
    assert!(waits(carol.remove(space, member).await));
    let before = carol.events(&space).await.len();
    carol.maintain(space).await.unwrap();
    carol.maintain_all().await.unwrap();
    // Nothing that hands out keys: no space event.
    let space_events = carol.events(&space).await[before..]
        .iter()
        .filter(|signed| frasil_events::decode(signed).unwrap().kind() == kind::SPACE)
        .count();
    assert_eq!(space_events, 0);
    write(carol, space, &scene.doc, "meanwhile ").await;

    objects(&scene.alice, carol, space).await;
    assert!(valid(carol, space, removal).await);
    assert!(carol.may_sign(&space).await);
    let admission = scene.admit().await.unwrap();
    write(carol, space, &scene.doc, "SECRET ").await;
    carry(carol, bob, space).await;
    assert!(!holds(bob, space, admission).await);
    assert!(!text(bob, space, &scene.doc).await.contains("SECRET"));
    carry(carol, &scene.alice, space).await;
    assert!(valid(&scene.alice, space, admission).await);
}

/// The same for a space event whose parent is missing: the device holds it
/// pending.
#[tokio::test]
async fn a_removal_without_its_parent_holds_back_what_hands_out_keys() {
    let scene = scene().await;
    let space = scene.space;
    write(&scene.alice, space, &scene.doc, "parent ").await;
    let removal = scene
        .alice
        .remove(space, MemberRef::device(scene.bob.device_id()))
        .await
        .unwrap();
    alone(&scene.alice, &scene.carol, space, removal).await;
    assert!(waits(scene.admit().await));
    carry(&scene.alice, &scene.carol, space).await;
    let admission = scene.admit().await.unwrap();
    carry(&scene.carol, &scene.bob, space).await;
    assert!(!holds(&scene.bob, space, admission).await);
}

/// A device that holds streams only waits the same way.
#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn a_partial_device_waits_for_the_record() {
    let scene = scene_with(Platform::holding_streams_only).await;
    let (space, carol) = (scene.space, &scene.carol);
    let removal = scene.removed_without_the_record().await;
    assert!(waits(scene.admit().await));
    assert!(waits(carol.heal(space).await));
    write(carol, space, &scene.doc, "meanwhile ").await;
    objects(&scene.alice, carol, space).await;
    assert!(valid(carol, space, removal).await);
    let admission = scene.admit().await.unwrap();
    carry(carol, &scene.bob, space).await;
    assert!(!holds(&scene.bob, space, admission).await);
}

/// No administrator keeps another device from changing members for good:
/// its events hold the device back a minute in all, however many of them
/// wait, and the minute comes back a second for every ten that pass with
/// none of them counting.
#[tokio::test]
async fn one_administrators_events_hold_a_device_back_a_minute_in_all() {
    let scene = scene().await;
    let (space, carol, clock) = (scene.space, &scene.carol, &scene.clock);
    scene.removed_without_the_record().await;
    clock.advance(40);
    assert!(!carol.may_sign(&space).await);
    objects(&scene.alice, carol, space).await;
    assert!(carol.may_sign(&space).await);

    // Another event that waits has the 20 seconds left.
    scene.heal_without_its_parent().await;
    assert!(!carol.may_sign(&space).await);
    clock.advance(19);
    assert!(!carol.may_sign(&space).await);
    clock.advance(1);
    assert!(carol.may_sign(&space).await);
    // More of Alice's events that wait add nothing: neither those that
    // arrive with the minute spent, nor several at once.
    scene.heal_without_its_parent().await;
    assert!(carol.may_sign(&space).await);
    scene.heal_without_its_parent().await;
    assert!(carol.may_sign(&space).await);
    scene.admit().await.unwrap();

    // A hundred seconds with none of Alice's events counting give ten
    // back.
    carry(&scene.alice, carol, space).await;
    clock.advance(100);
    scene.heal_without_its_parent().await;
    assert!(!carol.may_sign(&space).await);
    clock.advance(9);
    assert!(!carol.may_sign(&space).await);
    clock.advance(1);
    assert!(carol.may_sign(&space).await);

    // Ten minutes give the whole minute back.
    carry(&scene.alice, carol, space).await;
    clock.advance(600);
    scene.heal_without_its_parent().await;
    assert!(!carol.may_sign(&space).await);
    clock.advance(59);
    assert!(!carol.may_sign(&space).await);
    clock.advance(1);
    assert!(carol.may_sign(&space).await);
}

/// An event waited out holds nothing back and does not stop time coming
/// back: with Alice's first event still waiting, unjudged, a hundred
/// seconds give ten back all the same, and a new event of hers holds the
/// device for those ten.
#[tokio::test]
async fn an_event_waited_out_does_not_stop_time_coming_back() {
    let scene = scene().await;
    let (space, carol, clock) = (scene.space, &scene.carol, &scene.clock);
    scene.heal_without_its_parent().await;
    clock.advance(60);
    assert!(carol.may_sign(&space).await);
    scene.heal_without_its_parent().await;
    assert!(
        carol.may_sign(&space).await,
        "it arrived with the minute spent"
    );
    clock.advance(100);
    scene.heal_without_its_parent().await;
    assert!(!carol.may_sign(&space).await, "ten seconds came back");
    clock.advance(9);
    assert!(!carol.may_sign(&space).await);
    clock.advance(1);
    assert!(carol.may_sign(&space).await);
    // The first events never hold the device again.
    clock.advance(600);
    let refreshed = scene.alice.new_document().unwrap();
    write(&scene.alice, space, &refreshed, "other ").await;
    let edit = scene.alice.events(&space).await;
    let last = frasil_events::decode(edit.last().unwrap()).unwrap().id();
    alone(&scene.alice, carol, space, last).await;
    assert!(carol.may_sign(&space).await);
}

/// Administrators an administrator made, removed again, each send events
/// the device cannot judge, one after another. They no longer administer
/// in its view, so they share the allowance of those that administered: a
/// minute, then a second in every eleven, is all they hold it back.
#[tokio::test]
async fn administrators_made_and_removed_hold_a_device_back_a_minute_then_one_second_in_eleven() {
    let scene = scene().await;
    let (space, alice, carol, clock) = (scene.space, &scene.alice, &scene.carol, &scene.clock);
    let mut made = Vec::new();
    for key in 20..32u8 {
        let device = device_at(key, clock).await;
        grant(
            alice,
            &device,
            space,
            Level::Administer,
            HistoryMode::WithHistory,
        )
        .await
        .unwrap();
        carry(alice, &device, space).await;
        made.push(device);
    }
    // Each prepares an event whose parent Carol never gets.
    let mut first = Vec::new();
    for device in &made {
        write(device, space, &scene.doc, "p ").await;
        first.push(device.heal(space).await.unwrap());
    }
    carry(alice, carol, space).await;
    for device in &made {
        carol
            .remove(space, MemberRef::device(device.device_id()))
            .await
            .unwrap();
    }
    assert!(carol.may_sign(&space).await);
    let (mut held, mut seconds) = (0, 0u64);
    for round in 0..2 {
        for (device, prepared) in made.iter().zip(&first) {
            let id = match round {
                0 => *prepared,
                _ => {
                    write(device, space, &scene.doc, "q ").await;
                    device.heal(space).await.unwrap()
                }
            };
            alone(device, carol, space, id).await;
            for _ in 0..60 {
                if !carol.may_sign(&space).await {
                    held += 1;
                }
                seconds += 1;
                clock.advance(1);
            }
        }
    }
    // Held h of n seconds: h <= 60 + (n - h) / 10.
    let bound = (600 + seconds) / 11;
    println!("held {held} s of {seconds}, bound {bound}");
    assert!(held <= bound, "held {held} s of {seconds}");
    assert!(held >= 60, "held {held} s of {seconds}");
}

/// Administrators made and removed again keep on signing on their old
/// view, and spend all they may of holding the device back, and keep it
/// spent. A removal by an administrator that then arrives without its
/// record is waited for all the same: they spend nothing of what waits for
/// it, and the removed member gets no keys.
#[tokio::test]
async fn former_administrators_spend_nothing_of_the_wait_for_a_removal() {
    let scene = scene().await;
    let (space, alice, carol, clock) = (scene.space, &scene.alice, &scene.carol, &scene.clock);
    let mut made = Vec::new();
    for key in 20..23u8 {
        let device = device_at(key, clock).await;
        grant(
            alice,
            &device,
            space,
            Level::Administer,
            HistoryMode::WithHistory,
        )
        .await
        .unwrap();
        carry(alice, &device, space).await;
        made.push(device);
    }
    for device in &made {
        alice
            .remove(space, MemberRef::device(device.device_id()))
            .await
            .unwrap();
    }
    carry(alice, carol, space).await;
    for device in &made {
        let level = carol
            .read(&space, |replica| replica.level_of(&device.device_id()))
            .await
            .unwrap();
        assert_eq!(level, None);
    }
    assert!(carol.may_sign(&space).await);
    // Each sends an event Carol cannot judge, a minute apart; then one of
    // them sends another every eleven seconds.
    let (mut held, mut seconds) = (0u64, 0u64);
    let mut send = async |device: &Engine, line: &str, wait: u64| {
        write(device, space, &scene.doc, line).await;
        let id = device.heal(space).await.unwrap();
        alone(device, carol, space, id).await;
        for _ in 0..wait {
            if !carol.may_sign(&space).await {
                held += 1;
            }
            seconds += 1;
            clock.advance(1);
        }
    };
    for device in &made {
        send(device, "p ", 60).await;
    }
    for _ in 0..30 {
        send(&made[0], "q ", 11).await;
    }
    println!("held {held} s of {seconds}");
    let removal = scene.removed_without_the_record().await;
    assert!(waits(scene.admit().await));
    // Still at the end of the minute.
    clock.advance(59);
    assert!(waits(scene.admit().await));
    objects(alice, carol, space).await;
    assert!(valid(carol, space, removal).await);
    let admission = scene.admit().await.unwrap();
    write(carol, space, &scene.doc, "SECRET ").await;
    carry(carol, &scene.bob, space).await;
    assert!(!holds(&scene.bob, space, admission).await);
    assert!(!text(&scene.bob, space, &scene.doc).await.contains("SECRET"));
    assert!(held <= (600 + seconds) / 11, "held {held} s of {seconds}");
}

/// Short ordinary waits, such as a record a second behind its checkpoint,
/// spend nothing that does not come back: sixty of them, five minutes
/// apart, leave the minute whole, and a removal that arrives without its
/// record then still holds the device back.
#[tokio::test]
async fn short_waits_leave_the_protection_whole() {
    let scene = scene().await;
    let (space, carol, clock) = (scene.space, &scene.carol, &scene.clock);
    for _ in 0..60 {
        scene.heal_without_its_parent().await;
        assert!(!carol.may_sign(&space).await);
        clock.advance(1);
        carry(&scene.alice, carol, space).await;
        assert!(carol.may_sign(&space).await);
        clock.advance(300);
    }
    scene.removed_without_the_record().await;
    assert!(waits(scene.admit().await));
    clock.advance(59);
    assert!(!carol.may_sign(&space).await);
    objects(&scene.alice, carol, space).await;
    let admission = scene.admit().await.unwrap();
    carry(carol, &scene.bob, space).await;
    assert!(!holds(&scene.bob, space, admission).await);
}

/// A vote hands out no keys: a device held back by an event it cannot
/// judge still votes for the checkpoint that waits for it.
#[tokio::test]
async fn a_device_held_back_still_votes() {
    let scene = scene().await;
    let (space, carol) = (scene.space, &scene.carol);
    scene.alice.propose_checkpoint(space).await.unwrap();
    carry(&scene.alice, carol, space).await;
    scene.heal_without_its_parent().await;
    assert!(!carol.may_sign(&space).await);
    let vote = carol.acknowledge_checkpoint(space).await.unwrap();
    assert!(vote.is_some());
}

/// Body keys hand whoever holds the state they are sealed under the keys
/// of the events they name: none while the device is held back.
#[tokio::test]
async fn a_device_held_back_publishes_no_body_keys() {
    let scene = scene().await;
    let (space, carol) = (scene.space, &scene.carol);
    let heal = scene.alice.heal(space).await.unwrap();
    carry(&scene.alice, carol, space).await;
    scene.removed_without_the_record().await;
    assert!(waits(carol.publish_body_keys(space, &[heal]).await));
    objects(&scene.alice, carol, space).await;
    carol.publish_body_keys(space, &[heal]).await.unwrap();
}

/// Granting a space hands the space it is granted to that space's grant
/// key: not while the granted space holds the device back.
#[tokio::test]
async fn a_space_held_back_is_granted_to_no_other() {
    let scene = scene().await;
    let carol = &scene.carol;
    let project = carol.create_space().await.unwrap();
    scene.removed_without_the_record().await;
    assert!(waits(
        carol.grant_space(project, scene.space, Level::Write).await
    ));
    objects(&scene.alice, carol, scene.space).await;
    carol
        .grant_space(project, scene.space, Level::Write)
        .await
        .unwrap();
}

/// A carve-out asked for while the space holds the device back is refused
/// before anything is made: no empty space is left behind.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn a_carve_out_refused_while_held_back_makes_no_space() {
    let scene = scene().await;
    let carol = &scene.carol;
    scene.removed_without_the_record().await;
    let before = carol.spaces().await.len();
    for _ in 0..3 {
        assert!(waits(
            carol
                .create_carve_out(scene.space, scene.doc.stream())
                .await
        ));
    }
    assert_eq!(carol.spaces().await.len(), before);
}

/// Bob, a person with four spaces, links a phone while one of them holds
/// his device back. The link succeeds; the three others reach the phone at
/// once, and the held one once Bob can judge what held him back.
#[tokio::test]
async fn a_new_device_is_linked_while_one_space_holds_the_device_back() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = device_at(1, &clock).await;
    let bob = device_at(2, &clock).await;
    let phone = device_at(5, &clock).await;
    let person = bob.make_person(&[7; 32]).await.unwrap().person;
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    let mut spaces = Vec::new();
    for _ in 0..4 {
        let space = alice.create_space().await.unwrap();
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
        alice.publish_list(space, &person).await.unwrap();
        bob.follow(space).await;
        carry(&alice, &bob, space).await;
        spaces.push(space);
    }
    let held = spaces[1];
    alice.propose_checkpoint(held).await.unwrap();
    events(&alice, &bob, held).await;
    assert!(!bob.may_sign(&held).await);
    let (keys, proof) = phone.list_keys(&person, &bob.device_id());
    bob.add_device(keys, proof).await.unwrap();
    objects(&alice, &bob, held).await;
    for _ in 0..30 {
        bob.maintain_all().await.unwrap();
        clock.advance(1);
    }
    phone
        .adopt_person(person, bob.list_events(&person).await, &[7; 32])
        .await
        .unwrap();
    for space in &spaces {
        phone.follow(*space).await;
        carry(&bob, &phone, *space).await;
        let reached = phone
            .read(space, |replica| replica.current().is_some())
            .await
            .unwrap();
        assert!(reached, "held: {}", *space == held);
    }
}

/// The same for a recovery key: made while a space holds the device back,
/// it is delivered there once that ends.
#[tokio::test]
async fn a_recovery_key_is_made_while_a_space_holds_the_device_back() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = device_at(1, &clock).await;
    let bob = device_at(2, &clock).await;
    let person = bob.make_person(&[7; 32]).await.unwrap().person;
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    let mut spaces = Vec::new();
    for _ in 0..2 {
        let space = alice.create_space().await.unwrap();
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
        alice.publish_list(space, &person).await.unwrap();
        bob.follow(space).await;
        carry(&alice, &bob, space).await;
        spaces.push(space);
    }
    let (held, other) = (spaces[0], spaces[1]);
    alice.propose_checkpoint(held).await.unwrap();
    events(&alice, &bob, held).await;
    assert!(!bob.may_sign(&held).await);
    // Bob's key events in a space: a delivery to the recovery key is one.
    let delivered = async |space: EventId| {
        bob.events(&space)
            .await
            .iter()
            .map(|signed| frasil_events::decode(signed).unwrap())
            .filter(|event| event.kind() == kind::SPACE && *event.author() == bob.device_id())
            .count()
    };
    let before = [delivered(held).await, delivered(other).await];
    bob.add_recovery_key().await.unwrap();
    assert_eq!(delivered(other).await, before[1] + 1);
    assert_eq!(delivered(held).await, before[0]);
    objects(&alice, &bob, held).await;
    for _ in 0..30 {
        bob.maintain_all().await.unwrap();
        clock.advance(1);
    }
    assert_eq!(
        delivered(held).await,
        before[0] + 1,
        "upkeep delivers to the recovery key"
    );
}

/// A member that never administered holds no one back.
#[tokio::test]
async fn a_writers_waiting_event_holds_back_nothing() {
    let scene = scene().await;
    let space = scene.space;
    write(&scene.bob, space, &scene.doc, "parent ").await;
    let rotation = scene.bob.heal(space).await.unwrap();
    alone(&scene.bob, &scene.carol, space, rotation).await;
    assert!(scene.carol.may_sign(&space).await);
    scene.admit().await.unwrap();
}

/// A device may leave while it waits: its own removal hands out no keys.
#[tokio::test]
async fn a_device_leaves_while_it_waits() {
    let scene = scene().await;
    scene.removed_without_the_record().await;
    let own = MemberRef::device(scene.carol.device_id());
    scene.carol.remove(scene.space, own).await.unwrap();
}

/// A restricted space's keys reach its parent's members: while the parent
/// holds an event the device cannot judge, no key event is signed there
/// either. Once it is judged, what is sealed in the restricted space after
/// the parent's new state is beyond the member it removed, who may still
/// hold the restricted space's own secret (ext-restricted-spaces.md, 3.4).
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn a_restricted_space_waits_for_its_parent() {
    let scene = scene().await;
    let parent = scene.space;
    let space = scene.alice.create_restricted(parent).await.unwrap();
    let history = HistoryMode::WithHistory;
    for (to, level) in [
        (&scene.bob, Level::Write),
        (&scene.carol, Level::Administer),
    ] {
        grant(&scene.alice, to, space, level, history)
            .await
            .unwrap();
    }
    for other in [&scene.bob, &scene.carol] {
        carry(&scene.alice, other, space).await;
    }
    scene.removed_without_the_record().await;
    assert!(waits(scene.carol.heal(space).await));
    write(&scene.carol, space, &scene.doc, "meanwhile ").await;
    objects(&scene.alice, &scene.carol, parent).await;
    // Carol votes, and the checkpoint takes effect.
    scene.carol.maintain_all().await.unwrap();
    scene.carol.heal(space).await.unwrap();
    write(&scene.carol, space, &scene.doc, "SECRET ").await;
    carry(&scene.alice, &scene.bob, parent).await;
    carry(&scene.carol, &scene.bob, space).await;
    assert!(!text(&scene.bob, space, &scene.doc).await.contains("SECRET"));
}

/// A space granted to another decides who receives the other's keys
/// through its grant key: while it holds an event the device cannot judge,
/// the device signs no key event in the space it is granted to.
#[tokio::test]
async fn a_space_waits_for_the_team_granted_to_it() {
    let scene = scene().await;
    let team = scene.space;
    let (alice, carol) = (&scene.alice, &scene.carol);
    let project = alice.create_space().await.unwrap();
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    carry(alice, carol, project).await;
    assert!(carol.may_sign(&project).await);
    scene.removed_without_the_record().await;
    assert!(!carol.may_sign(&project).await);
    assert!(waits(carol.heal(project).await));
    objects(alice, carol, team).await;
    carol.heal(project).await.unwrap();
}

/// Upkeep refused while an event waits runs once it is judged, by itself:
/// a project owes a rotation for a removal in the team it grants, and
/// holds a checkpoint whose record Carol lacks. Within her rank delay she
/// signs nothing; once the record arrives, her next upkeep round signs
/// what the space owes.
#[tokio::test]
async fn upkeep_refused_while_an_event_waits_runs_once_it_is_judged() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = device_at(1, &clock).await;
    let carol = device_at(3, &clock).await;
    let dave = device_at(4, &clock).await;
    let team = alice.create_space().await.unwrap();
    for other in [&carol, &dave] {
        grant(&alice, other, team, Level::Write, HistoryMode::WithHistory)
            .await
            .unwrap();
    }
    let project = alice.create_space().await.unwrap();
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    for space in [team, project] {
        carry(&alice, &carol, space).await;
    }
    alice.propose_checkpoint(project).await.unwrap();
    events(&alice, &carol, project).await;
    let removal = alice
        .remove(team, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, team).await;
    assert_eq!(carol.owed_responses(&project).await, vec![(team, removal)]);

    // Two candidates, five seconds apart: either is due within 15.
    for _ in 0..15 {
        assert!(!carol.may_sign(&project).await);
        assert_eq!(
            carol.maintain(project).await.unwrap(),
            Maintained::default()
        );
        clock.advance(1);
    }
    objects(&alice, &carol, project).await;
    let done = carol.maintain_all().await.unwrap();
    assert!(
        done.iter()
            .any(|(space, maintained)| *space == project && *maintained != Maintained::default()),
        "{done:?}"
    );
}

/// The exception to writing: a space that owes a key change, as when a
/// team it grants lost a member, takes no unit until that key change is
/// signed, and the key change waits while the device is held back. The
/// edit is refused as one that waits for a sync, and goes through once the
/// record arrives and the key change is signed.
#[tokio::test]
async fn writing_waits_while_an_owed_key_change_waits() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let alice = device_at(1, &clock).await;
    let carol = device_at(3, &clock).await;
    let dave = device_at(4, &clock).await;
    let team = alice.create_space().await.unwrap();
    for other in [&carol, &dave] {
        grant(&alice, other, team, Level::Write, HistoryMode::WithHistory)
            .await
            .unwrap();
    }
    let project = alice.create_space().await.unwrap();
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, project, &doc, "x").await;
    for space in [team, project] {
        carry(&alice, &carol, space).await;
    }
    alice.propose_checkpoint(project).await.unwrap();
    events(&alice, &carol, project).await;
    alice
        .remove(team, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, team).await;
    let edit = async || {
        carol
            .edit_document(project, &doc, |doc| {
                doc.get_text("body").insert(0, "y").unwrap();
            })
            .await
    };
    assert!(waits(edit().await));
    objects(&alice, &carol, project).await;
    let mut written = false;
    for _ in 0..30 {
        carol.maintain_all().await.unwrap();
        if edit().await.is_ok() {
            written = true;
            break;
        }
        clock.advance(1);
    }
    assert!(written);
}

/// In a space with no checkpoint, and in one whose checkpoint and record
/// every device holds, nothing waits: an admission goes through at once.
#[tokio::test]
async fn ordinary_admissions_wait_for_nothing() {
    let scene = scene().await;
    let (space, alice, carol) = (scene.space, &scene.alice, &scene.carol);
    assert!(carol.may_sign(&space).await);
    scene.admit().await.unwrap();

    let other = alice.create_space().await.unwrap();
    grant(
        alice,
        carol,
        other,
        Level::Administer,
        HistoryMode::WithHistory,
    )
    .await
    .unwrap();
    alice.propose_checkpoint(other).await.unwrap();
    carry(alice, carol, other).await;
    assert!(carol.may_sign(&other).await);
    grant(
        carol,
        &scene.bob,
        other,
        Level::Write,
        HistoryMode::FromNowOn,
    )
    .await
    .unwrap();
    carry(carol, alice, other).await;
    write(alice, other, &scene.doc, "after ").await;
    carry(alice, carol, other).await;
    assert!(carol.may_sign(&other).await);
    grant(
        carol,
        &scene.dave,
        other,
        Level::Write,
        HistoryMode::FromNowOn,
    )
    .await
    .unwrap();
}
