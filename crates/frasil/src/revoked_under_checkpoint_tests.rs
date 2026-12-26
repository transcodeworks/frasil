//! A person's revoked device with a checkpoint in effect: the space
//! answers the revocation with a rotation that names it, and upkeep then
//! writes nothing more (keys.md, 3.10 Cascades, "Which spaces rotate";
//! roster.md, 3.11 Checks across logs, "Responses").
//!
//! The view after a checkpoint holds no event before it (roster.md, 3.15.5
//! The world after a checkpoint), so no event of it names the person's
//! list until a response does, and the heal test counts the checkpoint's
//! delivery, and every delivery after it, for the revoked device until
//! then (keys.md, 3.9 Healing). So a revocation is answered there again:
//! one made after the checkpoint, one answered before it, and one older
//! than the person's grant. While no event of the view names the list,
//! that response holds back no writing; once one does, a later revocation
//! holds it back until it is answered, as without a checkpoint.
//!
//! Names: Alice administers the space. Frank is a member "with history".
//! The person starts with a laptop and adds a phone and a tablet. Alice and
//! Frank take the person's list as the laptop holds it after each change.

use crate::advanced::{AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::sync::Arc;

/// A device that can be opened again.
struct Device {
    engine: Engine,
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

impl Device {
    async fn new(key: u8, clock: &Arc<ManualClock>) -> Self {
        let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
        let (engine, sealed) = Engine::create(
            platform.clone(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("a device");
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        Self {
            engine,
            platform,
            sealed: sealed.to_vec(),
            key,
        }
    }

    async fn reopen(&mut self) {
        let engine = Engine::open(
            self.platform.clone(),
            &self.sealed,
            &[self.key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("opened again");
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        self.engine = engine;
    }
}

const ALICE: usize = 0;
const FRANK: usize = 1;
const LAPTOP: usize = 2;
const PHONE: usize = 3;
const TABLET: usize = 4;

/// A space of Alice's with Frank and the person in it.
struct Scene {
    clock: Arc<ManualClock>,
    devices: Vec<Device>,
    /// The devices that run upkeep.
    running: Vec<usize>,
    /// The devices that exchange with nobody.
    apart: Vec<usize>,
    person: [u8; 32],
    space: EventId,
    note: Opening,
}

impl Scene {
    /// Alice makes the space and admits Frank and the person, both "with
    /// history". With `revoked_before`, the person's list has added the
    /// tablet and revoked it before that.
    async fn new(revoked_before: bool) -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let mut devices = Vec::new();
        for key in [1, 7, 5, 6, 9] {
            devices.push(Device::new(key, &clock).await);
        }
        let person = devices[LAPTOP]
            .engine
            .make_person(&[50; 32])
            .await
            .expect("a person")
            .person;
        let alice = &devices[ALICE].engine;
        let space = alice.create_space().await.expect("a space");
        let note = alice.new_document().expect("a document");
        let mut scene = Self {
            clock,
            devices,
            running: vec![ALICE, FRANK, LAPTOP],
            apart: Vec::new(),
            person,
            space,
            note,
        };
        scene.write("w").await;
        if revoked_before {
            scene.add(TABLET).await;
            scene.revoke(TABLET).await;
        }
        scene.hand_list().await;
        let alice = &scene.devices[ALICE].engine;
        let with = HistoryMode::WithHistory;
        let frank = scene.devices[FRANK].engine.public_keys().clone();
        alice
            .grant_device(space, frank, Level::Write, with, Via::Code)
            .await
            .expect("a grant");
        alice
            .grant_person(space, person, Level::Write, with, Via::Code)
            .await
            .expect("a grant");
        scene.exchange().await;
        scene
    }

    fn engine(&self, device: usize) -> &Engine {
        &self.devices[device].engine
    }

    /// Alice and Frank take the person's list as the laptop holds it.
    async fn hand_list(&self) {
        let list = self.engine(LAPTOP).list_events(&self.person).await;
        for device in [ALICE, FRANK] {
            self.engine(device)
                .receive_list(list.clone())
                .await
                .expect("the list");
        }
    }

    /// Every device takes every event and object of the space that any
    /// other holds, a revoked one too; a device apart takes and gives
    /// nothing.
    async fn exchange(&self) {
        for _ in 0..2 {
            for (i, from) in self.devices.iter().enumerate() {
                for (j, to) in self.devices.iter().enumerate() {
                    if i == j || self.apart.contains(&i) || self.apart.contains(&j) {
                        continue;
                    }
                    let (from, to) = (&from.engine, &to.engine);
                    to.follow(self.space).await;
                    let _ = to.ingest(self.space, from.events(&self.space).await).await;
                    for locator in to.missing_objects(&self.space).await {
                        if let Some(stored) = from.stored_object(&self.space, &locator).await {
                            let _ = to.receive_object(self.space, &locator, &stored).await;
                        }
                    }
                }
            }
        }
    }

    /// Alice writes a word, and every device takes it.
    async fn write(&self, words: &str) {
        self.try_write(ALICE, words).await.expect("an edit");
        self.exchange().await;
    }

    /// A device writes a word, which no other device takes yet.
    async fn try_write(&self, device: usize, words: &str) -> crate::Result<()> {
        self.engine(device)
            .edit_document(self.space, &self.note, |d| {
                let body = d.get_text("body");
                body.insert(body.len_unicode(), words).unwrap();
            })
            .await
            .map(|_| ())
    }

    /// Each device that holds the person's list writes a word.
    async fn assert_writers_write(&self, context: &str) {
        for device in [ALICE, FRANK, LAPTOP] {
            let written = self.try_write(device, " w").await;
            assert!(
                written.is_ok(),
                "{context}: device {device} wrote {written:?}"
            );
        }
    }

    /// Whether a device finds a response owed to the person's list.
    async fn owes_list_response(&self, device: usize) -> bool {
        self.engine(device)
            .owed_responses(&self.space)
            .await
            .iter()
            .any(|(granted, _)| granted.0 == self.person)
    }

    /// Every device that runs upkeep is opened again.
    async fn reopen(&mut self) {
        for device in &mut self.devices {
            device.reopen().await;
        }
    }

    /// The document's text as a device reads it, or `None`.
    async fn text(&self, device: usize) -> Option<String> {
        self.engine(device)
            .document(&self.space, &self.note.stream())
            .await
            .ok()
            .map(|d| d.get_text("body").to_string())
    }

    /// A checkpoint of Alice's takes effect, every running device voting.
    async fn checkpoint(&self) {
        self.exchange().await;
        let alice = self.engine(ALICE);
        alice
            .propose_checkpoint(self.space)
            .await
            .expect("a checkpoint");
        let _ = alice.acknowledge_checkpoint(self.space).await;
        self.exchange().await;
        for &device in &self.running {
            let _ = self.engine(device).acknowledge_checkpoint(self.space).await;
        }
        self.exchange().await;
        let status = alice.checkpoint_status(&self.space).await.unwrap();
        assert!(status.in_effect.is_some(), "the checkpoint is in effect");
    }

    /// The laptop adds a device to the person's list, and the device runs
    /// upkeep from then on.
    async fn add(&mut self, device: usize) {
        let laptop = self.engine(LAPTOP);
        let new = self.engine(device);
        let (keys, proof) = new.list_keys(&self.person, &laptop.device_id());
        laptop.add_device(keys, proof).await.expect("an add");
        new.adopt_person(
            self.person,
            laptop.list_events(&self.person).await,
            &[self.devices[device].key; 32],
        )
        .await
        .expect("adopted");
        self.hand_list().await;
        self.running.push(device);
        self.exchange().await;
    }

    /// The laptop revokes a device of the person's list, which runs no
    /// upkeep from then on; the revocation.
    async fn revoke(&mut self, device: usize) -> EventId {
        let revoked = self.engine(device).device_id();
        let revocation = self
            .engine(LAPTOP)
            .revoke_device(revoked)
            .await
            .expect("a revocation");
        self.hand_list().await;
        self.running.retain(|d| *d != device);
        self.exchange().await;
        revocation
    }

    /// Passes of upkeep by the running devices, each after the longest
    /// rank delay, until two in a row write no event: the events each pass
    /// wrote, of at most eight passes.
    async fn upkeep(&self) -> Vec<usize> {
        let mut written = Vec::new();
        for _ in 0..8 {
            let before = self.engine(ALICE).events(&self.space).await.len();
            self.clock.advance(120);
            for &device in &self.running {
                let _ = self.engine(device).top_up(self.space).await;
                let _ = self.engine(device).maintain(self.space).await;
            }
            self.exchange().await;
            let after = self.engine(ALICE).events(&self.space).await.len();
            written.push(after - before);
            if written.ends_with(&[0, 0]) {
                break;
            }
        }
        written
    }

    /// Upkeep writes its responses in the first pass and nothing after.
    async fn assert_upkeep_ends(&self, context: &str) {
        let written = self.upkeep().await;
        assert!(
            written.ends_with(&[0, 0]) && written[1..].iter().all(|n| *n == 0),
            "{context}: upkeep wrote {written:?} events"
        );
    }

    /// Whether an event of the view names the revocation at a device, or a
    /// later event of the list.
    async fn answered(&self, device: usize, revocation: EventId) -> bool {
        let named = self
            .engine(device)
            .read(&self.space, |r| r.named_by_valid(&EventId(self.person)))
            .await
            .expect("the space");
        let list = self.engine(LAPTOP).list_events(&self.person).await;
        let mut later = false;
        let mut found = false;
        // The laptop's list is one chain: an event after the revocation in
        // it has the revocation in its past.
        for signed in &list {
            let id = frasil_events::decode(signed).expect("a list event").id();
            later |= id == revocation;
            found |= later && named.contains(&id);
        }
        found
    }

    /// Alice writes, Frank and the laptop read it, and `revoked` does not.
    async fn assert_only_members_read(&self, revoked: &[usize]) {
        self.write(" end").await;
        let alice = self.text(ALICE).await.expect("Alice reads");
        assert!(alice.ends_with(" end"));
        for device in [FRANK, LAPTOP] {
            assert_eq!(self.text(device).await.as_ref(), Some(&alice));
        }
        for &device in revoked {
            assert_ne!(self.text(device).await.as_ref(), Some(&alice));
        }
    }
}

#[tokio::test]
async fn a_revocation_after_a_checkpoint_is_answered_once() {
    let mut scene = Scene::new(false).await;
    scene.checkpoint().await;
    scene.add(PHONE).await;
    scene.assert_upkeep_ends("after the add").await;
    let revocation = scene.revoke(PHONE).await;
    scene.assert_upkeep_ends("after the revocation").await;
    for device in [ALICE, FRANK, LAPTOP] {
        assert!(scene.answered(device, revocation).await);
    }
    scene.assert_only_members_read(&[PHONE]).await;
}

#[tokio::test]
async fn a_revocation_of_a_device_added_before_the_checkpoint_is_answered_once() {
    let mut scene = Scene::new(false).await;
    scene.add(PHONE).await;
    scene.assert_upkeep_ends("after the add").await;
    scene.checkpoint().await;
    let revocation = scene.revoke(PHONE).await;
    scene.assert_upkeep_ends("after the revocation").await;
    assert!(scene.answered(ALICE, revocation).await);
    scene.assert_only_members_read(&[PHONE]).await;
}

#[tokio::test]
async fn a_revocation_answered_before_a_checkpoint_is_answered_once_after_it() {
    let mut scene = Scene::new(false).await;
    scene.add(PHONE).await;
    scene.assert_upkeep_ends("after the add").await;
    let revocation = scene.revoke(PHONE).await;
    scene.assert_upkeep_ends("after the revocation").await;
    assert!(scene.answered(ALICE, revocation).await);
    for round in ["first", "second"] {
        scene.checkpoint().await;
        scene.assert_upkeep_ends(round).await;
        assert!(scene.answered(ALICE, revocation).await);
    }
    scene.assert_only_members_read(&[PHONE]).await;
}

#[tokio::test]
async fn a_revocation_older_than_the_grant_is_answered_once_after_a_checkpoint() {
    let scene = Scene::new(true).await;
    scene.assert_upkeep_ends("before the checkpoint").await;
    scene.checkpoint().await;
    scene.assert_upkeep_ends("after the checkpoint").await;
    scene.assert_only_members_read(&[TABLET]).await;
}

#[tokio::test]
async fn two_revocations_after_a_checkpoint_are_answered_once() {
    let mut scene = Scene::new(false).await;
    scene.checkpoint().await;
    scene.add(PHONE).await;
    scene.add(TABLET).await;
    scene.assert_upkeep_ends("after the adds").await;
    let first = scene.revoke(PHONE).await;
    let second = scene.revoke(TABLET).await;
    scene.assert_upkeep_ends("after the revocations").await;
    for revocation in [first, second] {
        assert!(scene.answered(ALICE, revocation).await);
    }
    scene.assert_only_members_read(&[PHONE, TABLET]).await;
}

#[tokio::test]
async fn a_revocation_after_a_checkpoint_is_answered_once_by_devices_opened_again() {
    let mut scene = Scene::new(false).await;
    scene.checkpoint().await;
    scene.add(PHONE).await;
    scene.assert_upkeep_ends("after the add").await;
    let revocation = scene.revoke(PHONE).await;
    scene.reopen().await;
    scene.assert_upkeep_ends("after the revocation").await;
    assert!(scene.answered(ALICE, revocation).await);
    scene.reopen().await;
    scene.assert_upkeep_ends("opened again").await;
    scene.assert_only_members_read(&[PHONE]).await;
}

#[tokio::test]
async fn a_revocation_with_no_checkpoint_is_answered_once() {
    let mut scene = Scene::new(false).await;
    scene.add(PHONE).await;
    scene.assert_upkeep_ends("after the add").await;
    let revocation = scene.revoke(PHONE).await;
    scene.assert_upkeep_ends("after the revocation").await;
    assert!(scene.answered(ALICE, revocation).await);
    scene.assert_only_members_read(&[PHONE]).await;
}

#[tokio::test]
async fn writes_go_through_while_a_revocation_no_event_names_is_owed() {
    let mut scene = Scene::new(false).await;
    scene.checkpoint().await;
    scene.add(PHONE).await;
    scene.assert_upkeep_ends("after the add").await;
    let revocation = scene.revoke(PHONE).await;
    for device in [ALICE, FRANK, LAPTOP] {
        assert!(scene.owes_list_response(device).await);
    }
    scene.assert_writers_write("owed").await;
    scene.exchange().await;
    scene.assert_upkeep_ends("after the revocation").await;
    for device in [ALICE, FRANK, LAPTOP] {
        assert!(scene.answered(device, revocation).await);
        assert!(!scene.owes_list_response(device).await);
    }
    scene.assert_only_members_read(&[PHONE]).await;
}

#[tokio::test]
async fn a_checkpoint_after_an_answered_revocation_holds_no_writing() {
    let mut scene = Scene::new(false).await;
    scene.add(PHONE).await;
    scene.assert_upkeep_ends("after the add").await;
    scene.revoke(PHONE).await;
    scene.assert_upkeep_ends("after the revocation").await;
    for round in ["first", "second"] {
        scene.checkpoint().await;
        scene.assert_writers_write(round).await;
        scene.exchange().await;
        scene.assert_upkeep_ends(round).await;
        scene.assert_writers_write(round).await;
        scene.exchange().await;
    }
    scene.assert_only_members_read(&[PHONE]).await;
}

#[tokio::test]
async fn a_revocation_the_view_names_holds_writing_until_it_is_answered() {
    let mut scene = Scene::new(false).await;
    scene.add(PHONE).await;
    scene.assert_upkeep_ends("after the add").await;
    let revocation = scene.revoke(PHONE).await;
    for device in [ALICE, FRANK, LAPTOP] {
        assert!(matches!(
            scene.try_write(device, " w").await,
            Err(crate::Error::RotationDue)
        ));
    }
    scene.assert_upkeep_ends("after the revocation").await;
    assert!(scene.answered(ALICE, revocation).await);
    scene.assert_writers_write("answered").await;
    scene.exchange().await;
    scene.assert_only_members_read(&[PHONE]).await;
}

#[tokio::test]
async fn a_revocation_after_an_answered_one_under_a_checkpoint_holds_writing() {
    let mut scene = Scene::new(false).await;
    scene.checkpoint().await;
    scene.add(PHONE).await;
    scene.add(TABLET).await;
    scene.assert_upkeep_ends("after the adds").await;
    let first = scene.revoke(PHONE).await;
    scene.assert_upkeep_ends("after the first revocation").await;
    assert!(scene.answered(ALICE, first).await);
    let second = scene.revoke(TABLET).await;
    for device in [ALICE, FRANK, LAPTOP] {
        assert!(matches!(
            scene.try_write(device, " w").await,
            Err(crate::Error::RotationDue)
        ));
    }
    scene
        .assert_upkeep_ends("after the second revocation")
        .await;
    assert!(scene.answered(ALICE, second).await);
    scene.assert_writers_write("answered").await;
    scene.exchange().await;
    scene.assert_only_members_read(&[PHONE, TABLET]).await;
}

#[tokio::test]
async fn upkeep_stays_quiet_after_the_response_across_passes_and_a_restart() {
    let mut scene = Scene::new(false).await;
    scene.checkpoint().await;
    scene.add(PHONE).await;
    scene.assert_upkeep_ends("after the add").await;
    let revocation = scene.revoke(PHONE).await;
    scene.assert_upkeep_ends("after the revocation").await;
    for pass in 0..3 {
        scene.write(" w").await;
        assert_eq!(scene.upkeep().await, [0, 0], "pass {pass}");
    }
    scene.reopen().await;
    assert_eq!(scene.upkeep().await, [0, 0], "opened again");
    scene.write(" w").await;
    assert_eq!(scene.upkeep().await, [0, 0], "a write after opening");
    assert!(scene.answered(ALICE, revocation).await);
    scene.checkpoint().await;
    scene.assert_upkeep_ends("a later checkpoint").await;
    scene.reopen().await;
    assert_eq!(scene.upkeep().await, [0, 0], "opened again after it");
    scene.assert_only_members_read(&[PHONE]).await;
}

#[tokio::test]
async fn one_device_answers_after_a_checkpoint() {
    let mut scene = Scene::new(false).await;
    scene.add(PHONE).await;
    scene.assert_upkeep_ends("after the add").await;
    let revocation = scene.revoke(PHONE).await;
    scene.assert_upkeep_ends("after the revocation").await;
    // Every device that holds the list runs before any takes another's
    // event: the delay counts from the checkpoint's view, not from the
    // revocation, so the first in rank answers alone.
    for round in ["first", "second"] {
        scene.checkpoint().await;
        assert_eq!(scene.upkeep().await, [1, 0, 0], "{round}");
        assert!(scene.answered(ALICE, revocation).await);
    }
    scene.assert_only_members_read(&[PHONE]).await;
}

#[tokio::test]
async fn an_event_that_is_not_valid_answers_no_revocation() {
    let mut scene = Scene::new(false).await;
    scene.checkpoint().await;
    scene.add(PHONE).await;
    scene.assert_upkeep_ends("after the add").await;
    // Alice removes Frank, who does not learn of it.
    scene.apart.push(FRANK);
    scene.running.retain(|d| *d != FRANK);
    let frank = scene.engine(FRANK).device_id();
    scene
        .engine(ALICE)
        .remove(scene.space, MemberRef::device(frank))
        .await
        .expect("a removal");
    scene.exchange().await;
    scene.assert_upkeep_ends("after the removal").await;
    let revocation = scene.revoke(PHONE).await;
    // Frank answers the revocation in the view he still holds.
    let mut answered = false;
    for _ in 0..4 {
        scene.clock.advance(120);
        let made = scene.engine(FRANK).maintain(scene.space).await;
        answered |= made.is_ok_and(|made| made.rotation.is_some());
    }
    assert!(answered, "Frank answered");
    scene.apart.clear();
    scene.exchange().await;
    // His event is not valid where he is removed, so it answers nothing
    // there: a member answers, and upkeep ends.
    let written = scene.upkeep().await;
    assert!(
        written.len() < 8 && written.ends_with(&[0, 0]),
        "upkeep wrote {written:?} events"
    );
    for device in [ALICE, LAPTOP] {
        assert!(scene.answered(device, revocation).await);
        assert!(!scene.owes_list_response(device).await);
    }
    scene.write(" end").await;
    let alice = scene.text(ALICE).await.expect("Alice reads");
    assert_eq!(scene.text(LAPTOP).await.as_ref(), Some(&alice));
    assert_ne!(scene.text(PHONE).await.as_ref(), Some(&alice));
}
