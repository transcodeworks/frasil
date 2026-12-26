//! A person's device whose own `add` has no copy in a space answers a
//! revocation of its list there: it publishes its own list copy before
//! the rotation though the space waits for that rotation, the copy
//! carries no list event but the `add` and its past, and no other unit is
//! written meanwhile (keys.md, 3.10 Cascades, "Before the cascade";
//! roster.md, 3.11 Checks across logs, "A list at an event's place").
//!
//! Names: Alice administers the space and grants the person; she holds
//! the person's list and is away unless a test says otherwise. Frank is a
//! member "with history" who holds no list. The person has a laptop and a
//! tablet, and in some tests a phone, before the grant; the laptop
//! revokes the tablet. Nobody has written or run upkeep since the grant,
//! so the space holds no copy of the list.

use crate::advanced::{AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use crate::error::Error;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::stream::Opening;
use std::collections::BTreeSet;
use std::sync::Arc;

const ALICE: usize = 0;
const FRANK: usize = 1;
const LAPTOP: usize = 2;
const TABLET: usize = 3;
const PHONE: usize = 4;

#[derive(Clone, Copy, Default)]
struct Setup {
    /// The phone is in the list from the start too.
    phone: bool,
    /// The laptop revokes the tablet before it learns of the grant.
    revoked_before_the_grant_is_known: bool,
    /// How many more devices the laptop adds after the tablet and before
    /// the phone.
    more_devices: u8,
}

struct Scene {
    clock: Arc<ManualClock>,
    devices: Vec<Engine>,
    person: [u8; 32],
    space: EventId,
    note: Opening,
    /// The phone's `add`, when the phone is in the list.
    phone_add: Option<EventId>,
    /// The tablet's revocation, once the laptop signed it.
    revocation: Option<EventId>,
}

impl Scene {
    /// Alice makes the space and grants Frank and the person.
    async fn new(setup: Setup) -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let mut devices = Vec::new();
        for key in [1, 7, 5, 9, 6] {
            let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
            let (engine, _) =
                Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
                    .await
                    .expect("a device");
            engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
            devices.push(engine);
        }
        let laptop = &devices[LAPTOP];
        let person = laptop
            .make_person(&[50; 32])
            .await
            .expect("a person")
            .person;
        let mut phone_add = None;
        let others: &[usize] = if setup.phone {
            &[TABLET, PHONE]
        } else {
            &[TABLET]
        };
        for &i in others {
            if i == PHONE {
                for key in 0..setup.more_devices {
                    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
                    let (more, _) = Engine::create(
                        platform,
                        &[100 + key; 32],
                        AdapterRegistry::with_builtins(),
                    )
                    .await
                    .expect("a device");
                    let (keys, proof) = more.list_keys(&person, &laptop.device_id());
                    laptop.add_device(keys, proof).await.expect("added");
                }
            }
            let (keys, proof) = devices[i].list_keys(&person, &laptop.device_id());
            let add = laptop.add_device(keys, proof).await.expect("added");
            if i == PHONE {
                phone_add = Some(add);
            }
            devices[i]
                .adopt_person(person, laptop.list_events(&person).await, &[9; 32])
                .await
                .expect("adopted");
        }
        let list = laptop.list_events(&person).await;
        devices[TABLET]
            .receive_list(list.clone())
            .await
            .expect("the list");
        let alice = &devices[ALICE];
        alice.receive_list(list).await.expect("the list");
        let space = alice.create_space().await.expect("a space");
        let note = alice.new_document().expect("a document");
        let mut scene = Self {
            clock,
            devices,
            person,
            space,
            note,
            phone_add,
            revocation: None,
        };
        assert!(scene.writes(ALICE, "w").await.is_ok());
        let alice = &scene.devices[ALICE];
        let frank = scene.devices[FRANK].public_keys().clone();
        alice
            .grant_device(
                space,
                frank,
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .expect("Frank is granted");
        alice
            .grant_person(
                space,
                person,
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .expect("the person is granted");
        if setup.revoked_before_the_grant_is_known {
            scene.revoke_tablet().await;
        }
        scene.exchange().await;
        scene
    }

    async fn writes(&self, device: usize, words: &str) -> Result<(), Error> {
        self.devices[device]
            .edit_document(self.space, &self.note, |d| {
                let body = d.get_text("body");
                body.insert(body.len_unicode(), words).unwrap();
            })
            .await
            .map(|_| ())
    }

    async fn reads(&self, device: usize) -> String {
        self.devices[device]
            .document(&self.space, &self.note.stream())
            .await
            .map(|d| d.get_text("body").to_string())
            .unwrap_or_default()
    }

    /// Every device takes what every other holds of the space.
    async fn exchange(&self) {
        for _ in 0..2 {
            for from in &self.devices {
                for to in &self.devices {
                    if std::ptr::eq(from, to) {
                        continue;
                    }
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

    /// The laptop revokes the tablet, and the phone takes the list.
    async fn revoke_tablet(&mut self) -> EventId {
        let laptop = &self.devices[LAPTOP];
        let revocation = laptop
            .revoke_device(self.devices[TABLET].device_id())
            .await
            .expect("revoked");
        let list = laptop.list_events(&self.person).await;
        self.devices[PHONE]
            .receive_list(list)
            .await
            .expect("the list");
        self.revocation = Some(revocation);
        revocation
    }

    /// Alice takes the person's list as the laptop holds it.
    async fn alice_learns(&self) {
        let list = self.devices[LAPTOP].list_events(&self.person).await;
        self.devices[ALICE]
            .receive_list(list)
            .await
            .expect("the list");
    }

    /// The list events the space's copies hold, at `device`.
    async fn copies(&self, device: usize) -> BTreeSet<EventId> {
        self.devices[device]
            .read(&self.space, |replica| replica.list_copies_held())
            .await
            .expect("the space")
    }

    /// The list events of each `frasil:list` unit of the space, at
    /// `device`, in canonical order.
    async fn copy_units(&self, device: usize) -> Vec<BTreeSet<EventId>> {
        self.devices[device]
            .read(&self.space, |replica| {
                replica
                    .system_contents(frasil_units::types::LIST)
                    .iter()
                    .map(|content| {
                        frasil_units::own::read_list_copy(content)
                            .expect("a list copy")
                            .iter()
                            .map(frasil_events::Event::id)
                            .collect()
                    })
                    .collect()
            })
            .await
            .expect("the space")
    }

    /// The list events at the place of `event`, at `device`.
    async fn at_place(&self, device: usize, event: EventId) -> BTreeSet<EventId> {
        self.devices[device]
            .read(&self.space, |replica| replica.lists_at_base(&[event]))
            .await
            .expect("the space")
    }

    /// One pass of upkeep at `device`, after every rank delay: the
    /// rotation it signed, if any.
    async fn upkeep(&self, device: usize) -> Result<Option<EventId>, Error> {
        self.clock.advance(120);
        self.devices[device]
            .maintain(self.space)
            .await
            .map(|made| made.rotation)
    }

    /// The laptop's upkeep answers the revocation with a rotation, whose
    /// place holds the list's first event, the laptop's `add`, and no
    /// other; the revocation's copy follows it.
    async fn laptop_answers(&self) -> EventId {
        let rotation = self
            .upkeep(LAPTOP)
            .await
            .expect("the laptop answers")
            .expect("with a rotation");
        assert_eq!(
            self.at_place(LAPTOP, rotation).await,
            BTreeSet::from([EventId(self.person)]),
            "the list's first event, which adds the laptop, and nothing after it"
        );
        let revocation = self.revocation.expect("revoked");
        assert!(self.copies(LAPTOP).await.contains(&revocation));
        rotation
    }

    /// Upkeep at every device in `running`, pass after pass, until two
    /// passes in a row sign nothing: how many passes signed something.
    async fn upkeep_until_quiet(&self, running: &[usize]) -> usize {
        let mut busy = 0;
        let mut quiet = 0;
        for _ in 0..8 {
            let before = self.devices[FRANK].events(&self.space).await.len();
            for &device in running {
                self.upkeep(device).await.expect("upkeep");
            }
            self.exchange().await;
            if self.devices[FRANK].events(&self.space).await.len() == before {
                quiet += 1;
                if quiet == 2 {
                    return busy;
                }
            } else {
                busy += 1;
                quiet = 0;
            }
        }
        panic!("upkeep did not go quiet");
    }

    /// The laptop and Frank write, every running device reads both after
    /// `before`, and the tablet reads nothing written since the response.
    async fn laptop_writes_and_tablet_reads_nothing_new(&self, before: &str) {
        self.writes(LAPTOP, " laptop")
            .await
            .expect("the laptop writes");
        self.exchange().await;
        self.writes(FRANK, " frank").await.expect("Frank writes");
        self.exchange().await;
        let after = format!("{before} laptop frank");
        for device in [ALICE, FRANK, LAPTOP] {
            assert_eq!(self.reads(device).await, after, "{device}");
        }
        assert_eq!(self.reads(TABLET).await, "w");
    }
}

/// `add` and the events of `list` in its past.
fn past_of(list: &[Vec<u8>], add: EventId) -> BTreeSet<EventId> {
    let events: std::collections::BTreeMap<EventId, frasil_events::Event> = list
        .iter()
        .filter_map(|signed| frasil_events::decode(signed).ok())
        .map(|event| (event.id(), event))
        .collect();
    let mut past = BTreeSet::new();
    let mut stack = vec![add];
    while let Some(id) = stack.pop() {
        if past.insert(id)
            && let Some(event) = events.get(&id)
        {
            stack.extend(event.parents().iter().copied());
        }
    }
    past
}

#[tokio::test]
async fn a_device_with_no_copy_of_its_add_answers_a_revocation_while_the_granter_is_away() {
    let mut scene = Scene::new(Setup::default()).await;
    scene.revoke_tablet().await;
    scene.exchange().await;
    assert!(scene.copies(LAPTOP).await.is_empty(), "no copy yet");

    scene.laptop_answers().await;
    scene.exchange().await;
    scene.laptop_writes_and_tablet_reads_nothing_new("w").await;

    // Alice comes back: the revocation is answered, and nothing more is
    // owed.
    assert_eq!(scene.upkeep_until_quiet(&[ALICE, FRANK, LAPTOP]).await, 0);
    assert_eq!(scene.reads(TABLET).await, "w");
}

#[tokio::test]
async fn a_device_that_revoked_before_it_learnt_of_the_grant_answers_the_revocation() {
    let scene = Scene::new(Setup {
        revoked_before_the_grant_is_known: true,
        ..Setup::default()
    })
    .await;
    assert!(scene.copies(LAPTOP).await.is_empty(), "no copy yet");

    scene.laptop_answers().await;
    scene.exchange().await;
    scene.laptop_writes_and_tablet_reads_nothing_new("w").await;
    assert_eq!(scene.upkeep_until_quiet(&[ALICE, FRANK, LAPTOP]).await, 0);
}

#[tokio::test]
async fn the_granter_told_of_the_revocation_later_finds_it_answered() {
    let mut scene = Scene::new(Setup::default()).await;
    scene.revoke_tablet().await;
    scene.exchange().await;

    scene.laptop_answers().await;
    scene.exchange().await;
    scene.laptop_writes_and_tablet_reads_nothing_new("w").await;

    scene.alice_learns().await;
    assert_eq!(scene.upkeep(ALICE).await.expect("upkeep"), None);
    scene.writes(ALICE, " alice").await.expect("Alice writes");
    scene.exchange().await;
    assert_eq!(scene.reads(LAPTOP).await, "w laptop frank alice");
    assert_eq!(scene.reads(TABLET).await, "w");
}

#[tokio::test]
async fn a_device_answers_a_revocation_when_no_other_writer_runs_upkeep() {
    let mut scene = Scene::new(Setup::default()).await;
    scene.revoke_tablet().await;
    scene.exchange().await;

    // The laptop alone runs upkeep: it answers on its first pass, and then
    // goes quiet.
    assert_eq!(scene.upkeep_until_quiet(&[LAPTOP]).await, 1);
    scene.laptop_writes_and_tablet_reads_nothing_new("w").await;
}

#[tokio::test]
async fn a_later_device_of_the_person_answers_with_its_add_and_the_list_before_it() {
    let mut scene = Scene::new(Setup {
        phone: true,
        ..Setup::default()
    })
    .await;
    let revocation = scene.revoke_tablet().await;
    scene.exchange().await;
    assert!(scene.copies(PHONE).await.is_empty(), "no copy yet");

    let rotation = scene
        .upkeep(PHONE)
        .await
        .expect("the phone answers")
        .expect("with a rotation");

    // One copy before the rotation, with the phone's `add` and the list
    // events in its past; the revocation's copy follows the rotation.
    let phone_add = scene.phone_add.expect("the phone's add");
    let list = scene.devices[PHONE].list_events(&scene.person).await;
    let past = past_of(&list, phone_add);
    assert!(past.contains(&EventId(scene.person)));
    assert!(!past.contains(&revocation));
    assert_eq!(scene.at_place(PHONE, rotation).await, past);
    assert_eq!(scene.copy_units(PHONE).await.first(), Some(&past));
    assert!(scene.copies(PHONE).await.contains(&revocation));

    // Every replica judges the rotation: the phone and the laptop write,
    // and the tablet reads nothing written after it.
    scene
        .writes(PHONE, " phone")
        .await
        .expect("the phone writes");
    scene.exchange().await;
    scene
        .laptop_writes_and_tablet_reads_nothing_new("w phone")
        .await;
}

#[tokio::test]
async fn no_unit_but_the_rotations_own_list_copy_is_written_while_the_rotation_is_due() {
    let mut scene = Scene::new(Setup {
        phone: true,
        ..Setup::default()
    })
    .await;
    scene.revoke_tablet().await;
    scene.exchange().await;
    let held = scene.devices[FRANK].events(&scene.space).await.len();

    // A write and a published list are refused, and publish no copy.
    for device in [LAPTOP, PHONE] {
        assert!(matches!(
            scene.writes(device, " held").await,
            Err(Error::RotationDue)
        ));
        assert!(matches!(
            scene.devices[device]
                .publish_list(scene.space, &scene.person)
                .await,
            Err(Error::RotationDue)
        ));
        assert!(scene.copies(device).await.is_empty(), "no copy went out");
    }
    scene.exchange().await;
    assert_eq!(scene.devices[FRANK].events(&scene.space).await.len(), held);

    // The rotation brings exactly one copy before it: the copy and the
    // rotation, then the revocation's copy.
    let rotation = scene.laptop_answers().await;
    scene.exchange().await;
    let events = scene.devices[FRANK].events(&scene.space).await;
    assert_eq!(events.len(), held + 3);
    let units = scene.copy_units(FRANK).await;
    assert_eq!(units.len(), 2);
    assert_eq!(units[0], BTreeSet::from([EventId(scene.person)]));
    assert!(scene.at_place(FRANK, rotation).await.len() == 1);
    scene
        .writes(PHONE, " phone")
        .await
        .expect("the phone writes");
}

#[tokio::test]
async fn the_copy_before_the_rotation_is_published_once() {
    let mut scene = Scene::new(Setup {
        phone: true,
        ..Setup::default()
    })
    .await;
    scene.revoke_tablet().await;
    scene.exchange().await;

    scene.laptop_answers().await;
    scene.exchange().await;
    // The phone holds the laptop's response: it owes none, and signs
    // nothing.
    assert_eq!(scene.upkeep(PHONE).await.expect("upkeep"), None);
    scene
        .writes(PHONE, " phone")
        .await
        .expect("the phone writes");
    scene
        .writes(LAPTOP, " laptop")
        .await
        .expect("the laptop writes");
    scene.exchange().await;
    assert_eq!(
        scene
            .upkeep_until_quiet(&[ALICE, FRANK, LAPTOP, PHONE])
            .await,
        0
    );

    // Each list event has one copy: the first event in the copy before the
    // rotation, the rest in the copies after it.
    let units = scene.copy_units(FRANK).await;
    let mut seen = BTreeSet::new();
    for unit in &units {
        for event in unit {
            assert!(seen.insert(*event), "{event:?} copied twice");
        }
    }
    assert_eq!(units[0], BTreeSet::from([EventId(scene.person)]));
    assert_eq!(scene.reads(TABLET).await, "w");
}

#[tokio::test]
async fn a_device_whose_add_and_its_past_need_more_than_one_copy_writes_none() {
    let mut scene = Scene::new(Setup {
        phone: true,
        more_devices: 14,
        ..Setup::default()
    })
    .await;
    scene.revoke_tablet().await;
    scene.exchange().await;
    let list = scene.devices[PHONE].list_events(&scene.person).await;
    let past = past_of(&list, scene.phone_add.expect("the phone's add"));
    assert_eq!(past.len(), frasil_units::limits::MAX_LIST_EVENTS + 1);

    // The phone's `add` cannot pass in one copy: it writes nothing.
    let held = scene.devices[PHONE].events(&scene.space).await.len();
    assert!(matches!(scene.upkeep(PHONE).await, Err(Error::RotationDue)));
    assert!(scene.copies(PHONE).await.is_empty(), "no copy went out");
    assert_eq!(
        scene.devices[PHONE].events(&scene.space).await.len(),
        held,
        "and no other event"
    );

    // The laptop's can, and the laptop answers.
    scene.exchange().await;
    scene.laptop_answers().await;
    scene.exchange().await;
    scene
        .writes(PHONE, " phone")
        .await
        .expect("the phone writes");
    scene.exchange().await;
    scene
        .laptop_writes_and_tablet_reads_nothing_new("w phone")
        .await;
}

#[tokio::test]
async fn a_device_whose_add_and_its_past_fill_one_copy_answers() {
    let mut scene = Scene::new(Setup {
        phone: true,
        more_devices: 13,
        ..Setup::default()
    })
    .await;
    let revocation = scene.revoke_tablet().await;
    scene.exchange().await;
    let list = scene.devices[PHONE].list_events(&scene.person).await;
    let past = past_of(&list, scene.phone_add.expect("the phone's add"));
    assert_eq!(past.len(), frasil_units::limits::MAX_LIST_EVENTS);

    // The phone's `add` and its past fill one copy: it passes, alone.
    let held = scene.devices[PHONE].events(&scene.space).await.len();
    let rotation = scene
        .upkeep(PHONE)
        .await
        .expect("the phone answers")
        .expect("with a rotation");
    assert_eq!(scene.at_place(PHONE, rotation).await, past);
    let units = scene.copy_units(PHONE).await;
    assert_eq!(units.len(), 2, "one copy before the rotation, one after");
    assert_eq!(units[0], past);
    assert_eq!(units[1], BTreeSet::from([revocation]));
    assert_eq!(
        scene.devices[PHONE].events(&scene.space).await.len(),
        held + 3
    );
    scene.exchange().await;
    scene
        .writes(PHONE, " phone")
        .await
        .expect("the phone writes");
    scene.exchange().await;
    scene
        .laptop_writes_and_tablet_reads_nothing_new("w phone")
        .await;
}

#[tokio::test]
async fn a_device_that_lacks_its_copy_in_two_lists_writes_none() {
    let mut scene = Scene::new(Setup::default()).await;
    // A second person, whose list holds the laptop too, is granted.
    let platform = Platform::memory().with_clock(scene.clock.clone() as Arc<dyn Clock>);
    let (other, _) = Engine::create(platform, &[11; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device");
    let second = other.make_person(&[51; 32]).await.expect("a person").person;
    let laptop = &scene.devices[LAPTOP];
    let (keys, proof) = laptop.list_keys(&second, &other.device_id());
    other.add_device(keys, proof).await.expect("added");
    let list = other.list_events(&second).await;
    laptop.receive_list(list.clone()).await.expect("the list");
    let alice = &scene.devices[ALICE];
    alice.receive_list(list).await.expect("the list");
    alice
        .grant_person(
            scene.space,
            second,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .expect("the second person is granted");
    scene.exchange().await;
    scene.revoke_tablet().await;
    scene.exchange().await;
    let held = scene.devices[LAPTOP].events(&scene.space).await.len();

    // One copy cannot place both of the laptop's `add`s: it writes none.
    assert!(matches!(
        scene.upkeep(LAPTOP).await,
        Err(Error::RotationDue)
    ));
    assert!(scene.copies(LAPTOP).await.is_empty(), "no copy went out");
    assert_eq!(scene.devices[LAPTOP].events(&scene.space).await.len(), held);

    // Alice, told of the revocation, answers it, and the laptop writes.
    scene.alice_learns().await;
    scene
        .upkeep(ALICE)
        .await
        .expect("Alice answers")
        .expect("with a rotation");
    scene.exchange().await;
    scene.laptop_writes_and_tablet_reads_nothing_new("w").await;
}
