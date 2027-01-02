//! A person's new device, admitted by code through an exchange mailbox at a
//! peer, on loopback (admission.md, "A person's new device"): the new
//! device shows a QR code naming the peer, a device of the person enters
//! it, both compare one code, and the new device becomes the person's and
//! reaches the person's spaces from the peer. A Cancel reaches the other
//! side.

use frasil::{Device, Error, Options, Storage};
use frasil_conformance::spawn_loopback;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
        .await
        .expect("a device")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_joins_its_person_through_an_exchange_mailbox() {
    let peer = spawn_loopback().await.unwrap();
    let laptop = device(1).await;
    let person = laptop.make_person(&[1; 32]).await.unwrap();
    let space = laptop.create_space().await.unwrap();
    laptop.connect(&peer.origin).await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "Hello"))
        .await
        .unwrap();
    within(async {
        while !space.is_durable().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    let browser = device(2).await;
    let shown = Arc::new(Mutex::new(String::new()));
    let browsers_code = shown.clone();
    let joining = within(browser.join_person_via_peer(
        &peer.origin,
        person,
        "Browser",
        &[2; 32],
        move |code, other| {
            *browsers_code.lock().unwrap() = code;
            async move { other == "Laptop" }
        },
    ))
    .await
    .unwrap();
    assert!(joining.text().starts_with("FRASIL-ADMIT:"));

    let seen = Arc::new(Mutex::new(String::new()));
    let laptops_code = seen.clone();
    within(
        laptop.admit_device(joining.text(), "Laptop", move |code, newcomer| {
            *laptops_code.lock().unwrap() = code;
            async move { newcomer == "Browser" }
        }),
    )
    .await
    .unwrap();
    let spaces = within(joining.joined()).await.unwrap();
    assert_eq!(*shown.lock().unwrap(), *seen.lock().unwrap());
    assert_eq!(browser.person().await, Some(person));
    // The new device holds the person's list as the laptop does: the
    // same devices, each added by whom the list says.
    let listed = |devices: Vec<frasil::PersonDevice>| {
        devices
            .into_iter()
            .map(|device| (device.id, device.active, device.added_by))
            .collect::<Vec<_>>()
    };
    let laptops = listed(laptop.devices().await);
    assert_eq!(
        laptops,
        [
            (laptop.id(), true, None),
            (browser.id(), true, Some(laptop.id()))
        ]
    );
    assert_eq!(listed(browser.devices().await), laptops);
    assert!(
        browser
            .devices()
            .await
            .iter()
            .all(|device| device.this_device == (device.id == browser.id()))
    );
    // Every space of the laptop grants the person: its personal space,
    // and the space it made.
    let mut reached: Vec<String> = spaces.iter().map(|s| s.id().to_string()).collect();
    reached.sort_unstable();
    let mut expected: Vec<String> = laptop
        .spaces()
        .await
        .iter()
        .map(|s| s.id().to_string())
        .collect();
    expected.sort_unstable();
    assert_eq!(expected.len(), 2);
    assert_eq!(reached, expected);

    // The new device reads what the person's other device wrote, and
    // writes back.
    let browsers_space = browser.space(space.id()).await.unwrap();
    let browsers_note = within(async {
        loop {
            if let Ok(note) = browsers_space.document(note.id()).await
                && note.text("body").await.unwrap() == "Hello"
            {
                break note;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    browsers_note
        .edit(|doc| doc.get_text("body").insert(5, ", laptop"))
        .await
        .unwrap();
    within(async {
        while note.text("body").await.unwrap() != "Hello, laptop" {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    // A code the person declines adds no one, and the new device stops.
    let tablet = device(3).await;
    let joining = within(tablet.join_person_via_peer(
        &peer.origin,
        person,
        "Tablet",
        &[3; 32],
        |_, _| async { true },
    ))
    .await
    .unwrap();
    let declined =
        within(laptop.admit_device(joining.text(), "Laptop", |_, _| async { false })).await;
    assert_eq!(declined, Err(Error::Class("Mismatch")));
    let stopped = tokio::time::timeout(Duration::from_secs(15), joining.joined())
        .await
        .expect("the joiner stops at the Cancel");
    assert_eq!(stopped.unwrap_err(), Error::Class("Cancelled"));
    assert_eq!(tablet.person().await, None);

    laptop.close().await.unwrap();
    browser.close().await.unwrap();
    tablet.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_device_stops_reaching_the_persons_spaces() {
    let peer = spawn_loopback().await.unwrap();
    let laptop = device(1).await;
    let person = laptop.make_person(&[1; 32]).await.unwrap();
    let space = laptop.create_space().await.unwrap();
    laptop.connect(&peer.origin).await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "Hello"))
        .await
        .unwrap();
    within(async {
        while !space.is_durable().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    let phone = device(2).await;
    let joining =
        within(
            phone.join_person_via_peer(&peer.origin, person, "Phone", &[2; 32], |_, _| async {
                true
            }),
        )
        .await
        .unwrap();
    within(laptop.admit_device(joining.text(), "Laptop", |_, _| async { true }))
        .await
        .unwrap();
    within(joining.joined()).await.unwrap();
    let event = frasil_events::EventId(*space.id().as_bytes());
    let phone_id = phone.engine().device_id();
    let reaches = |device: &Device| {
        let device = device.clone();
        async move {
            device
                .engine()
                .read(&event, |replica| replica.level_of(&phone_id))
                .await
                .ok()
                .flatten()
                .is_some()
        }
    };
    within(async {
        while !reaches(&laptop).await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    // The laptop takes the phone off the person's list: it reaches none
    // of the person's spaces, in the laptop's view and in its own.
    let phones_space = phone.space(space.id()).await.unwrap();
    let phones_note = within(async {
        loop {
            if let Ok(found) = phones_space.document(note.id()).await
                && found.text("body").await.unwrap() == "Hello"
            {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    within(laptop.remove_device(phone.id())).await.unwrap();
    assert!(!reaches(&laptop).await);
    for held in laptop.spaces().await {
        let id = frasil_events::EventId(*held.id().as_bytes());
        let level = laptop
            .engine()
            .read(&id, |replica| replica.level_of(&phone_id))
            .await
            .unwrap();
        assert_eq!(level, None);
    }
    // What the laptop writes from now on, the phone reads nothing of.
    note.edit(|doc| doc.get_text("body").insert(5, ", after"))
        .await
        .unwrap();
    within(async {
        while !space.is_durable().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(phones_note.text("body").await.unwrap(), "Hello");
    // A device removes another device, never itself.
    assert!(matches!(
        laptop.remove_device(laptop.id()).await,
        Err(Error::Invalid(_))
    ));

    laptop.close().await.unwrap();
    phone.close().await.unwrap();
    peer.shutdown().await;
}

/// A new device that expects Alice, whose request Bob's device approves by
/// mistake, is added to no list: it refuses Bob's answer before it reveals
/// anything (admission.md, 3.1 The joiner, step 5). Alice's device then
/// admits it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_joins_only_the_person_it_expects() {
    let peer = spawn_loopback().await.unwrap();
    let alices = device(1).await;
    let alice = alices.make_person(&[1; 32]).await.unwrap();
    alices.connect(&peer.origin).await.unwrap();
    let bobs = device(4).await;
    let bob = bobs.make_person(&[4; 32]).await.unwrap();
    bobs.connect(&peer.origin).await.unwrap();
    let lists = |device: &Device, person: frasil::PersonId| {
        let device = device.clone();
        async move { device.engine().list_events(person.as_bytes()).await }
    };
    let bobs_list = lists(&bobs, bob).await;
    let alices_list = lists(&alices, alice).await;

    let phone = device(2).await;
    let joining =
        within(
            phone.join_person_via_peer(&peer.origin, alice, "Phone", &[2; 32], |_, _| async {
                true
            }),
        )
        .await
        .unwrap();
    let approved =
        within(bobs.admit_device(joining.text(), "Bob's laptop", |_, _| async { true })).await;
    assert_eq!(approved, Err(Error::Class("Cancelled")));
    assert_eq!(
        within(joining.joined()).await.unwrap_err(),
        Error::Class("WrongPerson")
    );
    assert_eq!(phone.person().await, None);
    assert_eq!(
        lists(&bobs, bob).await,
        bobs_list,
        "Bob's list is unchanged"
    );
    assert_eq!(lists(&alices, alice).await, alices_list);

    let joining =
        within(
            phone.join_person_via_peer(&peer.origin, alice, "Phone", &[2; 32], |_, _| async {
                true
            }),
        )
        .await
        .unwrap();
    within(alices.admit_device(joining.text(), "Alice's laptop", |_, _| async { true }))
        .await
        .unwrap();
    within(joining.joined()).await.unwrap();
    assert_eq!(phone.person().await, Some(alice));
    assert_eq!(lists(&bobs, bob).await, bobs_list);

    alices.close().await.unwrap();
    bobs.close().await.unwrap();
    phone.close().await.unwrap();
    peer.shutdown().await;
}

/// Sets its flag when dropped: whether a future was dropped.
struct Dropped(Arc<AtomicBool>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The new device's person answers no while the approver's person is still
/// comparing: the approver, which polls the mailbox meanwhile, stops at the
/// Cancel, drops its `confirm` future and adds no one (admission.md, 3.2
/// The approver, "While the person compares").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_new_devices_no_stops_the_approver_while_its_person_compares() {
    let peer = spawn_loopback().await.unwrap();
    let laptop = device(21).await;
    let person = laptop.make_person(&[21; 32]).await.unwrap();
    laptop.connect(&peer.origin).await.unwrap();
    let tablet = device(22).await;
    let (shown, asked) = tokio::sync::oneshot::channel();
    let joining = within(tablet.join_person_via_peer(
        &peer.origin,
        person,
        "Tablet",
        &[22; 32],
        move |_, _| async move {
            asked.await.unwrap();
            false
        },
    ))
    .await
    .unwrap();
    let dropped = Arc::new(AtomicBool::new(false));
    let guard = Dropped(dropped.clone());
    let admitted = tokio::time::timeout(
        Duration::from_secs(15),
        laptop.admit_device(joining.text(), "Laptop", move |_, _| async move {
            let _guard = guard;
            let _ = shown.send(());
            std::future::pending::<bool>().await
        }),
    )
    .await
    .expect("the approver stops at the new device's Cancel");
    assert_eq!(admitted, Err(Error::Class("Mismatch")));
    assert!(
        dropped.load(Ordering::SeqCst),
        "the confirm future is dropped"
    );
    assert_eq!(
        within(joining.joined()).await.unwrap_err(),
        Error::Class("Mismatch")
    );
    assert_eq!(
        laptop
            .engine()
            .person_devices(person.as_bytes())
            .await
            .len(),
        1,
        "no device is added"
    );
    laptop.close().await.unwrap();
    tablet.close().await.unwrap();
    peer.shutdown().await;
}

/// The new device's person answers no once the approver has signed the
/// `add`, after its last poll, and the new device's Cancel reaches the
/// mailbox before the Result: the approver is held in between, since it
/// waits for each space's delivery at the peer before the Result while its
/// sync with the peer is paused. The peer refuses the Result; the `add`
/// stands, and the approver ends with `AlreadyListed`, not `Mismatch`
/// (admission.md, 3.2 The approver, "A Cancel after the Result").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_no_after_the_add_leaves_the_new_device_listed() {
    let peer = spawn_loopback().await.unwrap();
    let laptop = device(23).await;
    let person = laptop.make_person(&[23; 32]).await.unwrap();
    laptop.connect(&peer.origin).await.unwrap();
    let spaces = laptop.spaces().await;
    for space in &spaces {
        within(space.flush()).await.unwrap();
    }
    let held: Vec<_> = spaces.iter().map(frasil::Space::id).collect();
    laptop.pause_sync(held.clone());
    let tablet = device(24).await;
    let adding = laptop.clone();
    let joining = within(tablet.join_person_via_peer(
        &peer.origin,
        person,
        "Tablet",
        &[24; 32],
        move |_, _| async move {
            while adding
                .engine()
                .person_devices(person.as_bytes())
                .await
                .len()
                < 2
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            false
        },
    ))
    .await
    .unwrap();
    let text = joining.text().to_owned();
    let admitting = tokio::spawn({
        let laptop = laptop.clone();
        async move {
            laptop
                .admit_device(&text, "Laptop", |_, _| async { true })
                .await
        }
    });
    // The new device's join ends once its Cancel is in the mailbox.
    assert_eq!(
        within(joining.joined()).await.unwrap_err(),
        Error::Class("Mismatch")
    );
    assert!(!admitting.is_finished(), "the Result is not sent yet");
    laptop.resume_sync(held);
    let admitted = within(admitting).await.unwrap();
    assert_eq!(admitted, Err(Error::Class("AlreadyListed")));
    assert!(
        laptop
            .engine()
            .person_devices(person.as_bytes())
            .await
            .contains(&tablet.engine().device_id()),
        "the add stands"
    );
    assert_eq!(tablet.person().await, None);
    laptop.close().await.unwrap();
    tablet.close().await.unwrap();
    peer.shutdown().await;
}
