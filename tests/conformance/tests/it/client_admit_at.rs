//! Admission by code through an exchange mailbox read at an address of the
//! peer other than the one the code names (admission.md, 3.6 Exchange
//! mailboxes): the joiner reaches the peer at `127.0.0.1`, the approver at
//! `localhost`, and the code goes from one to the other as it is.

use frasil::{Device, Error, HistoryMode, Level, Options, Storage};
use frasil_conformance::spawn_loopback;
use std::future::Future;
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

/// The peer's other address: the same listener, named by `localhost`.
fn other_address(origin: &str) -> String {
    origin.replace("127.0.0.1", "localhost")
}

/// The origins `device` holds a connection to.
fn connected_at(device: &Device) -> Vec<String> {
    device
        .peers()
        .iter()
        .map(|peer| peer.url().trim_end_matches('/').to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_is_admitted_at_the_approvers_address_of_the_peer() {
    let peer = spawn_loopback().await.unwrap();
    let theirs = other_address(&peer.origin);
    assert_ne!(theirs, peer.origin);
    let laptop = device(1).await;
    let person = laptop.make_person(&[1; 32]).await.unwrap();
    let space = laptop.create_space().await.unwrap();
    within(laptop.connect(&theirs)).await.unwrap();
    within(async {
        while !space.is_durable().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    let browser = device(2).await;
    let joining = within(browser.join_person_via_peer(
        &peer.origin,
        person,
        "Browser",
        &[2; 32],
        |_, other| async move { other == "Laptop" },
    ))
    .await
    .unwrap();
    let text = joining.text().to_owned();

    // The text goes as it is; the laptop reads the exchange at its own
    // address of the peer, and never dials the one the text names.
    within(
        laptop.admit_device_at(&theirs, &text, "Laptop", |_, newcomer| async move {
            newcomer == "Browser"
        }),
    )
    .await
    .unwrap();
    let spaces = within(joining.joined()).await.unwrap();
    assert_eq!(browser.person().await, Some(person));
    assert_eq!(spaces.len(), 2, "the personal space and the one made");
    assert!(spaces.iter().any(|s| s.id() == space.id()));
    assert_eq!(connected_at(&laptop), std::slice::from_ref(&theirs));

    // The old call reads at the address the text names.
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
    within(laptop.admit_device(joining.text(), "Laptop", |_, _| async { true }))
        .await
        .unwrap();
    within(joining.joined()).await.unwrap();
    assert_eq!(tablet.person().await, Some(person));
    assert!(connected_at(&laptop).contains(&peer.origin));

    laptop.close().await.unwrap();
    browser.close().await.unwrap();
    tablet.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_is_admitted_at_the_administrators_address_of_the_peer() {
    let peer = spawn_loopback().await.unwrap();
    let theirs = other_address(&peer.origin);
    let alice = device(1).await;
    let space = alice.create_space().await.unwrap();
    within(alice.connect(&theirs)).await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "Hello"))
        .await
        .unwrap();

    let bob = device(2).await;
    let joining = within(bob.join_via_peer(&peer.origin, "Bob", |_, _| async { true }))
        .await
        .unwrap();
    within(space.admit_at(
        &theirs,
        joining.text(),
        Level::Write,
        HistoryMode::WithHistory,
        "Alice",
        |_, newcomer| async move { newcomer == "Bob" },
    ))
    .await
    .unwrap();
    let bobs = within(joining.joined()).await.unwrap();
    assert_eq!(bobs.id(), space.id());
    assert_eq!(bobs.level().await, Some(Level::Write));
    assert_eq!(connected_at(&alice), std::slice::from_ref(&theirs));
    within(async {
        loop {
            if let Ok(note) = bobs.document(note.id()).await
                && note.text("body").await.unwrap() == "Hello"
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    // An administrator, at a rank, the same way.
    let carol = device(3).await;
    let joining = within(carol.join_via_peer(&peer.origin, "Carol", |_, _| async { true }))
        .await
        .unwrap();
    within(space.admit_administrator_at(
        &theirs,
        joining.text(),
        3,
        HistoryMode::WithHistory,
        "Alice",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    let carols = within(joining.joined()).await.unwrap();
    assert_eq!(carols.level().await, Some(Level::Administer));
    assert_eq!(connected_at(&alice), [theirs]);

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    carol.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_the_device_may_not_connect_to_is_refused_before_any_exchange() {
    let peer = spawn_loopback().await.unwrap();
    let laptop = device(1).await;
    let person = laptop.make_person(&[1; 32]).await.unwrap();
    let space = laptop.create_space().await.unwrap();
    within(laptop.connect(&peer.origin)).await.unwrap();
    let browser = device(2).await;
    let joining = within(browser.join_person_via_peer(
        &peer.origin,
        person,
        "Browser",
        &[2; 32],
        |_, _| async { true },
    ))
    .await
    .unwrap();
    let guest = device(3).await;
    let newcomer = within(guest.join_via_peer(&peer.origin, "Guest", |_, _| async { true }))
        .await
        .unwrap();

    let asked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    for refused in [
        "http://peer.example",
        "peer.example",
        "https://peer.example/path",
    ] {
        let asked = asked.clone();
        let answer = tokio::time::timeout(
            Duration::from_secs(5),
            laptop.admit_device_at(refused, joining.text(), "Laptop", move |_, _| {
                asked.store(true, std::sync::atomic::Ordering::SeqCst);
                async { true }
            }),
        )
        .await
        .expect("refused at once");
        assert!(
            matches!(answer, Err(Error::NotAllowed(_))),
            "{refused}: {answer:?}"
        );
        let asked_too = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = asked_too.clone();
        let answer = tokio::time::timeout(
            Duration::from_secs(5),
            space.admit_at(
                refused,
                newcomer.text(),
                Level::Read,
                HistoryMode::WithHistory,
                "Laptop",
                move |_, _| {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    async { true }
                },
            ),
        )
        .await
        .expect("refused at once");
        assert!(
            matches!(answer, Err(Error::NotAllowed(_))),
            "{refused}: {answer:?}"
        );
        assert!(!asked_too.load(std::sync::atomic::Ordering::SeqCst));
    }
    assert!(
        !asked.load(std::sync::atomic::Ordering::SeqCst),
        "no code was shown"
    );
    assert_eq!(browser.person().await, None);
    assert_eq!(
        laptop
            .engine()
            .person_devices(person.as_bytes())
            .await
            .len(),
        1
    );

    // The same text, at an address the device may use, still admits.
    within(laptop.admit_device_at(
        &other_address(&peer.origin),
        joining.text(),
        "Laptop",
        |_, _| async { true },
    ))
    .await
    .unwrap();
    within(joining.joined()).await.unwrap();
    assert_eq!(browser.person().await, Some(person));
    assert!(
        !space
            .members()
            .await
            .unwrap()
            .iter()
            .any(|member| member.id == guest.id()),
        "the space admitted no one"
    );

    laptop.close().await.unwrap();
    browser.close().await.unwrap();
    guest.close().await.unwrap();
    peer.shutdown().await;
}
