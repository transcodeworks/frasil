//! What a person's new device's admission through a peer brings
//! (`JoiningPerson::finish`), on loopback: once the new device has taken
//! the person, the call no longer fails. A space the peer holds back past
//! the deadline is left arriving, opens by itself and is named by
//! `Event::SpaceWelcomed`; welcomes the peer will not hand over yet are a
//! problem, and arrive once it does.

use frasil::{Device, Document, Error, Event, JoiningPerson, Options, PersonId, Space, Storage};
use frasil_conformance::spawn_loopback;
use frasil_relay::testing::TestPeer;
use std::collections::BTreeSet;
use std::future::Future;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

/// Past the new device's own wait for its spaces, a minute, with room for
/// a present refused meanwhile to be made again.
const PAST_THE_WAIT: Duration = Duration::from_secs(150);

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

/// A laptop that made a person, with its personal space and `count` more
/// spaces, each holding a note the peer keeps.
struct Person {
    peer: TestPeer,
    laptop: Device,
    person: PersonId,
    spaces: Vec<(Space, Document)>,
}

async fn person(count: usize) -> Person {
    let peer = spawn_loopback().await.unwrap();
    let laptop = device(1).await;
    let person = laptop.make_person(&[1; 32]).await.unwrap();
    let mut spaces = Vec::new();
    for n in 0..count {
        let space = laptop.create_space().await.unwrap();
        let note = space.create_document().unwrap();
        note.edit(|doc| doc.get_text("body").insert(0, &format!("note {n}")))
            .await
            .unwrap();
        spaces.push((space, note));
    }
    laptop.connect(&peer.origin).await.unwrap();
    for (space, _) in &spaces {
        within(async {
            while !space.is_durable().await {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
    }
    Person {
        peer,
        laptop,
        person,
        spaces,
    }
}

/// The browser's admission to the laptop's person, confirmed on both
/// sides, with the laptop's part done.
async fn admitted(of: &Person, browser: &Device) -> JoiningPerson {
    let joining = within(browser.join_person_via_peer(
        &of.peer.origin,
        of.person,
        "Browser",
        &[2; 32],
        |_, _| async { true },
    ))
    .await
    .unwrap();
    within(
        of.laptop
            .admit_device(joining.text(), "Laptop", |_, _| async { true }),
    )
    .await
    .unwrap();
    joining
}

fn ids<'a>(spaces: impl IntoIterator<Item = &'a Space>) -> BTreeSet<String> {
    spaces
        .into_iter()
        .map(|space| space.id().to_string())
        .collect()
}

/// Waits until `events` has named each of `spaces` as welcomed.
async fn welcomed(events: &mut frasil::Events, spaces: &BTreeSet<String>) {
    let mut seen = BTreeSet::new();
    while !spaces.is_subset(&seen) {
        match events.next().await.expect("the device's events go on") {
            Event::SpaceWelcomed { space } => {
                seen.insert(space.to_string());
            }
            _ => continue,
        }
    }
}

/// Reads `note` of `space` on `device` once it holds `text`.
async fn reads(device: &Device, space: &Space, note: &Document, text: &str) {
    let mine = device.space(space.id()).await.unwrap();
    within(async {
        loop {
            if let Ok(copy) = mine.document(note.id()).await
                && copy.text("body").await.is_ok_and(|body| body == text)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finishing_reports_the_person_and_every_space_that_arrived() {
    let of = person(1).await;
    let browser = device(2).await;
    let joined = within(admitted(&of, &browser).await.finish())
        .await
        .unwrap();

    assert_eq!(joined.person, of.person);
    assert_eq!(browser.person().await, Some(of.person));
    // The personal space and the one the laptop made.
    let expected = ids(&of.laptop.spaces().await);
    assert_eq!(expected.len(), 2);
    assert_eq!(ids(&joined.arrived), expected);
    assert!(joined.arriving.is_empty());
    assert!(joined.problem.is_none(), "{:?}", joined.problem);
    let (space, note) = &of.spaces[0];
    reads(&browser, space, note, "note 0").await;

    // A second sign-in on a device that already took the person is
    // refused before any exchange.
    assert!(matches!(
        browser
            .join_person_via_peer(
                &of.peer.origin,
                of.person,
                "Browser",
                &[2; 32],
                |_, _| async { true }
            )
            .await,
        Err(Error::NotAllowed(_))
    ));

    of.laptop.close().await.unwrap();
    browser.close().await.unwrap();
    of.peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_held_back_past_the_wait_is_left_arriving_and_opens_by_itself() {
    let of = person(2).await;
    let (held, held_note) = &of.spaces[1];
    let held_id = held.id().to_string();
    // The peer answers every read credential of one space `busy`: the new
    // device follows it, and cannot fetch it yet.
    let refusals =
        frasil_relay::testing::refuse_read_presents(*held.id().as_bytes(), "busy", usize::MAX);
    let browser = device(2).await;
    let mut events = browser.events();
    let joining = admitted(&of, &browser).await;
    let joined = tokio::time::timeout(PAST_THE_WAIT, joining.finish())
        .await
        .expect("finished past the wait")
        .unwrap();

    let mut expected = ids(&of.laptop.spaces().await);
    assert_eq!(expected.len(), 3);
    assert!(expected.remove(&held_id));
    assert_eq!(ids(&joined.arrived), expected);
    assert_eq!(
        joined
            .arriving
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        std::slice::from_ref(&held_id)
    );
    assert!(joined.problem.is_none(), "{:?}", joined.problem);
    assert!(!refusals.refused().is_empty(), "the peer held it back");
    assert_eq!(browser.person().await, Some(of.person));

    // The peer hands it over: the space opens with no restart, and the
    // device's events name it.
    refusals.set_remaining(0);
    within(welcomed(&mut events, &BTreeSet::from([held_id]))).await;
    reads(&browser, held, held_note, "note 1").await;
    // And the device writes there.
    let mine = browser.space(held.id()).await.unwrap();
    let copy = mine.document(held_note.id()).await.unwrap();
    copy.edit(|doc| doc.get_text("body").insert(6, " and more"))
        .await
        .unwrap();
    reads(&of.laptop, held, held_note, "note 1 and more").await;

    of.laptop.close().await.unwrap();
    browser.close().await.unwrap();
    of.peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn welcomes_the_peer_will_not_hand_over_are_a_problem_and_arrive_later() {
    let of = person(1).await;
    let browser = device(2).await;
    // The peer refuses every collection of the browser's device mailbox,
    // where the laptop leaves its welcomes.
    let refusals =
        frasil_relay::testing::refuse_collections(*browser.id().as_bytes(), "busy", usize::MAX);
    let mut events = browser.events();
    let joined = within(admitted(&of, &browser).await.finish())
        .await
        .unwrap();

    assert_eq!(joined.person, of.person);
    assert!(
        matches!(&joined.problem, Some(Error::PeerRefused(refusal)) if refusal.code.as_deref() == Some("busy")),
        "{:?}",
        joined.problem
    );
    assert!(joined.arrived.is_empty());
    assert!(joined.arriving.is_empty());
    assert!(!refusals.refused().is_empty());
    // The device is the person's all the same.
    assert_eq!(browser.person().await, Some(of.person));
    assert_eq!(browser.devices().await.len(), 2);

    // The peer hands the welcomes over: the device collects them by itself,
    // and the person's spaces arrive.
    refusals.set_remaining(0);
    let expected = ids(&of.laptop.spaces().await);
    assert_eq!(expected.len(), 2);
    within(welcomed(&mut events, &expected)).await;
    let (space, note) = &of.spaces[0];
    reads(&browser, space, note, "note 0").await;

    of.laptop.close().await.unwrap();
    browser.close().await.unwrap();
    of.peer.shutdown().await;
}
