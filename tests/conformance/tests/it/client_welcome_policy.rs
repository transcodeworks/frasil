//! A welcome collected from the device mailbox at a peer is held when the
//! device's policy holds unrequested welcomes (admission.md, 3.10 Welcomes,
//! "A welcome held for the application"): the device checks it as any
//! other, reports it held, then keeps the space hidden and
//! shows it to the peer no more, until the application accepts it; from
//! then on the peer serves it as any space. Every wait has a deadline, and
//! nothing leaves the host.

use frasil::{Device, Level, Options, Space, SpaceId, Storage, WelcomePolicy};
use frasil_conformance::spawn_loopback;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Via};
use std::future::Future;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(90);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let waited = tokio::time::timeout(DEADLINE, async {
        while !done().await {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "not within the deadline: {what}");
}

async fn device(key: u8, policy: WelcomePolicy) -> Device {
    Device::open_with(
        Storage::Memory,
        &[key; 32],
        Options::new().loopback().welcome_policy(policy),
    )
    .await
    .expect("a device")
}

fn ev(space: SpaceId) -> EventId {
    EventId(*space.as_bytes())
}

/// A space of `granter`'s that grants `member` directly: the two devices
/// never open a member connection, so only a peer carries welcomes.
async fn known(granter: &Device, member: &Device) -> Space {
    let known = granter.create_space().await.unwrap();
    granter
        .engine()
        .grant_device(
            ev(known.id()),
            member.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    known
}

async fn reads(device: &Device, space: SpaceId) -> Option<String> {
    let held = device.space(space).await.ok()?;
    let streams = held.streams().await.ok()?;
    let document = held.document(streams.first()?.id).await.ok()?;
    document.text("body").await.ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_welcome_from_the_mailbox_is_held_and_served_once_accepted() {
    let peer = spawn_loopback().await.unwrap();
    let origin = peer.origin.clone();
    let granter = device(91, WelcomePolicy::FollowAll).await;
    let member = device(92, WelcomePolicy::HoldUnrequested).await;
    let known = known(&granter, &member).await;
    let space = granter.create_space().await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "held"))
        .await
        .unwrap();
    space
        .admit_member(known.id(), member.id(), Level::Read)
        .await
        .unwrap();

    granter.connect(&origin).await.unwrap();
    within(space.wait_durable(Duration::from_secs(60)))
        .await
        .unwrap();
    // The peer is named once the deposit is kept, and the deposit counted
    // once its first attempt has ended.
    until("the welcome deposited", async || {
        granter
            .waiting_welcomes()
            .iter()
            .any(|(_, waiting, peers)| *waiting == space.id() && !peers.is_empty())
            && granter.welcome_deposits() >= 1
    })
    .await;
    // Collected: verified, and held.
    let reports = within(member.receive_welcomes_via_peer(&origin, |_| {}))
        .await
        .unwrap();
    let report = reports
        .iter()
        .find(|report| report.space == space.id())
        .expect("the space reported");
    assert!(!report.granted, "not the device's yet: {report:?}");
    assert!(
        matches!(report.result, Err(frasil::Error::Class("Held"))),
        "{report:?}"
    );
    assert_eq!(report.hold, frasil::WelcomeHold::Held, "{report:?}");
    let held = member.held_welcomes().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].space, space.id());
    assert_eq!(held[0].granter, Some(granter.id()));
    assert!(member.space(space.id()).await.is_err());
    assert!(!member.engine().shown_to_peers(&ev(space.id())).await);
    // Collected again: the held space's welcome is not taken.
    let reports = within(member.receive_welcomes_via_peer(&origin, |_| {}))
        .await
        .unwrap();
    assert!(
        reports.iter().all(|report| report.space != space.id()),
        "{reports:?}"
    );
    assert_eq!(member.held_welcomes().await.len(), 1);

    member.accept_welcome(space.id()).await.unwrap();
    // What the check fetched: the note, in the grant's past.
    assert_eq!(reads(&member, space.id()).await.as_deref(), Some("held"));
    until("the note read through the peer", async || {
        reads(&member, space.id()).await.as_deref() == Some("held")
    })
    .await;
    for device in [granter, member] {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
}
