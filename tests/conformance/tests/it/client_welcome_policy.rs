//! A welcome collected from the device mailbox at a peer is held when the
//! device's policy holds unrequested welcomes (admission.md, 3.10 Welcomes,
//! "A welcome held for the application"): the device checks it as any
//! other, reports it held, then keeps the space hidden and
//! shows it to the peer no more, until the application accepts it; from
//! then on the peer serves it as any space. A held space declined while its
//! administrator is away is carried by the peer: the administrator, back,
//! removes the member as on any leave request, and its acknowledgement,
//! through the peer, confirms the decline ("A declined welcome"), and the
//! device collects that answer at the peer the welcome named though it is
//! connected only to another. A space held through the person and declined
//! on one of the person's devices while another is closed is forgotten on
//! that other once it opens and syncs its personal space through the peer,
//! with nothing asked of the declined space ("The person's other
//! devices"). Every wait has a deadline, and nothing leaves the host.

use frasil::{DeclineState, Device, Event, Level, Options, Space, SpaceId, Storage, WelcomePolicy};
use frasil_conformance::spawn_loopback;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Via};
use std::future::Future;
use std::path::PathBuf;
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

/// A directory of its own for a device's store, removed when dropped.
struct Directory(PathBuf);

impl Directory {
    fn new(name: &str) -> Self {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Self(std::env::temp_dir().join(format!(
            "frasil-welcome-policy-{name}-{}-{unique}",
            std::process::id()
        )))
    }

    async fn open(&self, key: u8) -> Device {
        self.open_holding(key, WelcomePolicy::FollowAll).await
    }

    async fn open_holding(&self, key: u8, policy: WelcomePolicy) -> Device {
        Device::open_with(
            Storage::directory(&self.0),
            &[key; 32],
            Options::new()
                .loopback()
                .never_restored()
                .welcome_policy(policy),
        )
        .await
        .expect("a device")
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A welcome held from the mailbox is declined while its administrator is
/// away: the member's request goes to the peer the welcome named, and the
/// space is forgotten. The administrator, back, collects the request,
/// removes the member by an ordinary removal and deposits its
/// acknowledgement at the peer, where the member collects it: the decline
/// is confirmed, told once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_space_declined_through_the_peer_is_confirmed_once_its_administrator_is_back() {
    let peer = spawn_loopback().await.unwrap();
    let origin = peer.origin.clone();
    let granters = Directory::new("decline-granter");
    let granter = granters.open(93).await;
    let member = device(94, WelcomePolicy::HoldUnrequested).await;
    let known = known(&granter, &member).await;
    let space = granter.create_space().await.unwrap();
    let sid = space.id();
    // Synced with the peer first, so that the welcome names it.
    let link = granter.connect(&origin).await.unwrap();
    within(space.wait_durable(Duration::from_secs(60)))
        .await
        .unwrap();
    // The device's upkeep notes the peer it syncs the space with, and
    // keeps it as the space's peer, before the welcome is signed.
    until("the space synced with the peer", async || {
        link.status().spaces.contains(&sid)
            && space
                .known_peers()
                .await
                .is_ok_and(|peers| !peers.is_empty())
    })
    .await;
    space
        .admit_member(known.id(), member.id(), Level::Write)
        .await
        .unwrap();
    until("the welcome deposited", async || {
        granter.welcome_deposits() >= 1
    })
    .await;
    within(member.receive_welcomes_via_peer(&origin, |_| {}))
        .await
        .unwrap();
    assert_eq!(member.held_welcomes().await.len(), 1);
    granter.close().await.unwrap();
    drop((space, known, link, granter));

    // Declined with the administrator away: kept for the peer, and the
    // first attempt, at the peer connected now, leaves it there.
    let mut events = member.events();
    member.connect(&origin).await.unwrap();
    member.decline_welcome(sid).await.unwrap();
    assert!(member.held_welcomes().await.is_empty());
    assert!(member.space(sid).await.is_err());
    until("the request at the peer", async || {
        member.deposit_upkeep().await;
        member.waiting_deposits().await == 0
    })
    .await;
    assert_eq!(member.declines().await[0].state, DeclineState::Pending);

    // The administrator, back, removes the member as on any request.
    let granter = granters.open(93).await;
    let space = granter.space(sid).await.unwrap();
    granter.connect(&origin).await.unwrap();
    until("the member removed", async || {
        granter.mailbox_upkeep().await;
        space
            .members()
            .await
            .unwrap()
            .iter()
            .all(|m| m.id != member.id())
    })
    .await;
    assert_eq!(space.members().await.unwrap().len(), 1);
    assert_eq!(space.level().await, Some(Level::Administer));
    // Its acknowledgement goes through the peer.
    until("the decline confirmed", async || {
        granter.deposit_upkeep().await;
        member.mailbox_upkeep().await;
        member.declines().await[0].state == DeclineState::Confirmed
    })
    .await;
    within(async {
        loop {
            if let Event::WelcomeDeclineConfirmed { space } = events.next().await.unwrap()
                && space == sid
            {
                break;
            }
        }
    })
    .await;
    let again = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            if let Some(Event::WelcomeDeclineConfirmed { .. }) = events.next().await {
                return;
            }
        }
    })
    .await;
    assert!(again.is_err(), "told once");
    for device in [granter, member] {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
}

/// A device that lives at peer A collects a welcome once at peer B, the
/// only peer of the space, closes that connection, as a restart would
/// leave it, and declines. Its request goes to B on a connection of its
/// own; the administrator, at B, removes it and leaves its acknowledgement
/// there. The device, connected to A alone, collects its device mailbox
/// at B too while the decline is pending, so the decline is confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decline_collects_its_answer_at_the_peer_the_welcome_named() {
    let home = spawn_loopback().await.unwrap();
    let theirs = spawn_loopback().await.unwrap();
    let (a, b) = (home.origin.clone(), theirs.origin.clone());
    let granter = device(95, WelcomePolicy::FollowAll).await;
    let member = device(96, WelcomePolicy::HoldUnrequested).await;
    let known = known(&granter, &member).await;
    let space = granter.create_space().await.unwrap();
    let sid = space.id();
    let link = granter.connect(&b).await.unwrap();
    within(space.wait_durable(Duration::from_secs(60)))
        .await
        .unwrap();
    until("the space synced with peer B", async || {
        link.status().spaces.contains(&sid)
            && space
                .known_peers()
                .await
                .is_ok_and(|peers| !peers.is_empty())
    })
    .await;
    space
        .admit_member(known.id(), member.id(), Level::Write)
        .await
        .unwrap();
    until("the welcome deposited", async || {
        granter.welcome_deposits() >= 1
    })
    .await;

    // The member lives at A, and collects the welcome once at B.
    member.connect(&a).await.unwrap();
    within(member.receive_welcomes_via_peer(&b, |_| {}))
        .await
        .unwrap();
    assert_eq!(member.held_welcomes().await.len(), 1);
    let at_b = |member: &Device| {
        member
            .peers()
            .into_iter()
            .filter(|peer| peer.url().starts_with(b.as_str()))
            .collect::<Vec<_>>()
    };
    for peer in at_b(&member) {
        peer.close();
    }
    until("the member no longer connected to B", async || {
        at_b(&member).iter().all(|peer| !peer.status().connected)
    })
    .await;
    member.decline_welcome(sid).await.unwrap();
    until("the request at peer B", async || {
        member.deposit_upkeep().await;
        member.waiting_deposits().await == 0
    })
    .await;
    assert!(
        at_b(&member).iter().all(|peer| !peer.status().connected),
        "the member is not connected to B"
    );

    until("the member removed", async || {
        granter.mailbox_upkeep().await;
        space
            .members()
            .await
            .unwrap()
            .iter()
            .all(|m| m.id != member.id())
    })
    .await;
    until("the decline confirmed", async || {
        granter.deposit_upkeep().await;
        member.mailbox_upkeep().await;
        member.declines().await[0].state == DeclineState::Confirmed
    })
    .await;
    assert!(at_b(&member).iter().all(|peer| !peer.status().connected));
    drop((space, known, link));
    for device in [granter, member] {
        device.close().await.unwrap();
    }
    home.shutdown().await;
    theirs.shutdown().await;
}

/// Bob's laptop and phone both hold a space Alice granted Bob's person.
/// The laptop declines it while the phone is closed; the phone opens
/// again, syncs the personal space through the peer, and its held welcome
/// is gone, told once, with nothing asked of the declined space and no
/// decline of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_space_declined_on_another_device_of_the_person_is_gone_once_it_syncs() {
    let peer = spawn_loopback().await.unwrap();
    let origin = peer.origin.clone();
    let alice = device(101, WelcomePolicy::FollowAll).await;
    let laptop = device(102, WelcomePolicy::HoldUnrequested).await;
    let phones = Directory::new("elsewhere-phone");
    let phone = phones
        .open_holding(103, WelcomePolicy::HoldUnrequested)
        .await;
    let person = laptop.make_person(&[102; 32]).await.unwrap();
    for device in [&alice, &laptop, &phone] {
        device.connect(&origin).await.unwrap();
    }
    let joining = within(phone.join_person_via_peer(
        &origin,
        person,
        "Bob's phone",
        &[103; 32],
        |_, _| async { true },
    ))
    .await
    .unwrap();
    within(laptop.admit_device(joining.text(), "Bob's laptop", |_, _| async { true }))
        .await
        .unwrap();
    within(joining.joined()).await.unwrap();
    let personal = laptop.personal_space().await.expect("the personal space");
    until("the phone knows the personal space", async || {
        phone.personal_space().await == Some(personal)
    })
    .await;

    // Alice holds Bob's list and grants his person; the welcome names the
    // peer, and each of Bob's devices holds the space.
    alice
        .engine()
        .receive_list(laptop.engine().list_events(person.as_bytes()).await)
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    let sid = space.id();
    within(space.wait_durable(Duration::from_secs(60)))
        .await
        .unwrap();
    until("the space synced with the peer", async || {
        space
            .known_peers()
            .await
            .is_ok_and(|peers| !peers.is_empty())
    })
    .await;
    space.grant_person(person, Level::Write).await.unwrap();
    for device in [&laptop, &phone] {
        until("the welcome held", async || {
            let _ = device.receive_welcomes_via_peer(&origin, |_| {}).await;
            device.held_welcomes().await.iter().any(|w| w.space == sid)
        })
        .await;
    }
    phone.close().await.unwrap();
    drop(phone);

    // The laptop declines while the phone is away; its notice is durable
    // at the peer.
    laptop.decline_welcome(sid).await.unwrap();
    let personal_space = laptop.space(personal).await.unwrap();
    within(personal_space.wait_durable(Duration::from_secs(60)))
        .await
        .unwrap();

    // The phone, back, syncs its personal space and forgets the held one.
    let phone = phones
        .open_holding(103, WelcomePolicy::HoldUnrequested)
        .await;
    let mut events = phone.events();
    assert_eq!(phone.held_welcomes().await.len(), 1);
    phone.connect(&origin).await.unwrap();
    until("the held welcome gone", async || {
        phone.held_welcomes().await.is_empty()
    })
    .await;
    within(async {
        loop {
            if let Event::WelcomeDeclinedElsewhere { space } = events.next().await.unwrap()
                && space == sid
            {
                break;
            }
        }
    })
    .await;
    let again = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            if let Some(Event::WelcomeDeclinedElsewhere { .. }) = events.next().await {
                return;
            }
        }
    })
    .await;
    assert!(again.is_err(), "told once");
    assert!(phone.declines().await.is_empty(), "the laptop's decline");
    assert!(phone.space(sid).await.is_err());
    assert!(phone.forgotten_spaces().await.contains(&sid));
    drop((space, personal_space));
    for device in [alice, laptop, phone] {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
}
