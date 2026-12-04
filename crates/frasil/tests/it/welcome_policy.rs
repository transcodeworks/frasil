//! A device opened with `WelcomePolicy::HoldUnrequested` holds the space
//! of a welcome handed over a member connection once its checks pass
//! (admission.md, 3.10 Welcomes, "A welcome held for the application"):
//! hidden from the application, carried by no member connection, kept at
//! rest through a restart whatever policy the device opens with next, and
//! the device's only once the application accepts it, which needs no one
//! else. A space joined by a route of the device's own is never held.
#![cfg(all(feature = "iroh", feature = "sqlite", feature = "adapter-loro"))]

use frasil::{Device, Event, Level, Options, Space, Storage, WelcomePolicy};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

/// Waits until `done`, at most [`DEADLINE`]; a timeout names `what`.
async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let waited = tokio::time::timeout(DEADLINE, async {
        while !done().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "not within the deadline: {what}");
}

fn dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("welcome-policy-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn memory(key: u8) -> Device {
    Device::open_with(
        Storage::Memory,
        &[key; 32],
        Options::new().loopback().never_restored(),
    )
    .await
    .expect("a device")
}

/// A device whose store is `dir`, opened with `policy`.
async fn stored(dir: &Path, key: u8, policy: WelcomePolicy) -> Device {
    Device::open_with(
        Storage::Directory(dir.to_owned()),
        &[key; 32],
        Options::new()
            .loopback()
            .never_restored()
            .welcome_policy(policy),
    )
    .await
    .expect("a device")
}

/// `newcomer` joins a new space of `granter`'s by a compared code, over a
/// nearby connection on loopback, and the two keep a member connection for
/// it.
async fn known_space(granter: &Device, newcomer: &Device) -> Space {
    let space = granter.create_space().await.unwrap();
    let invitation = space
        .invite(Level::Write, "granter", |_, _| async { true })
        .await
        .unwrap();
    within(newcomer.join(invitation.text(), "newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();
    until("a member connection for the known space", async || {
        space.connected_members().contains(&newcomer.id())
    })
    .await;
    space
}

/// A note of `text` in `space`.
async fn note(space: &Space, text: &str) {
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, text))
        .await
        .unwrap();
}

/// The texts of the notes `device` reads in `space`, sorted.
async fn texts(device: &Device, space: frasil::SpaceId) -> Vec<String> {
    let Ok(held) = device.space(space).await else {
        return Vec::new();
    };
    let mut texts = Vec::new();
    for stream in held.streams().await.unwrap_or_default() {
        if let Ok(document) = held.document(stream.id).await
            && let Ok(text) = document.text("body").await
        {
            texts.push(text);
        }
    }
    texts.sort();
    texts
}

/// The text of the first note `device` reads in `space`, if any.
#[cfg(feature = "ext-unhosted-spaces")]
async fn reads(device: &Device, space: frasil::SpaceId) -> Option<String> {
    let held = device.space(space).await.ok()?;
    let streams = held.streams().await.ok()?;
    let document = held.document(streams.first()?.id).await.ok()?;
    document.text("body").await.ok()
}

/// Whether `space` stays without `member` among its connected members
/// for `seconds`.
async fn stays_unconnected(space: &Space, member: frasil::MemberId, seconds: u64) -> bool {
    for _ in 0..seconds * 10 {
        if space.connected_members().contains(&member) {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    true
}

/// A space admitted over a member connection is held: listed by
/// `held_welcomes` with what its roster says, told by an event, hidden
/// from the application, and its attach on that connection ends. The
/// space joined by a code is the device's at once. Reopened with the
/// policy that keeps every welcome, the device holds it still, and does
/// not take its welcome again; then, with the granter gone and no peer,
/// accepting it makes it the device's, through a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_welcome_over_a_member_connection_is_held_through_a_restart_and_accepted_alone() {
    let dir = dir("held");
    let granter = memory(130).await;
    let member = stored(&dir, 131, WelcomePolicy::HoldUnrequested).await;
    let mut events = member.events();
    let known = known_space(&granter, &member).await;
    // A route of the device's own: never held.
    assert!(member.space(known.id()).await.is_ok());
    assert!(member.held_welcomes().await.is_empty());

    let space = granter.create_space().await.unwrap();
    note(&space, "held").await;
    space
        .admit_member(known.id(), member.id(), Level::Read)
        .await
        .unwrap();
    until("the space held", async || {
        !member.held_welcomes().await.is_empty()
    })
    .await;
    let held = member.held_welcomes().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].space, space.id());
    assert_eq!(held[0].granter, Some(granter.id()));
    assert_eq!(held[0].level, Level::Read);
    assert!(!held[0].unhosted);
    let told = within(async {
        loop {
            if let Some(Event::WelcomeHeld { welcome }) = events.next().await {
                return welcome;
            }
        }
    })
    .await;
    assert_eq!(told.space, space.id());
    assert!(member.space(space.id()).await.is_err());
    assert!(
        member
            .spaces()
            .await
            .iter()
            .all(|listed| listed.id() != space.id())
    );
    until("the held space's attach ended", async || {
        !space.connected_members().contains(&member.id())
    })
    .await;
    assert!(known.connected_members().contains(&member.id()));
    // More of it arriving by another means offers it on no connection.
    note(&space, "later").await;
    let id = frasil_events::EventId(*space.id().as_bytes());
    member
        .engine()
        .ingest(id, granter.engine().events(&id).await)
        .await
        .unwrap();
    assert!(stays_unconnected(&space, member.id(), 3).await);

    // Reopened with the other policy: still held, carried by no
    // connection, and its welcome, which the granter keeps waiting, is not
    // taken again.
    member.close().await.unwrap();
    drop(member);
    let member = stored(&dir, 131, WelcomePolicy::FollowAll).await;
    assert_eq!(member.held_welcomes().await.len(), 1);
    until("the known space connected again", async || {
        known.connected_members().contains(&member.id())
    })
    .await;
    assert!(stays_unconnected(&space, member.id(), 3).await);
    assert_eq!(
        member.engine().welcome_counts_now().1,
        0,
        "nothing followed"
    );
    assert_eq!(member.held_welcomes().await.len(), 1);

    // Accepted with the granter gone and no peer: it reads what its
    // check and its attach took, and what arrived by another means.
    granter.close().await.unwrap();
    drop(granter);
    let accepted = member.accept_welcome(space.id()).await.unwrap();
    assert_eq!(accepted.level().await, Some(Level::Read));
    assert!(member.held_welcomes().await.is_empty());
    assert_eq!(texts(&member, space.id()).await, ["held", "later"]);
    member.close().await.unwrap();
    drop(member);
    let member = stored(&dir, 131, WelcomePolicy::HoldUnrequested).await;
    assert_eq!(
        member.space(space.id()).await.unwrap().level().await,
        Some(Level::Read)
    );
    assert_eq!(texts(&member, space.id()).await, ["held", "later"]);
    assert!(member.held_welcomes().await.is_empty());
    member.close().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// An unhosted space is held as any other, and once accepted it is
/// offered on the member connection that carries the known space: the
/// two devices sync it with no peer.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unhosted_space_held_and_accepted_syncs_over_member_connections() {
    let dir = dir("unhosted");
    let granter = memory(132).await;
    let member = stored(&dir, 133, WelcomePolicy::HoldUnrequested).await;
    let known = known_space(&granter, &member).await;
    let space = granter.create_unhosted_space().await.unwrap();
    note(&space, "unhosted").await;
    space
        .admit_member(known.id(), member.id(), Level::Write)
        .await
        .unwrap();
    until("the unhosted space held", async || {
        !member.held_welcomes().await.is_empty()
    })
    .await;
    let held = member.held_welcomes().await;
    assert!(held[0].unhosted);
    assert_eq!(held[0].level, Level::Write);
    until("the held space's attach ended", async || {
        !space.connected_members().contains(&member.id())
    })
    .await;
    assert!(stays_unconnected(&space, member.id(), 2).await);

    member.accept_welcome(space.id()).await.unwrap();
    until("the accepted space attached", async || {
        space.connected_members().contains(&member.id())
    })
    .await;
    until("the note read", async || {
        reads(&member, space.id()).await.as_deref() == Some("unhosted")
    })
    .await;
    // A change written now reaches the granter over the connection.
    let accepted = member.space(space.id()).await.unwrap();
    let stream = accepted.streams().await.unwrap()[0].id;
    accepted
        .document(stream)
        .await
        .unwrap()
        .edit(|doc| doc.get_text("body").insert(0, "an "))
        .await
        .unwrap();
    until("the change reaches the granter", async || {
        reads(&granter, space.id()).await.as_deref() == Some("an unhosted")
    })
    .await;
    for device in [granter, member] {
        device.close().await.unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A device whose store is `dir`, which finds the other on loopback by
/// local discovery once either opens again.
#[cfg(feature = "ext-unhosted-spaces")]
async fn discovering(dir: &Path, key: u8, policy: WelcomePolicy) -> Device {
    Device::open_with(
        Storage::Directory(dir.to_owned()),
        &[key; 32],
        Options::new()
            .loopback()
            .local_discovery()
            .never_restored()
            .welcome_policy(policy),
    )
    .await
    .expect("a device")
}

/// A held unhosted space declined with the granter away and no peer: the
/// decline is pending, with nothing deposited, and the space is forgotten.
/// Once the granter is back, the member connection of the space the two
/// share hands the request over; the granter removes the member as on any
/// leave request, its roster showing an ordinary removal, and answers on
/// that connection, and the decline is confirmed, told once.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unhosted_decline_is_confirmed_once_the_administrator_connects() {
    let granters = dir("decline-granter");
    let members = dir("decline-member");
    let granter = discovering(&granters, 134, WelcomePolicy::FollowAll).await;
    let member = discovering(&members, 135, WelcomePolicy::HoldUnrequested).await;
    let known = known_space(&granter, &member).await;
    let space = granter.create_unhosted_space().await.unwrap();
    let sid = space.id();
    space
        .admit_member(known.id(), member.id(), Level::Write)
        .await
        .unwrap();
    until("the unhosted space held", async || {
        !member.held_welcomes().await.is_empty()
    })
    .await;
    let mut events = member.events();
    granter.close().await.unwrap();
    drop((space, known, granter));

    member.decline_welcome(sid).await.unwrap();
    assert!(member.held_welcomes().await.is_empty());
    assert!(member.space(sid).await.is_err());
    assert_eq!(member.forgotten_spaces().await, [sid]);
    assert_eq!(
        member.waiting_deposits().await,
        0,
        "unhosted: nothing deposited"
    );
    let declines = member.declines().await;
    assert_eq!(declines.len(), 1);
    assert_eq!(declines[0].space, sid);
    assert_eq!(declines[0].members, [member.id()]);
    assert_eq!(declines[0].state, frasil::DeclineState::Pending);

    let granter = discovering(&granters, 134, WelcomePolicy::FollowAll).await;
    let space = granter.space(sid).await.unwrap();
    until("the member removed", async || {
        space
            .members()
            .await
            .unwrap()
            .iter()
            .all(|m| m.id != member.id())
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
    assert_eq!(
        member.declines().await[0].state,
        frasil::DeclineState::Confirmed
    );
    for device in [granter, member] {
        device.close().await.unwrap();
    }
    let _ = std::fs::remove_dir_all(&granters);
    let _ = std::fs::remove_dir_all(&members);
}

/// A person's laptop and phone, with no peer, both hold a space a stranger
/// granted the person over member connections. The laptop declines it:
/// its notice reaches the phone in the personal space over the member
/// connection the two share, and the phone forgets the held space, told
/// once, with no decline of its own and nothing asked of the space
/// (admission.md, 3.10 Welcomes, "The person's other devices").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decline_on_one_device_of_the_person_reaches_the_other_with_no_peer() {
    let stranger = memory(140).await;
    let laptop = Device::open_with(
        Storage::Memory,
        &[141; 32],
        Options::new()
            .loopback()
            .never_restored()
            .welcome_policy(WelcomePolicy::HoldUnrequested),
    )
    .await
    .unwrap();
    let phone = Device::open_with(
        Storage::Memory,
        &[142; 32],
        Options::new()
            .loopback()
            .never_restored()
            .welcome_policy(WelcomePolicy::HoldUnrequested),
    )
    .await
    .unwrap();
    let (laptops, phones) = (laptop.engine(), phone.engine());
    let id = laptop.make_person(&[141; 32]).await.unwrap();
    let person = *id.as_bytes();
    let (keys, proof) = phones.list_keys(&person, &laptops.device_id());
    laptops.add_device(keys, proof).await.unwrap();
    phones
        .adopt_person(person, laptops.list_events(&person).await, &[142; 32])
        .await
        .unwrap();
    stranger
        .engine()
        .receive_list(laptops.list_events(&person).await)
        .await
        .unwrap();
    let personal = laptops.personal_space().await.unwrap();
    phones.follow(personal).await;
    phones
        .ingest(personal, laptops.events(&personal).await)
        .await
        .unwrap();
    assert_eq!(
        phone.personal_space().await.map(|id| *id.as_bytes()),
        Some(personal.0)
    );
    // Member connections: the person's two devices, and each with the
    // stranger.
    let shared = known_space(&laptop, &phone).await;
    let to_laptop = known_space(&stranger, &laptop).await;
    let to_phone = known_space(&stranger, &phone).await;

    let space = stranger.create_space().await.unwrap();
    let sid = space.id();
    space.grant_person(id, Level::Write).await.unwrap();
    for device in [&laptop, &phone] {
        until("the space held", async || {
            device.held_welcomes().await.iter().any(|w| w.space == sid)
        })
        .await;
    }
    let mut events = phone.events();
    laptop.decline_welcome(sid).await.unwrap();
    until("the phone's held welcome gone", async || {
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
    assert!(phone.declines().await.is_empty());
    assert!(phone.space(sid).await.is_err());
    assert_eq!(phone.forgotten_spaces().await, [sid]);
    assert_eq!(laptop.declines().await.len(), 1);
    drop((shared, to_laptop, to_phone, space));
    for device in [stranger, laptop, phone] {
        device.close().await.unwrap();
    }
}
