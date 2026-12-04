//! Welcomes held for the application, judged once their checks passed
//! (admission.md, 3.10 Welcomes, "A welcome held for the application"):
//! which are held and which kept, what a held space is to the rest of the
//! device, the application's answers, and the bound.

use crate::advanced::ManualClock;
use crate::device::Engine;
use crate::received::{Route, Taken, forged};
use crate::{Device, Event, HeldWelcome, Level, Options, SpaceId, Storage, WelcomePolicy};
use frasil_admission::welcome::Welcome;
use frasil_events::EventId;
use frasil_space::{HistoryMode, MemberRef, Via};
use frasil_store::tables::LogKind;
use std::sync::Arc;
use std::time::Duration;

async fn open(key: u8, policy: WelcomePolicy) -> Device {
    Device::open_with(
        Storage::Memory,
        &[key; 32],
        Options::new().never_restored().welcome_policy(policy),
    )
    .await
    .unwrap()
}

/// A welcome of `space` naming `event`: only its space, event and
/// approver are read once its checks passed.
pub(crate) fn welcome(space: EventId, event: EventId, approver: &Engine) -> Welcome {
    Welcome {
        space: space.0,
        event,
        key_name: vec![1],
        grant_name: Vec::new(),
        wrap: Vec::new(),
        approver: approver.device_id(),
        peers: Vec::new(),
        snapshot: None,
        unhosted: false,
    }
}

/// A space of `granter`'s that grants `to` at `level`, which `to` follows
/// with every event of it under a check its welcome's checks passed: the
/// welcome and the check, still to settle.
pub(crate) async fn granted(
    granter: &Engine,
    to: &Engine,
    level: Level,
) -> (EventId, Welcome, Taken) {
    let space = granter.create_space().await.unwrap();
    let grant = granter
        .grant_device(
            space,
            to.public_keys().clone(),
            level,
            HistoryMode::WithHistory,
            Via::Link,
        )
        .await
        .unwrap();
    to.follow(space).await;
    to.ingest(space, granter.events(&space).await)
        .await
        .unwrap();
    let taken = to.check_followed(space).await;
    (space, welcome(space, grant, granter), taken)
}

fn held_class() -> &'static str {
    frasil_base::errors::Class::name(frasil_admission::AdmissionClass::Held)
}

/// The next event of `events` that `pick` takes, within ten seconds.
async fn next_of<T>(events: &mut crate::Events, mut pick: impl FnMut(Event) -> Option<T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(found) = pick(events.next().await.expect("the device is open")) {
                return found;
            }
        }
    })
    .await
    .expect("the event within ten seconds")
}

/// A space whose checks pass on a device whose policy holds is held: of
/// kind 4 at rest with a `hold` record, in no list of spaces, opened by no
/// call, and listed with what its roster and descriptor say. An event
/// tells the application. Accepting it, with no peer and the granter
/// gone, makes it the device's as a space kept: of kind 1, listed, and
/// the event that says a welcome brought it follows.
#[tokio::test]
async fn a_held_space_is_hidden_until_the_application_accepts_it() {
    let granter = open(1, WelcomePolicy::FollowAll).await;
    let member = open(2, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let mut events = member.events();
    let (space, welcome, taken) = granted(engine, theirs, Level::Read).await;
    let grant = welcome.event;
    let (result, gone) = theirs.settle_received(&welcome, &taken, Ok(())).await;
    assert_eq!(
        result.unwrap_err().to_string(),
        crate::Error::Class(held_class()).to_string()
    );
    assert!(gone, "no longer presented");
    let kind = async || theirs.lock().await.vault.log_kind(&space.0);
    assert_eq!(kind().await, Some(LogKind::Held));
    assert!(theirs.is_held(&space).await);
    assert!(!theirs.spaces().await.contains(&space));
    assert!(member.spaces().await.is_empty());
    assert!(member.space(SpaceId::of(space)).await.is_err());
    assert!(!theirs.is_checking(&space).await);
    assert!(
        theirs.offered_states(&space).await.is_empty(),
        "offered on no member connection"
    );
    assert!(!theirs.attachable(&space).await);
    let held = member.held_welcomes().await;
    assert_eq!(held.len(), 1);
    let one = &held[0];
    assert_eq!(one.space, SpaceId::of(space));
    assert_eq!(one.grant.as_bytes(), &grant.0);
    assert_eq!(one.granter, Some(granter.id()));
    assert!(!one.through_person);
    assert_eq!(one.level, Level::Read);
    assert_eq!(one.history, HistoryMode::WithHistory);
    assert_eq!(one.via, Via::Link);
    assert_eq!(one.kind, None);
    assert!(!one.unhosted);
    assert!(!one.forgotten_before);
    let told: HeldWelcome = next_of(&mut events, |event| match event {
        Event::WelcomeHeld { welcome } => Some(welcome),
        _ => None,
    })
    .await;
    assert_eq!(told.space, SpaceId::of(space));

    granter.close().await.unwrap();
    drop(granter);
    let accepted = member.accept_welcome(SpaceId::of(space)).await.unwrap();
    assert_eq!(accepted.level().await, Some(Level::Read));
    assert_eq!(kind().await, Some(LogKind::Space));
    assert!(!theirs.is_held(&space).await);
    assert!(member.held_welcomes().await.is_empty());
    assert!(theirs.spaces().await.contains(&space));
    let welcomed = next_of(&mut events, |event| match event {
        Event::SpaceWelcomed { space } => Some(space),
        _ => None,
    })
    .await;
    assert_eq!(welcomed, SpaceId::of(space));
    // Answered once: a second answer finds nothing held.
    assert!(member.accept_welcome(SpaceId::of(space)).await.is_err());
    assert!(member.ignore_welcome(SpaceId::of(space)).await.is_err());
    member.close().await.unwrap();
}

/// The same welcome, kept with the policy that keeps every welcome: no
/// hold, and the event that says a welcome brought the space.
#[tokio::test]
async fn a_device_that_follows_every_welcome_keeps_the_space() {
    let granter = open(3, WelcomePolicy::FollowAll).await;
    let member = open(4, WelcomePolicy::default()).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let mut events = member.events();
    let (space, welcome, taken) = granted(engine, theirs, Level::Read).await;
    let (result, gone) = theirs.settle_received(&welcome, &taken, Ok(())).await;
    assert!(result.is_ok() && !gone, "{result:?}");
    assert!(theirs.spaces().await.contains(&space));
    assert!(member.held_welcomes().await.is_empty());
    let welcomed = next_of(&mut events, |event| match event {
        Event::SpaceWelcomed { space } => Some(space),
        _ => None,
    })
    .await;
    assert_eq!(welcomed, SpaceId::of(space));
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// Ignoring a held space forgets it onto the forgotten list with nothing
/// sent: the same welcome is not taken, fetching nothing, while a new
/// grant's welcome is checked and held again, noting the space was
/// forgotten before.
#[tokio::test]
async fn an_ignored_space_comes_back_held_only_on_a_new_grant() {
    let granter = open(5, WelcomePolicy::FollowAll).await;
    let member = open(6, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let id = theirs.device_id();
    let (space, first, taken) = granted(engine, theirs, Level::Read).await;
    let (result, _) = theirs.settle_received(&first, &taken, Ok(())).await;
    assert!(result.is_err());
    let outbox = theirs.outbox(&space).await.len();
    member.ignore_welcome(SpaceId::of(space)).await.unwrap();
    assert_eq!(outbox, 0, "nothing signed, nothing sent");
    assert!(!theirs.is_held(&space).await);
    assert!(theirs.read(&space, |_| ()).await.is_err());
    assert_eq!(member.forgotten_spaces().await, vec![SpaceId::of(space)]);
    assert!(
        theirs.forgotten_knows(&space, &first.event).await,
        "no fetch"
    );
    let real = forged(theirs, space.0, engine);
    let same = Welcome {
        event: first.event,
        ..real
    };
    assert!(
        theirs
            .take_received(&same, Route::Member)
            .await
            .unwrap()
            .is_none()
    );

    // A new grant, after a removal.
    engine.remove(space, MemberRef::device(id)).await.unwrap();
    let again = engine
        .grant_device(
            space,
            theirs.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    assert!(!theirs.forgotten_knows(&space, &again).await);
    theirs.follow(space).await;
    theirs
        .ingest(space, engine.events(&space).await)
        .await
        .unwrap();
    let taken = theirs.check_followed(space).await;
    let (result, _) = theirs
        .settle_received(&welcome(space, again, engine), &taken, Ok(()))
        .await;
    assert!(result.is_err());
    let held = member.held_welcomes().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].level, Level::Write);
    assert!(held[0].forgotten_before);
    assert!(member.forgotten_spaces().await.is_empty());
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// Once accepted, the space is the device's: the same welcome, and a new
/// grant's, take nothing and hold nothing.
#[tokio::test]
async fn an_accepted_space_stays_whatever_welcome_comes_next() {
    let granter = open(7, WelcomePolicy::FollowAll).await;
    let member = open(8, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let id = theirs.device_id();
    let (space, first, taken) = granted(engine, theirs, Level::Read).await;
    let _ = theirs.settle_received(&first, &taken, Ok(())).await;
    member.accept_welcome(SpaceId::of(space)).await.unwrap();
    let real = forged(theirs, space.0, engine);
    assert!(
        theirs
            .take_received(&real, Route::Member)
            .await
            .unwrap()
            .is_none(),
        "followed already"
    );
    engine
        .set_level(space, MemberRef::device(id), Level::Write)
        .await
        .unwrap();
    theirs
        .ingest(space, engine.events(&space).await)
        .await
        .unwrap();
    assert!(
        theirs
            .take_received(&real, Route::Mailbox)
            .await
            .unwrap()
            .is_none()
    );
    assert!(member.held_welcomes().await.is_empty());
    assert_eq!(
        member
            .space(SpaceId::of(space))
            .await
            .unwrap()
            .level()
            .await,
        Some(Level::Write)
    );
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// A space the application expects is kept, and the expectation ends with
/// it; naming a held space accepts it at once.
#[tokio::test]
async fn an_expected_space_is_kept_and_naming_a_held_one_accepts_it() {
    let granter = open(9, WelcomePolicy::FollowAll).await;
    let member = open(10, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let space = engine.create_space().await.unwrap();
    assert!(!member.expect_space(SpaceId::of(space)).await.unwrap());
    assert!(theirs.expects(&space).await);
    let grant = engine
        .grant_device(
            space,
            theirs.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    theirs.follow(space).await;
    theirs
        .ingest(space, engine.events(&space).await)
        .await
        .unwrap();
    let taken = theirs.check_followed(space).await;
    let (result, _) = theirs
        .settle_received(&welcome(space, grant, engine), &taken, Ok(()))
        .await;
    assert!(result.is_ok(), "{result:?}");
    assert!(theirs.spaces().await.contains(&space));
    assert!(!theirs.expects(&space).await, "the expectation ended");

    let (other, welcome, taken) = granted(engine, theirs, Level::Read).await;
    let _ = theirs.settle_received(&welcome, &taken, Ok(())).await;
    assert!(theirs.is_held(&other).await);
    assert!(member.expect_space(SpaceId::of(other)).await.unwrap());
    assert!(!theirs.is_held(&other).await);
    assert!(!theirs.expects(&other).await);
    assert!(theirs.spaces().await.contains(&other));
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// A grant signed by another device of the device's own person is kept:
/// a person's devices follow one another's spaces as if no policy held.
#[tokio::test]
async fn a_grant_by_a_device_of_the_same_person_is_kept() {
    let laptop = open(11, WelcomePolicy::FollowAll).await;
    let phone = open(12, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (laptop.engine(), phone.engine());
    let person = engine.make_person(&[13; 32]).await.unwrap().person;
    let (keys, proof) = theirs.list_keys(&person, &engine.device_id());
    engine.add_device(keys, proof).await.unwrap();
    theirs
        .adopt_person(person, engine.list_events(&person).await, &[12; 32])
        .await
        .unwrap();
    let (space, welcome, taken) = granted(engine, theirs, Level::Write).await;
    let (result, _) = theirs.settle_received(&welcome, &taken, Ok(())).await;
    assert!(result.is_ok(), "{result:?}");
    assert!(theirs.spaces().await.contains(&space));
    assert!(phone.held_welcomes().await.is_empty());
    for device in [laptop, phone] {
        device.close().await.unwrap();
    }
}

/// A space restored after the device's own erasure is kept, never held.
#[tokio::test]
async fn a_space_restored_after_the_devices_erasure_is_kept() {
    let granter = open(14, WelcomePolicy::FollowAll).await;
    let member = open(15, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let (space, welcome, taken) = granted(engine, theirs, Level::Read).await;
    theirs
        .lock()
        .await
        .checking
        .get_mut(&space)
        .unwrap()
        .restoring = true;
    let (result, _) = theirs.settle_received(&welcome, &taken, Ok(())).await;
    assert!(result.is_ok(), "{result:?}");
    assert!(!theirs.is_held(&space).await);
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// A route of the device's own that takes a held space up forgets what
/// was held, and starts afresh; it then ends nothing the application
/// expected.
#[tokio::test]
async fn a_route_of_the_devices_own_ends_a_hold() {
    let granter = open(16, WelcomePolicy::FollowAll).await;
    let member = open(17, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let (space, welcome, taken) = granted(engine, theirs, Level::Read).await;
    let _ = theirs.settle_received(&welcome, &taken, Ok(())).await;
    assert!(theirs.is_held(&space).await);
    let route = theirs.take_up(space).await.unwrap();
    assert!(!theirs.is_held(&space).await);
    assert!(theirs.read(&space, |_| ()).await.is_err(), "forgotten");
    assert!(theirs.lock().await.vault.log_kind(&space.0).is_none());
    route.followed().await.unwrap();
    // An expectation ends once a route of the device's own followed it.
    let other = engine.create_space().await.unwrap();
    member.expect_space(SpaceId::of(other)).await.unwrap();
    let route = theirs.take_up(other).await.unwrap();
    assert!(theirs.expects(&other).await);
    route.followed().await.unwrap();
    assert!(!theirs.expects(&other).await);
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// With 64 held, a welcome the device would hold is not taken: nothing is
/// followed for it. One of a space the application expects is. Once one
/// held space is answered, the welcome refused is taken when it comes
/// again. A welcome taken while 63 were held whose space would be held
/// once 64 are is forgotten as one whose check failed.
#[tokio::test]
async fn at_most_sixty_four_spaces_are_held() {
    let granter = open(18, WelcomePolicy::FollowAll).await;
    let member = open(19, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let mut held = Vec::new();
    for _ in 0..crate::MAX_HELD - 1 {
        let (space, welcome, taken) = granted(engine, theirs, Level::Read).await;
        let _ = theirs.settle_received(&welcome, &taken, Ok(())).await;
        held.push(space);
    }
    // Taken with 63 held, settled after the 64th is held.
    let (late, late_welcome, late_taken) = granted(engine, theirs, Level::Read).await;
    let (space, welcome, taken) = granted(engine, theirs, Level::Read).await;
    let _ = theirs.settle_received(&welcome, &taken, Ok(())).await;
    held.push(space);
    assert_eq!(member.held_welcomes().await.len(), crate::MAX_HELD);
    let (result, gone) = theirs
        .settle_received(&late_welcome, &late_taken, Ok(()))
        .await;
    assert_eq!(
        result.unwrap_err().to_string(),
        crate::Error::Class(held_class()).to_string()
    );
    assert!(gone);
    assert!(theirs.read(&late, |_| ()).await.is_err(), "forgotten");
    assert!(member.forgotten_spaces().await.is_empty(), "on no list");

    // Full: refused before anything is followed.
    let refused = engine.create_space().await.unwrap();
    let sealed = forged(theirs, refused.0, engine);
    for route in [Route::Member, Route::Mailbox] {
        assert!(
            theirs
                .take_received(&sealed, route)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert!(theirs.read(&refused, |_| ()).await.is_err(), "not followed");
    assert!(!theirs.is_checking(&refused).await);
    // Expected, it is taken.
    let expected = engine.create_space().await.unwrap();
    member.expect_space(SpaceId::of(expected)).await.unwrap();
    let taken = theirs
        .take_received(&forged(theirs, expected.0, engine), Route::Member)
        .await
        .unwrap()
        .expect("taken");
    let _ = theirs
        .settle_received(
            &forged(theirs, expected.0, engine),
            &taken,
            Err(crate::Error::Timeout),
        )
        .await;
    // Nothing held was let go.
    assert_eq!(member.held_welcomes().await.len(), crate::MAX_HELD);
    for space in &held {
        assert!(theirs.is_held(space).await);
    }

    // One answered: the refused welcome is taken when it comes again.
    member.ignore_welcome(SpaceId::of(held[0])).await.unwrap();
    assert!(
        theirs
            .take_received(&sealed, Route::Member)
            .await
            .unwrap()
            .is_some()
    );
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// A space `project` that `granter` makes, granted in a space `team`,
/// that grants `to` directly from now on, and which `to` holds once its
/// welcome's checks pass, with `team`'s log, which its snapshot carried,
/// held with it.
async fn held_carrying(granter: &Engine, to: &Engine) -> (EventId, EventId) {
    let team = granter.create_space().await.unwrap();
    let project = granter.create_space().await.unwrap();
    granter
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    let admitting = granter
        .grant_device(
            project,
            to.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = granter
        .newcomer_snapshot(&project, admitting)
        .await
        .unwrap();
    let welcome = forged(to, project.0, granter);
    let taken = to
        .take_received(&welcome, Route::Member)
        .await
        .unwrap()
        .expect("taken");
    to.adopt_snapshot(project, &snapshot.signed, Vec::new())
        .await
        .unwrap();
    to.ingest(project, granter.events(&project).await)
        .await
        .unwrap();
    let (result, _) = to.settle_received(&welcome, &taken, Ok(())).await;
    assert_eq!(
        result.unwrap_err().to_string(),
        crate::Error::Class(held_class()).to_string()
    );
    assert!(to.is_held(&project).await && to.is_held(&team).await);
    assert_eq!(to.lock().await.holding.carried(&project), vec![team]);
    assert!(to.held_space(&project).await.is_some(), "shown");
    (project, team)
}

/// A log held with a held space is released alone, and starts afresh, by
/// whatever takes it up: a route of the device's own, the application
/// naming it, or a welcome for it. The space stays held without it, and
/// is accepted without it.
#[tokio::test]
async fn a_log_held_with_a_space_is_released_alone() {
    let granter = open(22, WelcomePolicy::FollowAll).await;
    let member = open(23, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let kind = async |log: EventId| theirs.lock().await.vault.log_kind(&log.0);

    // A route of the device's own.
    let (project, team) = held_carrying(engine, theirs).await;
    let route = theirs.take_up(team).await.unwrap();
    assert!(!theirs.is_held(&team).await);
    assert!(theirs.read(&team, |_| ()).await.is_err(), "starts afresh");
    assert_eq!(kind(team).await, None);
    assert!(theirs.is_held(&project).await, "the space stays held");
    assert!(theirs.lock().await.holding.carried(&project).is_empty());
    theirs.follow(team).await;
    theirs
        .ingest(team, engine.events(&team).await)
        .await
        .unwrap();
    route.followed().await.unwrap();
    assert!(member.space(SpaceId::of(team)).await.is_ok(), "the route's");
    member.accept_welcome(SpaceId::of(project)).await.unwrap();
    assert_eq!(kind(project).await, Some(LogKind::Space));
    assert_eq!(kind(team).await, Some(LogKind::Space));
    assert!(!theirs.is_held(&project).await);

    // The application names it.
    let (project, team) = held_carrying(engine, theirs).await;
    assert!(!member.expect_space(SpaceId::of(team)).await.unwrap());
    assert!(theirs.expects(&team).await);
    assert_eq!(kind(team).await, None, "released");
    assert!(theirs.is_held(&project).await);
    let taken = theirs
        .take_received(&forged(theirs, team.0, engine), Route::Mailbox)
        .await
        .unwrap();
    assert!(taken.is_some(), "its welcome is taken");

    // A welcome for it, unexpected.
    let (project, team) = held_carrying(engine, theirs).await;
    let taken = theirs
        .take_received(&forged(theirs, team.0, engine), Route::Mailbox)
        .await
        .unwrap();
    assert!(taken.is_some(), "its welcome is taken");
    assert_eq!(kind(team).await, Some(LogKind::Checking));
    assert!(!theirs.is_held(&team).await);
    assert!(theirs.is_held(&project).await);
    assert_eq!(member.held_welcomes().await.len(), 2);
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// A device whose clocks the test moves.
async fn open_at(key: u8, clock: Arc<ManualClock>) -> Device {
    Device::open_with(
        Storage::Memory,
        &[key; 32],
        Options::new()
            .never_restored()
            .welcome_policy(WelcomePolicy::HoldUnrequested)
            .clock(clock),
    )
    .await
    .unwrap()
}

/// How many `expected` records the device keeps at rest.
async fn expected_at_rest(engine: &Engine) -> usize {
    engine
        .lock()
        .await
        .vault
        .scan_device(frasil_store::Table::Expected)
        .await
        .unwrap()
        .len()
}

/// An expectation ends `welcome_retention` after the application last
/// named the space, while the device runs: a welcome then is held, and
/// the next expectation put deletes the stale record in its commit. Naming
/// a space the device keeps already expects nothing.
#[tokio::test]
async fn an_expectation_ends_on_the_devices_timeline() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let granter = open(24, WelcomePolicy::FollowAll).await;
    let member = open_at(25, clock.clone()).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let (space, welcome, taken) = granted(engine, theirs, Level::Read).await;
    member.expect_space(SpaceId::of(space)).await.unwrap();
    assert!(theirs.expects(&space).await);
    clock.advance(crate::holding::EXPECTED_FOR - 1);
    assert!(theirs.expects(&space).await, "not yet");
    clock.advance(1);
    assert!(!theirs.expects(&space).await, "past welcome_retention");
    let (result, _) = theirs.settle_received(&welcome, &taken, Ok(())).await;
    assert!(result.is_err());
    assert!(theirs.is_held(&space).await, "held, not kept");
    assert_eq!(expected_at_rest(theirs).await, 1, "not swept yet");
    let other = engine.create_space().await.unwrap();
    assert!(!member.expect_space(SpaceId::of(other)).await.unwrap());
    assert_eq!(expected_at_rest(theirs).await, 1, "the stale one swept");
    assert!(theirs.expects(&other).await);

    // Kept already: nothing to expect.
    let mine = theirs.create_space().await.unwrap();
    assert!(!member.expect_space(SpaceId::of(mine)).await.unwrap());
    assert!(!theirs.expects(&mine).await);
    assert_eq!(expected_at_rest(theirs).await, 1);
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// Checks under way that may end held take slots as welcomes are taken:
/// with nothing held and more welcomes than slots, only as many are
/// followed as there are slots, and each check that ends without holding
/// frees one for the next welcome.
#[tokio::test]
async fn checks_under_way_take_the_slots_of_spaces_that_may_be_held() {
    let other = open(26, WelcomePolicy::FollowAll).await;
    let member = open(27, WelcomePolicy::HoldUnrequested).await;
    let theirs = member.engine();
    let welcomes: Vec<Welcome> = (0..crate::MAX_HELD as u8 + 6)
        .map(|n| forged(theirs, [n + 100; 32], other.engine()))
        .collect();
    let mut taken = Vec::new();
    for welcome in &welcomes {
        if let Some(one) = theirs.take_received(welcome, Route::Mailbox).await.unwrap() {
            taken.push((welcome.clone(), one));
        }
    }
    assert_eq!(taken.len(), crate::MAX_HELD, "one slot each");
    assert_eq!(
        theirs.welcome_counts_now().1,
        crate::MAX_HELD as u64,
        "fetched"
    );
    let (welcome, first) = taken.remove(0);
    let _ = theirs
        .settle_received(&welcome, &first, Err(crate::Error::Timeout))
        .await;
    let mut more = 0;
    for welcome in &welcomes[crate::MAX_HELD..] {
        if theirs
            .take_received(welcome, Route::Mailbox)
            .await
            .unwrap()
            .is_some()
        {
            more += 1;
        }
    }
    assert_eq!(more, 1, "the freed slot");
    for device in [other, member] {
        device.close().await.unwrap();
    }
}

/// `count` spaces held, granted by `granter` to `to`.
pub(crate) async fn hold_many(granter: &Engine, to: &Engine, count: usize) -> Vec<EventId> {
    let mut held = Vec::new();
    for _ in 0..count {
        let (space, welcome, taken) = granted(granter, to, Level::Read).await;
        let _ = to.settle_received(&welcome, &taken, Ok(())).await;
        held.push(space);
    }
    held
}

/// A welcome whose approver is a device of the device's own person is
/// taken whatever is held; should the grant that reaches the device be a
/// stranger's, its checks find every slot taken, and it is reported full.
/// Its welcomes are then not taken again until a held space is answered.
#[tokio::test]
async fn a_space_found_full_is_not_taken_again_until_a_slot_frees() {
    let stranger = open(28, WelcomePolicy::FollowAll).await;
    let laptop = open(29, WelcomePolicy::FollowAll).await;
    let phone = open(30, WelcomePolicy::HoldUnrequested).await;
    let (engine, sibling, theirs) = (stranger.engine(), laptop.engine(), phone.engine());
    let person = sibling.make_person(&[31; 32]).await.unwrap().person;
    let (keys, proof) = theirs.list_keys(&person, &sibling.device_id());
    sibling.add_device(keys, proof).await.unwrap();
    theirs
        .adopt_person(person, sibling.list_events(&person).await, &[30; 32])
        .await
        .unwrap();
    let held = hold_many(engine, theirs, crate::MAX_HELD).await;
    assert_eq!(phone.held_welcomes().await.len(), crate::MAX_HELD);

    let space = engine.create_space().await.unwrap();
    engine
        .grant_device(
            space,
            theirs.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let welcome = forged(theirs, space.0, sibling);
    let taken = theirs
        .take_received(&welcome, Route::Member)
        .await
        .unwrap()
        .expect("an approver of the device's own person");
    theirs
        .ingest(space, engine.events(&space).await)
        .await
        .unwrap();
    let (result, gone, hold) = theirs.settle_received_held(&welcome, &taken, Ok(())).await;
    assert_eq!(
        result.unwrap_err().to_string(),
        crate::Error::Class(held_class()).to_string()
    );
    assert!(gone);
    assert_eq!(hold, crate::WelcomeHold::Full);
    assert!(theirs.read(&space, |_| ()).await.is_err(), "forgotten");
    assert!(
        theirs
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .is_none(),
        "not fetched again while full"
    );
    phone.ignore_welcome(SpaceId::of(held[0])).await.unwrap();
    assert!(
        theirs
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .is_some(),
        "taken once a slot frees"
    );
    for device in [stranger, laptop, phone] {
        device.close().await.unwrap();
    }
}

/// A grant of the device's person by a stranger is held as a grant of the
/// device is, and listed as through the person. Should the stranger's
/// device later join the person's list, the held space, which then grants
/// none but the person's own, is still no candidate for the personal
/// space.
#[tokio::test]
async fn a_space_held_through_a_person_grant_is_never_the_personal_space() {
    let stranger = open(32, WelcomePolicy::FollowAll).await;
    let laptop = open(33, WelcomePolicy::FollowAll).await;
    let phone = open(34, WelcomePolicy::HoldUnrequested).await;
    let (engine, sibling, theirs) = (stranger.engine(), laptop.engine(), phone.engine());
    let person = sibling.make_person(&[35; 32]).await.unwrap().person;
    let (keys, proof) = theirs.list_keys(&person, &sibling.device_id());
    sibling.add_device(keys, proof).await.unwrap();
    theirs
        .adopt_person(person, sibling.list_events(&person).await, &[34; 32])
        .await
        .unwrap();
    engine
        .receive_list(sibling.list_events(&person).await)
        .await
        .unwrap();
    let space = engine.create_space().await.unwrap();
    let grant = engine
        .grant_person(
            space,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Link,
        )
        .await
        .unwrap();
    theirs.follow(space).await;
    theirs
        .ingest(space, engine.events(&space).await)
        .await
        .unwrap();
    let taken = theirs.check_followed(space).await;
    let (_, _, hold) = theirs
        .settle_received_held(&welcome(space, grant, engine), &taken, Ok(()))
        .await;
    assert_eq!(hold, crate::WelcomeHold::Held);
    let held = phone.held_welcomes().await;
    assert_eq!(held.len(), 1);
    assert!(held[0].through_person);
    assert_eq!(held[0].granter, Some(stranger.id()));
    assert_eq!(held[0].grant.as_bytes(), &grant.0);
    assert_eq!(held[0].level, Level::Write);

    // The stranger's device joins the person's list.
    let (keys, proof) = engine.list_keys(&person, &sibling.device_id());
    sibling.add_device(keys, proof).await.unwrap();
    theirs
        .receive_list(sibling.list_events(&person).await)
        .await
        .unwrap();
    theirs.lock().await.personal_space = None;
    theirs.find_personal_space().await;
    assert_ne!(theirs.lock().await.personal_space, Some(space));
    for device in [stranger, laptop, phone] {
        device.close().await.unwrap();
    }
}

/// What arrives of a held space, and what arrived of it while it was
/// checked, is reported to the application as no change: the first event
/// of a change is one of a space of the device's own.
#[tokio::test]
async fn nothing_of_a_hidden_space_is_reported_as_changed() {
    let granter = open(36, WelcomePolicy::FollowAll).await;
    let member = open(37, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let mut events = member.events();
    let (space, welcome, taken) = granted(engine, theirs, Level::Read).await;
    let _ = theirs.settle_received(&welcome, &taken, Ok(())).await;
    let more = engine.new_document().unwrap();
    engine
        .edit_document(space, &more, |doc| {
            doc.get_text("body").insert(0, "more").unwrap();
        })
        .await
        .unwrap();
    theirs
        .ingest(space, engine.events(&space).await)
        .await
        .unwrap();
    let mine = theirs.create_space().await.unwrap();
    let note = theirs.new_document().unwrap();
    theirs
        .edit_document(mine, &note, |doc| {
            doc.get_text("body").insert(0, "mine").unwrap();
        })
        .await
        .unwrap();
    let first = next_of(&mut events, |event| match event {
        Event::Changed { space, .. } | Event::PendingChanges { space, .. } => Some(space),
        _ => None,
    })
    .await;
    assert_eq!(first, SpaceId::of(mine));
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// A held space whose roster no longer reaches the device, as when its
/// removal reaches the held replica, cannot be shown: listing what is
/// held forgets it, onto no list, and frees its slot.
#[tokio::test]
async fn a_held_space_the_device_cannot_show_is_forgotten() {
    let granter = open(38, WelcomePolicy::FollowAll).await;
    let member = open(39, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let id = theirs.device_id();
    let (space, welcome, taken) = granted(engine, theirs, Level::Read).await;
    let _ = theirs.settle_received(&welcome, &taken, Ok(())).await;
    engine.remove(space, MemberRef::device(id)).await.unwrap();
    theirs
        .ingest(space, engine.events(&space).await)
        .await
        .unwrap();
    assert_eq!(theirs.lock().await.holding.count(), 1, "still counted");
    assert!(member.held_welcomes().await.is_empty());
    assert_eq!(theirs.lock().await.holding.count(), 0, "its slot freed");
    assert!(theirs.read(&space, |_| ()).await.is_err());
    assert_eq!(theirs.lock().await.vault.log_kind(&space.0), None);
    assert!(member.forgotten_spaces().await.is_empty(), "on no list");
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// While a space is held, its granter's removal and the device's own do
/// not reach it; once accepted, they are taken as for any space.
#[tokio::test]
async fn removals_while_held_are_taken_once_accepted() {
    let founder = open(40, WelcomePolicy::FollowAll).await;
    let admin = open(41, WelcomePolicy::FollowAll).await;
    let member = open(42, WelcomePolicy::HoldUnrequested).await;
    let (owner, granter, theirs) = (founder.engine(), admin.engine(), member.engine());
    let space = owner.create_space().await.unwrap();
    owner
        .grant_administrator(
            space,
            granter.public_keys().clone(),
            0,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    granter.follow(space).await;
    granter
        .ingest(space, owner.events(&space).await)
        .await
        .unwrap();
    let grant = granter
        .grant_device(
            space,
            theirs.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    theirs.follow(space).await;
    theirs
        .ingest(space, granter.events(&space).await)
        .await
        .unwrap();
    let taken = theirs.check_followed(space).await;
    let _ = theirs
        .settle_received(&welcome(space, grant, granter), &taken, Ok(()))
        .await;
    assert!(theirs.is_held(&space).await);
    owner
        .ingest(space, granter.events(&space).await)
        .await
        .unwrap();
    owner
        .remove(space, MemberRef::device(granter.device_id()))
        .await
        .unwrap();
    owner
        .remove(space, MemberRef::device(theirs.device_id()))
        .await
        .unwrap();
    let held = member.held_welcomes().await;
    assert_eq!(held.len(), 1, "nothing reached it");
    assert_eq!(held[0].level, Level::Write);
    let accepted = member.accept_welcome(SpaceId::of(space)).await.unwrap();
    theirs
        .ingest(space, owner.events(&space).await)
        .await
        .unwrap();
    assert_eq!(accepted.level().await, None, "removed, once accepted");
    for device in [founder, admin, member] {
        device.close().await.unwrap();
    }
}

/// A store whose commits fail once those it still allows are spent, as
/// when the application stops there.
pub(crate) struct Failing {
    inner: frasil_store::MemoryStore,
    allowed: std::sync::atomic::AtomicUsize,
}

impl Failing {
    pub(crate) fn allow(&self, commits: usize) {
        self.allowed
            .store(commits, std::sync::atomic::Ordering::SeqCst);
    }
}

impl frasil_store::Store for Failing {
    fn get<'a>(
        &'a self,
        address: &'a [u8],
    ) -> frasil_store::BoxFuture<'a, Result<Option<Vec<u8>>, frasil_store::StoreError>> {
        self.inner.get(address)
    }

    fn scan<'a>(
        &'a self,
        prefix: &'a [u8],
    ) -> frasil_store::BoxFuture<'a, Result<Vec<(Vec<u8>, Vec<u8>)>, frasil_store::StoreError>>
    {
        self.inner.scan(prefix)
    }

    fn commit<'a>(
        &'a self,
        commit: &'a frasil_store::Commit,
    ) -> frasil_store::BoxFuture<'a, Result<bool, frasil_store::StoreError>> {
        use std::sync::atomic::Ordering;
        if self
            .allowed
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_err()
        {
            return Box::pin(async { Err(frasil_store::StoreError::new("stopped")) });
        }
        self.inner.commit(commit)
    }
}

/// A device on a store the test stops, opened again on the same store.
pub(crate) struct Stoppable {
    pub(crate) store: Arc<Failing>,
    slot: Arc<crate::advanced::MemorySlot>,
    sealed: Vec<u8>,
}

impl Stoppable {
    pub(crate) async fn create() -> (Self, Engine) {
        let store = Arc::new(Failing {
            inner: frasil_store::MemoryStore::new(),
            allowed: std::sync::atomic::AtomicUsize::new(usize::MAX),
        });
        let slot = Arc::new(crate::advanced::MemorySlot::new());
        let mut this = Self {
            store,
            slot,
            sealed: Vec::new(),
        };
        let (engine, sealed) = Engine::create(
            this.platform(),
            &[43; 32],
            crate::advanced::AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        this.sealed = sealed.to_vec();
        engine.set_welcome_policy(WelcomePolicy::HoldUnrequested);
        (this, engine)
    }

    fn platform(&self) -> crate::advanced::Platform {
        crate::advanced::Platform::new(
            Arc::clone(&self.store) as Arc<dyn frasil_store::Store>,
            Arc::clone(&self.slot) as Arc<dyn frasil_store::DeviceBoundSlot>,
        )
    }

    /// The device opened again, every commit allowed.
    pub(crate) async fn reopen(&self, engine: Engine) -> Engine {
        drop(engine);
        self.store.allow(usize::MAX);
        let again = Engine::open(
            self.platform(),
            &self.sealed,
            &[43; 32],
            crate::advanced::AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        again.set_welcome_policy(WelcomePolicy::HoldUnrequested);
        again
    }
}

/// Holding, accepting, ignoring and naming a held space each stop where
/// the store stops: holding fails with the store's error, not `Held`,
/// and the space is forgotten as a check a restart cut short; a stopped
/// accept or ignore, or naming a held space, leaves it held through a
/// restart, expected by nothing, to be answered again.
#[tokio::test]
async fn holding_and_answering_stop_where_the_store_stops() {
    let granter = open(44, WelcomePolicy::FollowAll).await;
    let engine = granter.engine();
    let (stoppable, theirs) = Stoppable::create().await;

    // Holding, of a space marked at rest as followed only for its check,
    // as a welcome taken marks it.
    let (space, welcome, taken) = granted(engine, &theirs, Level::Read).await;
    {
        let mut state = theirs.lock().await;
        let mut batch = crate::at_rest::Batch::default();
        state
            .vault
            .set_log_kind(&mut batch, &space.0, LogKind::Checking)
            .unwrap();
        state.vault.commit(batch).await.unwrap();
        state.vault.kept_log_kind(&space.0, LogKind::Checking);
    }
    stoppable.store.allow(0);
    let (result, gone, hold) = theirs.settle_received_held(&welcome, &taken, Ok(())).await;
    assert_eq!(
        result.unwrap_err().to_string(),
        crate::Error::Store("stopped".to_owned()).to_string()
    );
    assert!(gone);
    assert_eq!(hold, crate::WelcomeHold::NotHeld);
    assert!(!theirs.is_held(&space).await);
    let theirs = stoppable.reopen(theirs).await;
    assert!(theirs.read(&space, |_| ()).await.is_err());

    // Accepting, ignoring, naming.
    let (space, welcome, taken) = granted(engine, &theirs, Level::Read).await;
    let _ = theirs.settle_received(&welcome, &taken, Ok(())).await;
    assert!(theirs.is_held(&space).await);
    stoppable.store.allow(0);
    assert!(theirs.accept_held(&space).await.is_err());
    assert!(theirs.expect_space(&space).await.is_err());
    stoppable.store.allow(1);
    assert!(theirs.ignore_held(&space).await.is_err());
    let theirs = stoppable.reopen(theirs).await;
    assert!(theirs.is_held(&space).await, "held through the restart");
    assert!(!theirs.expects(&space).await);
    assert_eq!(theirs.held_spaces().await.len(), 1);
    theirs.ignore_held(&space).await.unwrap();
    assert!(!theirs.is_held(&space).await);
    assert!(theirs.forgotten_knows(&space, &welcome.event).await);
    drop(granter);
}

/// The events a forgotten space's entry remembered survive its hold and
/// its ignore: each old welcome stays one that costs no fetch.
#[tokio::test]
async fn an_entry_keeps_what_it_remembered_through_a_hold() {
    let granter = open(45, WelcomePolicy::FollowAll).await;
    let member = open(46, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let id = theirs.device_id();
    let (space, first, taken) = granted(engine, theirs, Level::Read).await;
    let _ = theirs.settle_received(&first, &taken, Ok(())).await;
    member.ignore_welcome(SpaceId::of(space)).await.unwrap();
    let remembered = EventId([77; 32]);
    {
        let mut state = theirs.lock().await;
        crate::forgotten::remember_in(&mut state, &space, remembered)
            .await
            .unwrap();
    }
    engine.remove(space, MemberRef::device(id)).await.unwrap();
    let again = engine
        .grant_device(
            space,
            theirs.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    theirs.follow(space).await;
    theirs
        .ingest(space, engine.events(&space).await)
        .await
        .unwrap();
    let taken = theirs.check_followed(space).await;
    let _ = theirs
        .settle_received(&welcome(space, again, engine), &taken, Ok(()))
        .await;
    assert!(theirs.is_held(&space).await);
    assert!(member.forgotten_spaces().await.is_empty(), "lists nothing");
    member.ignore_welcome(SpaceId::of(space)).await.unwrap();
    assert!(theirs.forgotten_knows(&space, &remembered).await);
    assert!(theirs.forgotten_knows(&space, &again).await);
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// A space kept in memory only is held in memory only: nothing of it is
/// at rest, and accepting it keeps it as such a space.
#[cfg(feature = "ext-guests")]
#[tokio::test]
async fn a_memory_only_space_is_held_in_memory_only() {
    let granter = open(47, WelcomePolicy::FollowAll).await;
    let member = open(48, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let space = engine.create_space().await.unwrap();
    let grant = engine
        .grant_device(
            space,
            theirs.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Link,
        )
        .await
        .unwrap();
    theirs
        .lock()
        .await
        .vault
        .keep_in_memory(&space.0)
        .await
        .unwrap();
    theirs.follow(space).await;
    theirs
        .ingest(space, engine.events(&space).await)
        .await
        .unwrap();
    let taken = theirs.check_followed(space).await;
    let _ = theirs
        .settle_received(&welcome(space, grant, engine), &taken, Ok(()))
        .await;
    assert!(theirs.is_held(&space).await);
    assert_ne!(
        theirs.lock().await.vault.log_kind(&space.0),
        Some(LogKind::Held),
        "nothing at rest"
    );
    assert_eq!(member.held_welcomes().await.len(), 1);
    member.accept_welcome(SpaceId::of(space)).await.unwrap();
    assert!(theirs.spaces().await.contains(&space));
    assert!(theirs.lock().await.vault.is_memory_only(&space.0));
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// An events holder that falls far behind the welcome news skips the
/// oldest, as for any event, and still hears the next.
#[tokio::test]
async fn welcome_news_that_falls_behind_skips_the_oldest() {
    let granter = open(49, WelcomePolicy::FollowAll).await;
    let member = open(50, WelcomePolicy::HoldUnrequested).await;
    let (engine, theirs) = (granter.engine(), member.engine());
    let mut events = member.events();
    let (space, welcome, taken) = granted(engine, theirs, Level::Read).await;
    let _ = theirs.settle_received(&welcome, &taken, Ok(())).await;
    for _ in 0..300 {
        theirs.welcome_news(crate::device::WelcomeNews::Held(space));
    }
    let mut heard = 0;
    while tokio::time::timeout(Duration::from_millis(200), async {
        loop {
            if let Some(Event::WelcomeHeld { .. }) = events.next().await {
                return;
            }
        }
    })
    .await
    .is_ok()
    {
        heard += 1;
    }
    assert!((1..=256).contains(&heard), "{heard}");
    let mine = theirs.create_space().await.unwrap();
    theirs.welcome_news(crate::device::WelcomeNews::Kept(mine));
    let welcomed = next_of(&mut events, |event| match event {
        Event::SpaceWelcomed { space } => Some(space),
        _ => None,
    })
    .await;
    assert_eq!(welcomed, SpaceId::of(mine));
    for device in [granter, member] {
        device.close().await.unwrap();
    }
}

/// A peer this test stands in for: a socket whose other end sends the
/// peer's `Hello` and records every message the device sends on it. A
/// connection made after a space is held never names the held space, and
/// one made after it is accepted does.
#[cfg(feature = "server-socket")]
mod stand_in {
    use super::{granted, open};
    use crate::peer::socket::{Cancel, ServerSocket, connect_socket};
    use crate::{Level, SpaceId, WelcomePolicy};
    use frasil_store::BoxFuture;
    use frasil_transport::codes::Service;
    use frasil_transport::peer::{Limits, PeerHello};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::mpsc;

    struct Recording {
        sent: Mutex<Vec<Vec<u8>>>,
        from_peer: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
        _to_device: mpsc::UnboundedSender<Vec<u8>>,
    }

    impl Recording {
        fn open() -> Arc<Self> {
            let (to_device, from_peer) = mpsc::unbounded_channel();
            let _ = to_device.send(PeerHello::encode(
                &[9; 32],
                &[Service::Relay, Service::Store, Service::Mailbox],
                &Limits::PROTOCOL,
            ));
            Arc::new(Self {
                sent: Mutex::new(Vec::new()),
                from_peer: tokio::sync::Mutex::new(from_peer),
                _to_device: to_device,
            })
        }

        fn carried(&self, bytes: &[u8]) -> bool {
            self.sent
                .lock()
                .unwrap()
                .iter()
                .any(|message| message.windows(bytes.len()).any(|at| at == bytes))
        }
    }

    impl ServerSocket for Recording {
        fn send<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<(), String>> {
            self.sent.lock().unwrap().push(message.to_vec());
            Box::pin(async { Ok(()) })
        }

        fn receive(&self) -> BoxFuture<'_, Result<Vec<u8>, String>> {
            Box::pin(async {
                self.from_peer
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or_else(|| "closed".to_owned())
            })
        }

        fn close(&self) {}

        fn request<'a>(
            &'a self,
            _method: &'a str,
            _url: &'a str,
            _authorization: &'a str,
            _body: Option<&'a [u8]>,
            _abort: &'a Cancel,
        ) -> BoxFuture<'a, Result<(u16, Vec<u8>), String>> {
            Box::pin(async { Err("no HTTP here".to_owned()) })
        }

        fn spawn(&self, task: BoxFuture<'static, ()>) {
            tokio::spawn(task);
        }

        fn sleep(&self, duration: Duration) -> BoxFuture<'static, ()> {
            Box::pin(tokio::time::sleep(duration))
        }
    }

    async fn carries(peer: &Recording, space: &[u8; 32]) -> bool {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !peer.carried(space) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .is_ok()
    }

    #[tokio::test]
    async fn a_held_space_is_shown_to_no_peer_until_accepted() {
        let granter = open(20, WelcomePolicy::FollowAll).await;
        let member = open(21, WelcomePolicy::HoldUnrequested).await;
        let (engine, theirs) = (granter.engine(), member.engine());
        let kept = theirs.create_space().await.unwrap();
        let (space, welcome, taken) = granted(engine, theirs, Level::Read).await;
        let _ = theirs.settle_received(&welcome, &taken, Ok(())).await;
        assert!(theirs.is_held(&space).await);
        assert!(!theirs.shown_to_peers(&space).await);
        let spaces = theirs.spaces_for_peers().await;
        assert!(!spaces.contains(&space));
        let peer = Recording::open();
        // Named all the same, as a careless caller might: the connection
        // shows it to no peer.
        let handle = connect_socket(
            theirs,
            "https://peer.example",
            peer.clone(),
            vec![kept, space],
        )
        .await
        .unwrap();
        assert!(carries(&peer, &kept.0).await, "the kept space presented");
        handle.attach(space);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!peer.carried(&space.0), "the held space shown to no peer");

        member.accept_welcome(SpaceId::of(space)).await.unwrap();
        assert!(theirs.shown_to_peers(&space).await);
        let after = Recording::open();
        let _again = connect_socket(
            theirs,
            "https://peer.example",
            after.clone(),
            theirs.spaces_for_peers().await,
        )
        .await
        .unwrap();
        assert!(carries(&after, &space.0).await, "presented once accepted");
        drop(handle);
        for device in [granter, member] {
            device.close().await.unwrap();
        }
    }
}
