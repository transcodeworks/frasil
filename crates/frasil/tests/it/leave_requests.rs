//! Leave requests through the engine (admission.md, 3.17 Leave requests),
//! with the events carried by hand: a member that does not administer
//! leaves by request and its administrator removes it; the request arrives
//! through a device mailbox; the leaver seals nothing more, after a
//! restart too; a request waits for its rank delay in memory only; a
//! device in the space only through its person leaves by a request for its
//! person; an administrator's request is acted on only by a device of a
//! rank at least its own; a request is checked again when it comes due;
//! and one whose signer's keys have not arrived waits for them, within
//! bounds. None of it needs an extension.
#![cfg(feature = "adapter-loro")]

use frasil::Error;
use frasil::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use std::sync::Arc;

/// The wall clock the devices start at: 2026-10-21.
const NOW: u64 = 1_792_540_800;

async fn device(key: u8, clock: &Arc<ManualClock>) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone());
    Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device")
        .0
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.ingest(space, from.events(&space).await).await.unwrap();
}

/// Grants `newcomer` `write` in `space`, an ordinary device member.
async fn admit(alice: &Engine, space: EventId, newcomer: &Engine) {
    alice
        .grant_device(
            space,
            newcomer.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    newcomer.follow(space).await;
    carry(alice, newcomer, space).await;
}

async fn member(engine: &Engine, space: EventId, of: &Engine) -> bool {
    engine
        .read(&space, |r| {
            r.roster()
                .state(&MemberRef::device(of.device_id()))
                .is_some()
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn a_member_leaves_by_request() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    let signed = bob.leave(space).await.unwrap().signed;
    // A device member with no person sends one request, for itself.
    assert_eq!(signed.len(), 1);
    let signed = &signed[0];
    // Once it has asked, it seals nothing more there.
    let note = alice.new_document().unwrap();
    let after = bob
        .edit_document(space, &note, |doc| {
            doc.get_text("body").insert(0, "after").unwrap();
        })
        .await;
    assert_eq!(after.unwrap_err(), Error::Class("Left"));
    // An administrator cannot leave by request.
    assert!(alice.leave(space).await.is_err());
    // Nothing is due before a request is taken.
    assert!(alice.act_on_leave_requests(space).await.unwrap().is_none());
    // Its administrator removes it after its rank delay, none here.
    alice.take_leave_request(space, signed).await.unwrap();
    assert!(alice.act_on_leave_requests(space).await.unwrap().is_some());
    assert!(!member(&alice, space, &bob).await);
    // A request for a member no longer in is refused.
    assert!(alice.take_leave_request(space, signed).await.is_err());
}

#[tokio::test]
async fn a_leave_request_arrives_through_a_device_mailbox() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let carol = device(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    let leaving = bob.leave(space).await.unwrap();
    // One item, for the one administering device's mailbox.
    assert_eq!(leaving.deposits.len(), 1);
    let (address, item) = &leaving.deposits[0];
    assert_eq!(
        *address,
        frasil_transport::mailbox::address(
            frasil_transport::mailbox::Kind::Device,
            &alice.device_id().0
        )
    );
    // Only its recipient opens it.
    assert!(carol.take_mailbox_item(item).await.is_err());
    alice.take_mailbox_item(item).await.unwrap();
    assert!(alice.act_on_leave_requests(space).await.unwrap().is_some());
    assert!(!member(&alice, space, &bob).await);
}

#[tokio::test]
async fn left_outlasts_a_restart() {
    use frasil::advanced::{DeviceBoundSlot, MemorySlot, MemoryStore};
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let store = Arc::new(MemoryStore::new());
    let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
    let platform = Platform::new(store, slot).with_clock(clock.clone());
    let registry = AdapterRegistry::with_builtins();
    let (bob, sealed) = Engine::create(platform.clone(), &[2; 32], registry.clone())
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    bob.leave(space).await.unwrap();
    bob.keep_reading().await.unwrap();
    drop(bob);
    // Opened again before its removal arrives, Bob still seals nothing.
    let bob = Engine::open(platform, &sealed, &[2; 32], registry)
        .await
        .unwrap();
    let note = alice.new_document().unwrap();
    let after = bob
        .edit_document(space, &note, |doc| {
            doc.get_text("body").insert(0, "after a restart").unwrap();
        })
        .await;
    assert_eq!(after.unwrap_err(), Error::Class("Left"));
}

/// An engine whose store outlasts it, and what opens it again.
async fn reopenable(key: u8, clock: &Arc<ManualClock>) -> (Engine, impl AsyncFn() -> Engine) {
    use frasil::advanced::{DeviceBoundSlot, MemorySlot, MemoryStore};
    let store = Arc::new(MemoryStore::new());
    let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
    let platform = Platform::new(store, slot).with_clock(clock.clone());
    let registry = AdapterRegistry::with_builtins();
    let (engine, sealed) = Engine::create(platform.clone(), &[key; 32], registry.clone())
        .await
        .unwrap();
    let open = async move || {
        Engine::open(platform.clone(), &sealed, &[key; 32], registry.clone())
            .await
            .unwrap()
    };
    (engine, open)
}

#[tokio::test]
async fn a_leave_request_waits_for_the_rank_delay_in_memory_only() {
    use frasil_space::HistoryMode;
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let (alice, open_alice) = reopenable(1, &clock).await;
    let (kim, open_kim) = reopenable(3, &clock).await;
    let bob = device(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_administrator(
            space,
            kim.public_keys().clone(),
            100,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    kim.follow(space).await;
    carry(&alice, &kim, space).await;
    admit(&alice, space, &bob).await;
    carry(&alice, &kim, space).await;
    let signed = bob.leave(space).await.unwrap().signed.remove(0);

    // The administering device ranked second waits one rotation step.
    let step = frasil_base::time::Timer::RotationStep
        .spec()
        .default
        .unwrap();
    let admins = [alice.device_id().0, kim.device_id().0];
    let trigger = frasil_admission::leave::leave_trigger(&signed);
    let rank = |device: &[u8; 32]| {
        frasil_space::leave::rank_delay(&space, &trigger, &admins, device, step).unwrap()
    };
    let kim_second = rank(&admins[1]).0 == 1;
    let (second, first) = if kim_second {
        (kim, alice)
    } else {
        (alice, kim)
    };
    assert_eq!(rank(&second.device_id().0), (1, step));
    assert_eq!(second.leave_requests_waiting(space).await, 0);
    second.take_leave_request(space, &signed).await.unwrap();
    assert_eq!(second.leave_requests_waiting(space).await, 1);
    // Taken again, it is one request still, and keeps its first sight.
    clock.advance(step - 1);
    second.take_leave_request(space, &signed).await.unwrap();
    assert_eq!(second.leave_requests_waiting(space).await, 1);
    assert_eq!(second.act_on_leave_requests(space).await.unwrap(), None);
    clock.advance(1);
    assert_eq!(second.leave_requests_waiting(space).await, 1);

    // Opened again, the device holds none: the request waited in memory.
    second.keep_reading().await.unwrap();
    drop(second);
    let second = if kim_second {
        open_kim().await
    } else {
        open_alice().await
    };
    assert_eq!(second.leave_requests_waiting(space).await, 0);
    assert_eq!(second.act_on_leave_requests(space).await.unwrap(), None);
    assert!(member(&second, space, &bob).await);
    // Taken again, its delay counts from this sight.
    second.take_leave_request(space, &signed).await.unwrap();
    assert_eq!(second.leave_requests_waiting(space).await, 1);
    clock.advance(step - 1);
    assert_eq!(second.act_on_leave_requests(space).await.unwrap(), None);
    clock.advance(1);
    assert!(second.act_on_leave_requests(space).await.unwrap().is_some());
    assert!(!member(&second, space, &bob).await);
    assert_eq!(second.leave_requests_waiting(space).await, 0);
    drop(first);
}

/// Grants `admin` `administer` at `rank` in `space`, and carries the space
/// to it.
async fn administrator(alice: &Engine, space: EventId, admin: &Engine, rank: u8) {
    alice
        .grant_administrator(
            space,
            admin.public_keys().clone(),
            rank,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    admin.follow(space).await;
    carry(alice, admin, space).await;
}

async fn level(engine: &Engine, space: EventId, of: &Engine) -> Option<Level> {
    engine
        .read(&space, |r| r.level_of(&of.device_id()))
        .await
        .unwrap()
}

async fn write(engine: &Engine, space: EventId, text: &str) -> frasil::Result<EventId> {
    let note = engine.new_document().unwrap();
    engine
        .edit_document(space, &note, |doc| {
            doc.get_text("body").insert(0, text).unwrap();
        })
        .await
}

/// A device in the space only through its person leaves by a request
/// naming its person, signed by the device, which the administering device
/// takes since the person's list holds the device. The person goes, with
/// every device on its list: its other device, which never asked, writes
/// until the removal reaches it, and then reads it as any removal.
#[tokio::test]
async fn a_device_in_the_space_only_through_its_person_leaves_and_its_person_is_removed() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let phone = device(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    let person = bob.make_person(&[7; 32]).await.unwrap().person;
    let (keys, proof) = phone.list_keys(&person, &bob.device_id());
    bob.add_device(keys, proof).await.unwrap();
    phone
        .adopt_person(person, bob.list_events(&person).await, &[7; 32])
        .await
        .unwrap();
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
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
    for device in [&bob, &phone] {
        device.follow(space).await;
        carry(&alice, device, space).await;
        assert_eq!(level(device, space, device).await, Some(Level::Write));
    }

    // Bob's device asks for its person, the only member it is in by.
    let leaving = bob.leave(space).await.unwrap();
    assert_eq!(leaving.signed.len(), 1);
    assert_eq!(leaving.deposits.len(), 1);
    assert_eq!(
        write(&bob, space, "after").await.unwrap_err(),
        Error::Class("Left")
    );
    // The phone never asked: it writes on until the removal reaches it.
    let before = write(&phone, space, "from the phone").await.unwrap();
    carry(&phone, &alice, space).await;

    alice
        .take_leave_request(space, &leaving.signed[0])
        .await
        .unwrap();
    let removal = alice.act_on_leave_requests(space).await.unwrap();
    assert!(removal.is_some());
    let out = alice
        .read(&space, |r| r.roster().is_in(&MemberRef::person(person)))
        .await
        .unwrap();
    assert!(!out, "the person is removed");
    assert_eq!(level(&alice, space, &bob).await, None);
    assert_eq!(level(&alice, space, &phone).await, None);
    // The phone's write before the removal stands.
    let stands = alice
        .read(&space, |r| {
            matches!(r.status(&before), Some(frasil_space::Status::Valid(_)))
        })
        .await
        .unwrap();
    assert!(stands);

    // Each of the person's devices reads an ordinary removal.
    for device in [&bob, &phone] {
        carry(&alice, device, space).await;
        assert_eq!(level(device, space, device).await, None);
    }
}

/// A request a device signs for its own device member and for its person
/// when the roster holds both: leaving through one would leave it in
/// through the other.
#[tokio::test]
async fn a_device_member_whose_person_is_a_member_too_asks_for_both() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    let person = bob.make_person(&[7; 32]).await.unwrap().person;
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    alice
        .grant_person(
            space,
            person,
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice.publish_list(space, &person).await.unwrap();
    admit(&alice, space, &bob).await;
    let leaving = bob.leave(space).await.unwrap();
    assert_eq!(leaving.signed.len(), 2);
    for signed in &leaving.signed {
        alice.take_leave_request(space, signed).await.unwrap();
    }
    assert!(alice.act_on_leave_requests(space).await.unwrap().is_some());
    assert_eq!(level(&alice, space, &bob).await, None);
    assert!(!member(&alice, space, &bob).await);
}

/// An administrator's leave request (here one raised to `administer` at
/// rank 100 after it signed) is refused, `HigherRank`, by a device of a
/// lower rank, and acted on by the two of a rank at least its own, the
/// first in rank first: only one removal results.
#[tokio::test]
async fn an_administrator_that_asks_is_removed_only_by_a_device_of_a_rank_at_least_its_own() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let kim = device(3, &clock).await;
    let lee = device(4, &clock).await;
    let space = alice.create_space().await.unwrap();
    administrator(&alice, space, &kim, 100).await;
    administrator(&alice, space, &lee, 50).await;
    admit(&alice, space, &bob).await;
    let signed = bob.leave(space).await.unwrap().signed.remove(0);
    alice
        .raise(space, MemberRef::device(bob.device_id()), 100)
        .await
        .unwrap();
    for admin in [&kim, &lee] {
        carry(&alice, admin, space).await;
        assert_eq!(level(admin, space, &bob).await, Some(Level::Administer));
    }

    // Lee, at 50, may not remove an administrator at 100.
    assert_eq!(
        lee.take_leave_request(space, &signed).await.unwrap_err(),
        Error::Class("HigherRank")
    );
    assert_eq!(lee.leave_requests_waiting(space).await, 0);
    // Alice, at the top rank, and Kim, at 100, are the candidates.
    let step = frasil_base::time::Timer::RotationStep
        .spec()
        .default
        .unwrap();
    let candidates = [alice.device_id().0, kim.device_id().0];
    let trigger = frasil_admission::leave::leave_trigger(&signed);
    let first_is_alice =
        frasil_space::leave::rank_delay(&space, &trigger, &candidates, &alice.device_id().0, step)
            .unwrap()
            .0
            == 0;
    let (first, second) = if first_is_alice {
        (&alice, &kim)
    } else {
        (&kim, &alice)
    };
    for admin in [first, second] {
        admin.take_leave_request(space, &signed).await.unwrap();
        assert_eq!(admin.leave_requests_waiting(space).await, 1);
    }
    assert_eq!(second.act_on_leave_requests(space).await.unwrap(), None);
    let removal = first.act_on_leave_requests(space).await.unwrap().unwrap();
    let stands = first
        .read(&space, |r| {
            matches!(r.status(&removal), Some(frasil_space::Status::Valid(_)))
                && r.roster()
                    .state(&MemberRef::device(bob.device_id()))
                    .is_none()
        })
        .await
        .unwrap();
    assert!(stands, "the removal stands and Bob is out");
    // The second hears of it before its delay passes, and signs nothing.
    carry(first, second, space).await;
    clock.advance(step);
    assert_eq!(second.act_on_leave_requests(space).await.unwrap(), None);
    assert_eq!(second.leave_requests_waiting(space).await, 0);
    carry(first, &lee, space).await;
    assert!(!member(&lee, space, &bob).await);
}

/// A member raised to `administer` while its request waits is decided by
/// the rank rule when the request comes due: the device of a lower rank,
/// which took the request while the member was a writer, drops it, and
/// one of a rank at least the member's removes it.
#[tokio::test]
async fn a_member_raised_to_administer_while_its_request_waits_is_removed_by_the_rank_rule() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let kim = device(3, &clock).await;
    let lee = device(4, &clock).await;
    let space = alice.create_space().await.unwrap();
    administrator(&alice, space, &kim, 100).await;
    administrator(&alice, space, &lee, 50).await;
    admit(&alice, space, &bob).await;
    carry(&alice, &kim, space).await;
    carry(&alice, &lee, space).await;
    let signed = bob.leave(space).await.unwrap().signed.remove(0);
    // Both take it while Bob writes: each is a candidate.
    for admin in [&kim, &lee] {
        admin.take_leave_request(space, &signed).await.unwrap();
        assert_eq!(admin.leave_requests_waiting(space).await, 1);
    }
    alice
        .raise(space, MemberRef::device(bob.device_id()), 100)
        .await
        .unwrap();
    carry(&alice, &kim, space).await;
    carry(&alice, &lee, space).await;
    // Every delay has passed. Lee, at 50, no longer may remove Bob.
    let step = frasil_base::time::Timer::RotationStep
        .spec()
        .default
        .unwrap();
    clock.advance(4 * step);
    assert_eq!(lee.leave_requests_waiting(space).await, 0);
    assert_eq!(lee.act_on_leave_requests(space).await.unwrap(), None);
    assert!(member(&lee, space, &bob).await);
    // Kim, at 100, may: Bob's removal stands alone in its event.
    let removal = kim.act_on_leave_requests(space).await.unwrap().unwrap();
    let stands = kim
        .read(&space, |r| {
            matches!(r.status(&removal), Some(frasil_space::Status::Valid(_)))
        })
        .await
        .unwrap();
    assert!(stands);
    assert!(!member(&kim, space, &bob).await);
    carry(&kim, &alice, space).await;
    assert!(!member(&alice, space, &bob).await);
}

/// A request that waited while its member was removed and granted again
/// names grants no longer in force when it comes due: it is stale, and
/// removes no one (admission.md, 3.17 Leave requests, "When it signs").
#[tokio::test]
async fn a_request_that_waited_while_its_member_was_removed_and_granted_again_removes_no_one() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    let signed = bob.leave(space).await.unwrap().signed.remove(0);
    alice.take_leave_request(space, &signed).await.unwrap();
    assert_eq!(alice.leave_requests_waiting(space).await, 1);
    // Before it comes due, Alice removes Bob by hand and grants him again.
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    admit(&alice, space, &bob).await;
    assert!(member(&alice, space, &bob).await);
    assert_eq!(alice.leave_requests_waiting(space).await, 0);
    assert_eq!(alice.act_on_leave_requests(space).await.unwrap(), None);
    assert!(
        member(&alice, space, &bob).await,
        "the re-granted Bob stays"
    );
    // Bob's new grant is none his request named: he writes again.
    carry(&alice, &bob, space).await;
    write(&bob, space, "back").await.unwrap();
}

/// Bob asks to leave, Alice raises him to `administer` at 100 and removes
/// herself: Bob, the only administering device left, is not `Left` while
/// he administers (admission.md, 3.17 Leave requests). Returns Alice, Bob,
/// the space and Bob's request.
async fn raised_while_waiting(clock: &Arc<ManualClock>) -> (Engine, Engine, EventId, Vec<u8>) {
    let alice = device(1, clock).await;
    let bob = device(2, clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &bob).await;
    let signed = bob.leave(space).await.unwrap().signed.remove(0);
    assert_eq!(
        write(&bob, space, "asked").await.unwrap_err(),
        Error::Class("Left")
    );
    alice
        .raise(space, MemberRef::device(bob.device_id()), 100)
        .await
        .unwrap();
    alice
        .remove(space, MemberRef::device(alice.device_id()))
        .await
        .unwrap();
    carry(&alice, &bob, space).await;
    assert!(!member(&bob, space, &alice).await);
    assert_eq!(level(&bob, space, &bob).await, Some(Level::Administer));
    (alice, bob, space, signed)
}

/// A device raised to `administer` while its request waits administers:
/// it grants, writes and lowers itself, and once below `administer` it is
/// `Left` again, and a candidate acts on its request.
#[tokio::test]
async fn a_device_raised_while_its_request_waits_administers_and_lowers_itself() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let (_alice, bob, space, signed) = raised_while_waiting(&clock).await;
    let dave = device(4, &clock).await;
    administrator(&bob, space, &dave, 100).await;
    write(&bob, space, "still administering").await.unwrap();
    bob.set_level(space, MemberRef::device(bob.device_id()), Level::Write)
        .await
        .unwrap();
    assert_eq!(level(&bob, space, &bob).await, Some(Level::Write));
    assert_eq!(
        write(&bob, space, "lowered").await.unwrap_err(),
        Error::Class("Left")
    );
    // The lowering changed no grant: Dave, a candidate, acts on the request.
    carry(&bob, &dave, space).await;
    dave.take_leave_request(space, &signed).await.unwrap();
    assert!(dave.act_on_leave_requests(space).await.unwrap().is_some());
    assert!(!member(&dave, space, &bob).await);
}

/// A device raised to `administer` while its request waits leaves as an
/// administrator does, by removing itself, once it has granted another.
#[tokio::test]
async fn a_device_raised_while_its_request_waits_leaves_as_an_administrator() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let (_alice, bob, space, _signed) = raised_while_waiting(&clock).await;
    let dave = device(4, &clock).await;
    administrator(&bob, space, &dave, 100).await;
    bob.remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(&bob, &dave, space).await;
    assert!(!member(&dave, space, &bob).await);
    assert_eq!(level(&dave, space, &dave).await, Some(Level::Administer));
}

/// A device in the space through neither its device member nor its person,
/// here through a granted space, sends no request: `leave` fails with
/// `NotAllowed`, records nothing, and the device still writes.
#[tokio::test]
async fn a_device_in_only_through_a_granted_space_sends_no_request() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let carol = device(3, &clock).await;
    let team = alice.create_space().await.unwrap();
    admit(&alice, team, &carol).await;
    let project = alice.create_space().await.unwrap();
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    carol.follow(project).await;
    carry(&alice, &carol, project).await;
    assert_eq!(level(&carol, project, &carol).await, Some(Level::Write));
    let Err(Error::NotAllowed(message)) = carol.leave(project).await else {
        panic!("a device in only through a granted space sends no request");
    };
    assert!(message.contains("ask an administrator"), "{message}");
    assert!(message.contains("forget the space"), "{message}");
    write(&carol, project, "still here").await.unwrap();
}

/// A device that does not administer takes a leave request and keeps
/// nothing, with no error, even one for an administrator of a higher rank.
#[tokio::test]
async fn a_device_that_does_not_administer_keeps_no_request() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let carol = device(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    admit(&alice, space, &carol).await;
    admit(&alice, space, &bob).await;
    let signed = bob.leave(space).await.unwrap().signed.remove(0);
    alice
        .raise(space, MemberRef::device(bob.device_id()), 100)
        .await
        .unwrap();
    carry(&alice, &carol, space).await;
    carol.take_leave_request(space, &signed).await.unwrap();
    assert_eq!(carol.leave_requests_waiting(space).await, 0);
    assert_eq!(carol.act_on_leave_requests(space).await.unwrap(), None);
    assert!(member(&carol, space, &bob).await);
}

/// A person with Bob's device and a phone on its list, granted `write` by
/// Alice, with each device following the space.
async fn person_in_space(alice: &Engine, bob: &Engine, phone: &Engine, space: EventId) -> [u8; 32] {
    let person = bob.make_person(&[7; 32]).await.unwrap().person;
    let (keys, proof) = phone.list_keys(&person, &bob.device_id());
    bob.add_device(keys, proof).await.unwrap();
    phone
        .adopt_person(person, bob.list_events(&person).await, &[7; 32])
        .await
        .unwrap();
    if alice.device_id() != bob.device_id() {
        alice
            .receive_list(bob.list_events(&person).await)
            .await
            .unwrap();
    }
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
    for device in [bob, phone] {
        if device.device_id() != alice.device_id() {
            device.follow(space).await;
            carry(alice, device, space).await;
        }
    }
    person
}

/// A waiting request whose signing device is revoked from the person's list
/// before it comes due is `NotTheMember` when checked again, and removes no
/// one (admission.md, 3.17 Leave requests, "When it signs"); a request it
/// signs after its revocation is refused at once.
#[tokio::test]
async fn a_waiting_request_whose_signer_is_revoked_removes_no_one() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let bob = device(2, &clock).await;
    let phone = device(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    let person = person_in_space(&alice, &bob, &phone, space).await;
    let signed = phone.leave(space).await.unwrap().signed.remove(0);
    alice.take_leave_request(space, &signed).await.unwrap();
    assert_eq!(alice.leave_requests_waiting(space).await, 1);
    bob.revoke_device(phone.device_id()).await.unwrap();
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    assert_eq!(alice.leave_requests_waiting(space).await, 0);
    assert_eq!(alice.act_on_leave_requests(space).await.unwrap(), None);
    let still = alice
        .read(&space, |r| r.roster().is_in(&MemberRef::person(person)))
        .await
        .unwrap();
    assert!(still, "the person stays");
    assert_eq!(
        alice.take_leave_request(space, &signed).await.unwrap_err(),
        Error::Class("NotTheMember")
    );
}

/// A request for the deciding device's own person: Alice administers as a
/// device member and her person, with her phone on its list, is granted
/// `write`. The phone asks for the person; Alice is a candidate, since the
/// member is the person and not her device member, and removes the person.
/// Alice stays in through her device member, at `administer`; the phone,
/// in through the person alone, is out.
#[tokio::test]
async fn a_request_for_the_deciding_device_s_own_person_removes_the_person() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let alice = device(1, &clock).await;
    let phone = device(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    let person = person_in_space(&alice, &alice, &phone, space).await;
    assert_eq!(level(&phone, space, &phone).await, Some(Level::Write));
    let signed = phone.leave(space).await.unwrap().signed;
    assert_eq!(signed.len(), 1, "the phone is in through its person alone");
    alice.take_leave_request(space, &signed[0]).await.unwrap();
    assert_eq!(alice.leave_requests_waiting(space).await, 1);
    assert!(alice.act_on_leave_requests(space).await.unwrap().is_some());
    let out = alice
        .read(&space, |r| !r.roster().is_in(&MemberRef::person(person)))
        .await
        .unwrap();
    assert!(out, "the person is removed");
    assert_eq!(level(&alice, space, &alice).await, Some(Level::Administer));
    assert_eq!(level(&alice, space, &phone).await, None);
    write(&alice, space, "still administering").await.unwrap();
}

/// How long an administering device keeps a request it cannot verify yet:
/// `welcome_check_limit` (overview.md, "Every timer").
const PENDING_LIFETIME: u64 = 600;

/// Alice, Carol and Bob in a space where Carol, an administrator Alice
/// granted, granted Bob `write`, and Bob's leave request, which Alice takes
/// before Carol's grant of Bob reaches her: she does not hold Bob's keys,
/// and the request waits for them (admission.md, 3.17 Leave requests,
/// step 2).
async fn pending_for_its_grant(
    clock: &Arc<ManualClock>,
) -> (Engine, Engine, Engine, EventId, Vec<u8>) {
    let alice = device(1, clock).await;
    let bob = device(2, clock).await;
    let carol = device(3, clock).await;
    let space = alice.create_space().await.unwrap();
    administrator(&alice, space, &carol, 100).await;
    admit(&carol, space, &bob).await;
    let signed = bob.leave(space).await.unwrap().signed.remove(0);
    (alice, bob, carol, space, signed)
}

/// Requests for `space` that read, each naming a device no one holds the
/// keys of, so that an administering device can verify none of them.
fn unverifiable(space: EventId, count: u8) -> Vec<Vec<u8>> {
    use frasil_admission::leave::LeaveRequest;
    use frasil_crypto::device::DeviceId;
    let signer = frasil_crypto::schemes::Signer::from_seeds(&[90; 32], &[91; 32], None);
    (0..count)
        .map(|i| {
            let device = DeviceId([i; 32]);
            LeaveRequest {
                space: space.0,
                member: MemberRef::device(device),
                grants: vec![EventId([i; 32])],
                request: [i; 16],
                device,
            }
            .sign(&signer)
        })
        .collect()
}

/// Once Carol's grant of Bob reaches Alice, the request Alice could not
/// verify is taken again and acted on, after Alice's rank delay.
async fn acted_on_once_the_grant_arrives(
    alice: &Engine,
    bob: &Engine,
    carol: &Engine,
    space: EventId,
    clock: &Arc<ManualClock>,
) {
    let step = frasil_base::time::Timer::RotationStep
        .spec()
        .default
        .unwrap();
    carry(carol, alice, space).await;
    alice.act_on_leave_requests(space).await.unwrap();
    clock.advance(step);
    alice.act_on_leave_requests(space).await.unwrap();
    assert!(!member(alice, space, bob).await);
}

/// A request that arrives before its signer's grant waits for it, and is
/// acted on once the grant arrives.
#[tokio::test]
async fn a_request_that_arrives_before_its_signer_s_grant_is_acted_on_once_the_grant_arrives() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let (alice, bob, carol, space, signed) = pending_for_its_grant(&clock).await;
    let taken = alice.take_leave_request(space, &signed).await;
    assert_eq!(taken.unwrap_err(), Error::Class("NoHybridKey"));
    assert_eq!(alice.leave_requests_waiting(space).await, 0);
    // Taken again at each upkeep while the keys are missing.
    assert_eq!(alice.act_on_leave_requests(space).await.unwrap(), None);
    acted_on_once_the_grant_arrives(&alice, &bob, &carol, space, &clock).await;
}

/// A flood of requests no one can verify, such as anyone who holds the
/// device's public keys may seal to its mailbox, does not keep out a
/// genuine request that arrives after it and waits for its signer's grant.
#[tokio::test]
async fn a_flood_of_unverifiable_requests_does_not_keep_out_a_request_whose_signer_s_keys_arrive_later()
 {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let (alice, bob, carol, space, signed) = pending_for_its_grant(&clock).await;
    for request in unverifiable(space, 64) {
        let taken = alice.take_leave_request(space, &request).await;
        assert_eq!(taken.unwrap_err(), Error::Class("NoHybridKey"));
    }
    let taken = alice.take_leave_request(space, &signed).await;
    assert_eq!(taken.unwrap_err(), Error::Class("NoHybridKey"));
    acted_on_once_the_grant_arrives(&alice, &bob, &carol, space, &clock).await;
}

/// A flood of requests no one can verify in one space does not push out a
/// request waiting for its signer's grant in another.
#[tokio::test]
async fn a_flood_in_one_space_does_not_push_out_a_request_waiting_in_another() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let (alice, bob, carol, space, signed) = pending_for_its_grant(&clock).await;
    let other = alice.create_space().await.unwrap();
    let taken = alice.take_leave_request(space, &signed).await;
    assert_eq!(taken.unwrap_err(), Error::Class("NoHybridKey"));
    for request in unverifiable(other, 64) {
        let taken = alice.take_leave_request(other, &request).await;
        assert_eq!(taken.unwrap_err(), Error::Class("NoHybridKey"));
    }
    acted_on_once_the_grant_arrives(&alice, &bob, &carol, space, &clock).await;
}

/// A request that waited for its signer's keys for `welcome_check_limit`
/// from its first sight is dropped, however often it was taken again: the
/// grant that arrives after it removes no one.
#[tokio::test]
async fn a_request_waiting_for_its_signer_s_keys_is_dropped_after_its_bound() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let (alice, bob, carol, space, signed) = pending_for_its_grant(&clock).await;
    let taken = alice.take_leave_request(space, &signed).await;
    assert_eq!(taken.unwrap_err(), Error::Class("NoHybridKey"));
    clock.advance(PENDING_LIFETIME - 1);
    assert_eq!(alice.act_on_leave_requests(space).await.unwrap(), None);
    clock.advance(1);
    carry(&carol, &alice, space).await;
    for _ in 0..3 {
        assert_eq!(alice.act_on_leave_requests(space).await.unwrap(), None);
        clock.advance(PENDING_LIFETIME);
    }
    assert_eq!(alice.leave_requests_waiting(space).await, 0);
    assert!(member(&alice, space, &bob).await);
    // Taken again, from its mailbox item, it is acted on.
    alice.take_leave_request(space, &signed).await.unwrap();
    alice.act_on_leave_requests(space).await.unwrap();
    clock.advance(PENDING_LIFETIME);
    alice.act_on_leave_requests(space).await.unwrap();
    assert!(!member(&alice, space, &bob).await);
}
