//! Leave requests through the engine (admission.md, 3.17 Leave requests),
//! with the events carried by hand: a member that does not administer
//! leaves by request and its administrator removes it; the request arrives
//! through a device mailbox; the leaver seals nothing more, after a
//! restart too; a request waits for its rank delay in memory only; and a
//! device in the space only through its person sends none. None of it
//! needs an extension.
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
    alice.take_leave_request(space, &signed).await.unwrap();
    assert!(alice.act_on_leave_requests(space).await.unwrap().is_some());
    assert!(!member(&alice, space, &bob).await);
    // A request whose grants are no longer in force is stale.
    assert!(alice.take_leave_request(space, &signed).await.is_err());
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
    let signed = bob.leave(space).await.unwrap().signed;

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

/// A leave request names the leaver's own device member, so a device in the
/// space only through its person sends none, and is told what to do.
#[tokio::test]
async fn a_device_in_the_space_only_through_its_person_sends_no_leave_request() {
    use frasil_space::HistoryMode;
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
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice.publish_list(space, &person).await.unwrap();
    bob.follow(space).await;
    carry(&alice, &bob, space).await;
    let level = bob
        .read(&space, |r| r.level_of(&bob.device_id()))
        .await
        .unwrap();
    assert_eq!(level, Some(Level::Write), "Bob is in through his person");
    let Err(Error::NotAllowed(message)) = bob.leave(space).await else {
        panic!("a device in the space only through its person sends no request");
    };
    assert!(message.contains("ask an administrator"), "{message}");
    assert!(message.contains("forget the space"), "{message}");
    // Nothing was recorded: Bob still writes.
    let note = alice.new_document().unwrap();
    bob.edit_document(space, &note, |doc| {
        doc.get_text("body").insert(0, "still here").unwrap();
    })
    .await
    .unwrap();
}
