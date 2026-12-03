//! Leave requests end to end, through a peer on loopback (admission.md,
//! 3.17 Leave requests), in a build with no extension: a member that does
//! not administer leaves by request and its administrator removes it; a
//! device in the space only through its person leaves by a request for its
//! person, which removes the person's other device too; and an
//! administering device that restarts during its rank delay still acts on
//! the request, which it collects again from its device mailbox at the
//! peer.

use frasil::advanced::ManualClock;
use frasil::{Device, Error, Level, Options, Space, Storage};
use frasil_conformance::spawn_loopback;
use frasil_events::EventId;
use frasil_transport::peer::mailbox_path;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

/// Waits until `check` holds, polling.
async fn until<F, Fut>(mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    within(async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
}

fn options() -> Options {
    Options::new().loopback().never_restored()
}

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], options())
        .await
        .expect("a device")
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
            "frasil-leave-{name}-{}-{unique}",
            std::process::id()
        )))
    }

    async fn open(&self, key: u8) -> Device {
        self.open_with(key, options()).await
    }

    async fn open_with(&self, key: u8, options: Options) -> Device {
        Device::open_with(Storage::directory(&self.0), &[key; 32], options)
            .await
            .expect("a device")
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn event(space: &Space) -> EventId {
    EventId(*space.id().as_bytes())
}

/// Admits `newcomer` to `space` at `write` by an invitation, and returns
/// its view of the space.
async fn admit(space: &Space, newcomer: &Device) -> Space {
    let invitation = space
        .invite(Level::Write, "Alice's laptop", |_, _| async { true })
        .await
        .unwrap();
    let joined = within(newcomer.join(invitation.text(), "Newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();
    joined
}

async fn is_member(space: &Space, device: &Device) -> bool {
    space
        .members()
        .await
        .unwrap()
        .iter()
        .any(|member| member.id == device.id())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_leaves_by_request_through_the_peer() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let bob = device(2).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let bobs = admit(&space, &bob).await;
    bob.connect(&peer.origin).await.unwrap();
    until(|| async { bobs.members().await.unwrap().len() == 2 }).await;

    // Bob does not administer: it sends its request to Alice's device
    // mailbox at the peer, and from then on writes nothing there.
    within(bobs.leave()).await.unwrap();
    let note = bobs.create_document().unwrap();
    assert_eq!(
        note.edit(|doc| doc.get_text("body").insert(0, "after"))
            .await
            .unwrap_err(),
        Error::Class("Left")
    );
    // Alice collects it and, after her rank delay, none for the only
    // administering device, removes Bob; Bob hears of it.
    until(|| async { !is_member(&space, &bob).await }).await;
    until(|| async { bobs.level().await.is_none() }).await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// A device in the space only through its person leaves by a request
/// naming its person, signed by the device. The administering device holds
/// the person's list, takes the request and removes the person: the
/// person's other device, which never asked, is not `Left` and writes after
/// the request, and reads the removal as any removal of its person.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_in_the_space_through_its_person_leaves_by_request_through_the_peer() {
    let peer = spawn_loopback().await.unwrap();
    let origin = peer.origin.clone();
    let alice = device(1).await;
    alice.connect(&origin).await.unwrap();
    let bob = device(2).await;
    let person = bob.make_person(&[2; 32]).await.unwrap();
    bob.connect(&origin).await.unwrap();
    let phone = device(3).await;
    phone.connect(&origin).await.unwrap();
    let joining = within(phone.join_person_via_peer(
        &origin,
        person,
        "Bob's phone",
        &[3; 32],
        |_, _| async { true },
    ))
    .await
    .unwrap();
    within(bob.admit_device(joining.text(), "Bob's laptop", |_, _| async { true }))
        .await
        .unwrap();
    within(joining.joined()).await.unwrap();

    // Alice holds Bob's list and grants his person `write`.
    alice
        .engine()
        .receive_list(bob.engine().list_events(person.as_bytes()).await)
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    space.grant_person(person, Level::Write).await.unwrap();
    within(space.wait_durable(Duration::from_secs(60)))
        .await
        .unwrap();
    let held = async |device: &Device| {
        within(async {
            loop {
                if let Ok(held) = device.space(space.id()).await
                    && held.level().await == Some(Level::Write)
                {
                    return held;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
    };
    let bobs = held(&bob).await;
    let phones = held(&phone).await;

    // Bob's laptop asks for his person, and writes nothing more there.
    within(bobs.leave()).await.unwrap();
    let note = bobs.create_document().unwrap();
    assert_eq!(
        note.edit(|doc| doc.get_text("body").insert(0, "after"))
            .await
            .unwrap_err(),
        Error::Class("Left")
    );
    // The phone never asked: it still writes.
    phones
        .create_document()
        .unwrap()
        .edit(|doc| doc.get_text("body").insert(0, "from the phone"))
        .await
        .unwrap();
    // Alice collects the request and removes the person; each of Bob's
    // devices hears of it.
    until(|| async { bobs.level().await.is_none() }).await;
    until(|| async { phones.level().await.is_none() }).await;
    until(|| async { !is_member(&space, &phone).await && !is_member(&space, &bob).await }).await;

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    phone.close().await.unwrap();
    peer.shutdown().await;
}

/// The request waits in an administering device's memory only, for its
/// rank delay; the device mailbox at the peer keeps the item after a
/// collection, and a device collects again from the start once it opens
/// again, so a restart during the rank delay loses nothing: the delay
/// starts again from the request's new first sight. The administering
/// device's clock moves only when the test moves it, so no delay passes
/// unless the test says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_that_restarts_during_its_rank_delay_still_removes_the_member() {
    let peer = spawn_loopback().await.unwrap();
    let alice_store = Directory::new("alice");
    let kim_store = Directory::new("kim");
    let alice = alice_store.open(1).await;
    let bob = device(2).await;
    let kim = kim_store.open(3).await;
    let space = alice.create_space().await.unwrap();
    let (sid, id) = (space.id(), event(&space));
    alice.connect(&peer.origin).await.unwrap();
    let bobs = admit(&space, &bob).await;
    bob.connect(&peer.origin).await.unwrap();
    let kims = admit(&space, &kim).await;
    kim.connect(&peer.origin).await.unwrap();
    space.raise(kim.id(), 255).await.unwrap();
    until(|| async { kims.level().await == Some(Level::Administer) }).await;
    until(|| async { bobs.members().await.unwrap().len() == 3 }).await;
    until(|| async { space.is_durable().await && kims.is_durable().await }).await;
    let admins = [alice.engine().device_id().0, kim.engine().device_id().0];
    alice.close().await.unwrap();
    kim.close().await.unwrap();
    drop((space, kims));

    // Bob signs its request, and each item goes to its administering
    // device's mailbox at the peer while both are closed.
    let leaving = bob.engine().leave(id).await.unwrap();
    assert_eq!(leaving.deposits.len(), 2);
    for (address, item) in &leaving.deposits {
        let status = frasil_conformance::http_client()
            .post(format!("{}{}", peer.origin, mailbox_path(3, address)))
            .body(item.clone())
            .send()
            .await
            .unwrap()
            .status();
        assert!(status.is_success(), "{status}");
    }
    // The administering device ranked second waits one rotation step; the
    // one ranked first, which would act at once, stays closed.
    let trigger = frasil_admission::leave::leave_trigger(&leaving.signed[0]);
    let rank = |device: &[u8; 32]| {
        frasil_space::leave::rank_delay(&id, &trigger, &admins, device, 1)
            .unwrap()
            .0
    };
    let (store, key) = if rank(&admins[0]) == 1 {
        (&alice_store, 1)
    } else {
        assert_eq!(rank(&admins[1]), 1);
        (&kim_store, 3)
    };
    drop((alice, kim));
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let late_device =
        async |clock: &Arc<ManualClock>| store.open_with(key, options().clock(clock.clone())).await;

    // It collects the request, and closes inside its rank delay, which
    // has not begun to pass.
    let clock = Arc::new(ManualClock::new(1_000, Some(wall)));
    let late = late_device(&clock).await;
    let lates = late.space(sid).await.unwrap();
    late.connect(&peer.origin).await.unwrap();
    until(|| async {
        late.mailbox_upkeep().await;
        late.engine().leave_requests_waiting(id).await == 1
    })
    .await;
    assert_eq!(late.engine().act_on_leave_requests(id).await.unwrap(), None);
    assert!(is_member(&lates, &bob).await);
    late.close().await.unwrap();
    drop((lates, late));

    // Opened again, it holds no request and Bob is still in, at rest.
    let clock = Arc::new(ManualClock::new(1_000, Some(wall)));
    let late = late_device(&clock).await;
    let lates = late.space(sid).await.unwrap();
    assert!(
        is_member(&lates, &bob).await,
        "the device removed Bob before it closed, so its restart proves nothing"
    );
    assert_eq!(late.engine().leave_requests_waiting(id).await, 0);
    // It collects the request once more, and removes Bob once its rank
    // delay has passed from that sight.
    late.connect(&peer.origin).await.unwrap();
    until(|| async {
        late.mailbox_upkeep().await;
        late.engine().leave_requests_waiting(id).await == 1
    })
    .await;
    assert_eq!(late.engine().act_on_leave_requests(id).await.unwrap(), None);
    assert!(is_member(&lates, &bob).await);
    clock.advance(
        frasil_base::time::Timer::RotationStep
            .spec()
            .maximum
            .unwrap(),
    );
    until(|| async { !is_member(&lates, &bob).await }).await;
    until(|| async { bobs.level().await.is_none() }).await;
    assert_eq!(late.engine().leave_requests_waiting(id).await, 0);

    late.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}
