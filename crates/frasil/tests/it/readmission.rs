//! A device admitted again by a compared code (admission.md, 3.2 The
//! approver, "A device in the roster already"): the host signed a grant of
//! a newcomer that then took nothing, because its connection dropped before
//! the welcome. The same device pairs again on the same terms, and the host
//! removes it and grants it once more, so that it ends where a first
//! admission that worked would have left it. A newcomer whose person
//! answered no once the grant was signed is removed by the host as it
//! reads the Cancel ("A Cancel after the Result"), and pairs again as a
//! first admission would. A
//! device that has acted in the space, an offer other than the earlier
//! grant, and the host's own keys are refused, and nothing changes.
//! Everything runs over loopback, with no peer, and every wait has a
//! deadline.
#![cfg(all(feature = "iroh", feature = "adapter-loro"))]

use frasil::advanced::node::Node;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil::{Device, Error, Level, MemberId, Options, Space, SpaceId, Storage};
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::{Change, HistoryMode, MemberRef, Via};
use frasil_transport::ticket::TicketKind;
use std::collections::BTreeSet;
use std::future::Future;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

async fn until<F, Fut>(mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    within(async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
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

fn ev(space: SpaceId) -> EventId {
    EventId(*space.as_bytes())
}

fn device_of(member: MemberId) -> DeviceId {
    DeviceId(*member.as_bytes())
}

/// The grants in force of `member` in `space`, in `host`'s roster; `None`
/// when the roster does not grant it directly.
async fn grants(host: &Device, space: SpaceId, member: MemberId) -> Option<BTreeSet<EventId>> {
    host.engine()
        .read(&ev(space), |replica| {
            replica
                .roster()
                .state(&MemberRef::device(device_of(member)))
                .map(|state| state.grants.clone())
        })
        .await
        .unwrap()
}

/// The session of `member`'s grant in `space`, in `host`'s roster.
#[cfg(feature = "ext-guests")]
async fn session(host: &Device, space: SpaceId, member: MemberId) -> Option<[u8; 16]> {
    host.engine()
        .read(&ev(space), |replica| {
            replica
                .roster()
                .state(&MemberRef::device(device_of(member)))
                .and_then(|state| state.session)
        })
        .await
        .unwrap()
}

/// The roster of `space` in `host`'s view.
async fn roster(host: &Device, space: SpaceId) -> frasil_space::Roster {
    host.engine()
        .read(&ev(space), |replica| replica.roster().clone())
        .await
        .unwrap()
}

/// The host's side of one exchange: the host's person confirms the code.
type Hosting = frasil::Invitation;

/// `newcomer` pairs with `hosting`, and both persons confirm the code.
async fn pairs(newcomer: &Device, hosting: Hosting) -> (Result<Space, Error>, Result<(), Error>) {
    let text = hosting.text().to_owned();
    within(async {
        tokio::join!(
            newcomer.join(&text, "newcomer", |_, _| async { true }),
            hosting.admitted()
        )
    })
    .await
}

/// `newcomer` pairs with `hosting`, the host's person confirms, and the
/// newcomer's person answers no once the host has signed the grant: the
/// newcomer holds nothing, and the host, which reads its Cancel after the
/// Result, removes the grant (admission.md, 3.2 The approver, "A Cancel
/// after the Result"). Returns the grants the host had signed.
async fn answers_no(
    host: &Device,
    space: SpaceId,
    newcomer: &Device,
    hosting: Hosting,
) -> BTreeSet<EventId> {
    let text = hosting.text().to_owned();
    let watching = host.clone();
    let id = newcomer.id();
    let signed = std::sync::Arc::new(std::sync::Mutex::new(BTreeSet::new()));
    let seen = signed.clone();
    let refused = within(newcomer.join(&text, "newcomer", move |_, _| async move {
        until(|| async {
            let granted = grants(&watching, space, id).await;
            let some = granted.is_some();
            *seen.lock().unwrap() = granted.unwrap_or_default();
            some
        })
        .await;
        false
    }))
    .await;
    assert_eq!(refused.unwrap_err(), Error::Class("Mismatch"));
    assert_eq!(
        within(hosting.admitted()).await,
        Err(Error::Class("Mismatch"))
    );
    assert!(newcomer.space(space).await.is_err(), "it holds nothing");
    assert_eq!(grants(host, space, id).await, None, "the grant is removed");
    signed.lock().unwrap().clone()
}

/// `newcomer` pairs with `hosting`, both persons confirm, and its
/// connection drops once the host has signed the grant, before it took the
/// welcome.
async fn drops(host: &Device, space: SpaceId, newcomer: &Device, hosting: Hosting) {
    let text = hosting.text().to_owned();
    tokio::select! {
        joined = newcomer.join(&text, "newcomer", |_, _| std::future::pending()) => {
            panic!("the newcomer never confirms: {joined:?}")
        }
        () = until(|| async { grants(host, space, newcomer.id()).await.is_some() }) => {}
    }
    let _ = within(hosting.admitted()).await;
    assert!(newcomer.space(space).await.is_err(), "it holds nothing");
}

/// The admitted newcomer reads what the host writes after.
async fn reads_after(host: &Space, newcomer: &Space, text: &str) {
    let note = host.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, text))
        .await
        .unwrap();
    let theirs = newcomer
        .document_when_available(note.id(), DEADLINE)
        .await
        .unwrap();
    until(|| async { theirs.text("body").await.unwrap() == text }).await;
}

/// Writes a note in `space` from the newcomer's side, and waits until the
/// host holds it: the newcomer has acted in the space since its grant.
async fn acts(host: &Device, newcomer: &Space, text: &str) {
    let note = newcomer.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, text))
        .await
        .unwrap();
    let theirs = host
        .space(newcomer.id())
        .await
        .unwrap()
        .document_when_available(note.id(), DEADLINE)
        .await
        .unwrap();
    until(|| async { theirs.text("body").await.unwrap() == text }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_answered_no_is_admitted_when_it_pairs_again() {
    let alice = memory(1).await;
    let bob = memory(2).await;
    let space = alice.create_space().await.unwrap();
    let hosting = space
        .invite(Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    let first = answers_no(&alice, space.id(), &bob, hosting).await;

    let hosting = space
        .invite(Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    let (joined, admitted) = pairs(&bob, hosting).await;
    let bobs = joined.unwrap();
    admitted.unwrap();
    assert_eq!(bobs.level().await, Some(Level::Write));
    let now = grants(&alice, space.id(), bob.id()).await.unwrap();
    assert_eq!(now.len(), 1, "exactly one grant in force");
    assert!(
        now.is_disjoint(&first),
        "the grant of the exchange that worked"
    );
    reads_after(&space, &bobs, "after").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_whose_connection_dropped_before_the_welcome_is_admitted_when_it_pairs_again() {
    let alice = memory(1).await;
    let bob = memory(2).await;
    let space = alice.create_space().await.unwrap();
    let hosting = space
        .invite(Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    drops(&alice, space.id(), &bob, hosting).await;
    let first = grants(&alice, space.id(), bob.id())
        .await
        .expect("the grant stands");

    let hosting = space
        .invite(Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    let (joined, admitted) = pairs(&bob, hosting).await;
    let bobs = joined.unwrap();
    admitted.unwrap();
    assert_eq!(bobs.level().await, Some(Level::Write));
    let now = grants(&alice, space.id(), bob.id()).await.unwrap();
    assert_eq!(now.len(), 1, "exactly one grant in force");
    assert!(
        now.is_disjoint(&first),
        "the grant of the exchange that worked"
    );
    reads_after(&space, &bobs, "after").await;
    acts(&alice, &bobs, "written after").await;
}

/// The offer differs from the grant the device took nothing of: pairing
/// does not change a level, so the host refuses, signs nothing, and the
/// newcomer stops at its Cancel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_granted_read_that_took_nothing_is_refused_an_offer_at_write() {
    let alice = memory(1).await;
    let bob = memory(2).await;
    let space = alice.create_space().await.unwrap();
    let hosting = space
        .invite(Level::Read, "Alice", |_, _| async { true })
        .await
        .unwrap();
    drops(&alice, space.id(), &bob, hosting).await;
    let held = grants(&alice, space.id(), bob.id()).await.unwrap();
    let before = roster(&alice, space.id()).await;

    let hosting = space
        .invite(Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    let (joined, admitted) = pairs(&bob, hosting).await;
    assert_eq!(admitted.unwrap_err(), Error::Class("AlreadyMember"));
    assert_eq!(joined.unwrap_err(), Error::Class("Cancelled"));
    assert_eq!(grants(&alice, space.id(), bob.id()).await.unwrap(), held);
    assert_eq!(roster(&alice, space.id()).await, before, "no roster event");
}

/// A device granted "from now on" that took nothing, its connection
/// dropped before the welcome, is invited again with the default, "with
/// history": the history differs from its grant's, so the host refuses
/// (admission.md, 3.2 The approver, "A device in the roster already") and
/// signs nothing. Invited again from now on, it is admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_granted_from_now_on_that_took_nothing_is_admitted_again_only_from_now_on() {
    let alice = memory(1).await;
    let bob = memory(2).await;
    let space = alice.create_space().await.unwrap();
    let hosting = space
        .invite_with(
            Level::Write,
            HistoryMode::FromNowOn,
            "Alice",
            |_, _| async { true },
        )
        .await
        .unwrap();
    drops(&alice, space.id(), &bob, hosting).await;
    let first = grants(&alice, space.id(), bob.id()).await.unwrap();
    let before = roster(&alice, space.id()).await;

    let hosting = space
        .invite(Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    let (joined, admitted) = pairs(&bob, hosting).await;
    assert_eq!(admitted.unwrap_err(), Error::Class("AlreadyMember"));
    assert_eq!(joined.unwrap_err(), Error::Class("Cancelled"));
    assert_eq!(grants(&alice, space.id(), bob.id()).await.unwrap(), first);
    assert_eq!(roster(&alice, space.id()).await, before, "no roster event");

    let hosting = space
        .invite_with(
            Level::Write,
            HistoryMode::FromNowOn,
            "Alice",
            |_, _| async { true },
        )
        .await
        .unwrap();
    let (joined, admitted) = pairs(&bob, hosting).await;
    let bobs = joined.unwrap();
    admitted.unwrap();
    let now = grants(&alice, space.id(), bob.id()).await.unwrap();
    assert_eq!(now.len(), 1, "exactly one grant in force");
    assert!(
        now.is_disjoint(&first),
        "the grant of the exchange that worked"
    );
    reads_after(&space, &bobs, "after").await;
}

/// A member that holds the space and has written there pairs again, on
/// the same offer and on another: the host signs nothing, both sides fail
/// with a class that says so, and the member keeps its grant and writes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_holds_the_space_and_pairs_again_is_refused_and_nothing_changes() {
    let alice = memory(1).await;
    let bob = memory(2).await;
    let space = alice.create_space().await.unwrap();
    let hosting = space
        .invite(Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    let (joined, admitted) = pairs(&bob, hosting).await;
    let bobs = joined.unwrap();
    admitted.unwrap();
    acts(&alice, &bobs, "mine").await;
    let held = grants(&alice, space.id(), bob.id()).await.unwrap();
    let before = roster(&alice, space.id()).await;

    for level in [Level::Write, Level::Read] {
        let hosting = space
            .invite(level, "Alice", |_, _| async { true })
            .await
            .unwrap();
        let (joined, admitted) = pairs(&bob, hosting).await;
        assert_eq!(admitted.unwrap_err(), Error::Class("AlreadyMember"));
        assert_eq!(joined.unwrap_err(), Error::Class("Cancelled"));
    }
    assert_eq!(grants(&alice, space.id(), bob.id()).await.unwrap(), held);
    assert_eq!(roster(&alice, space.id()).await, before, "no roster event");
    assert_eq!(bobs.level().await, Some(Level::Write));
    acts(&alice, &bobs, "still mine").await;
}

/// A reader that holds the space and has signed nothing there pairs again:
/// the host cannot tell that it holds the space, and admits it again on the
/// same offer; the device keeps the space and reads on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_that_holds_the_space_and_signed_nothing_is_admitted_again_on_the_same_terms() {
    let alice = memory(1).await;
    let bob = memory(2).await;
    let space = alice.create_space().await.unwrap();
    let hosting = space
        .invite(Level::Read, "Alice", |_, _| async { true })
        .await
        .unwrap();
    let (joined, admitted) = pairs(&bob, hosting).await;
    let bobs = joined.unwrap();
    admitted.unwrap();
    reads_after(&space, &bobs, "first").await;

    let hosting = space
        .invite(Level::Read, "Alice", |_, _| async { true })
        .await
        .unwrap();
    let (joined, admitted) = pairs(&bob, hosting).await;
    let again = joined.unwrap();
    admitted.unwrap();
    assert_eq!(again.id(), bobs.id());
    assert_eq!(again.level().await, Some(Level::Read));
    assert_eq!(grants(&alice, space.id(), bob.id()).await.unwrap().len(), 1);
    reads_after(&space, &again, "second").await;
}

#[cfg(feature = "ext-guests")]
mod guests {
    use super::*;
    use frasil::Guest;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_guest_that_answered_no_is_admitted_when_it_pairs_again() {
        let alice = memory(1).await;
        let bob = memory(2).await;
        let space = alice.create_space().await.unwrap();
        let guest = Guest::new(Level::Write, [7; 16]);
        let hosting = space
            .invite_guest(&guest, "Alice", |_, _| async { true })
            .await
            .unwrap();
        answers_no(&alice, space.id(), &bob, hosting).await;

        let hosting = space
            .invite_guest(&guest, "Alice", |_, _| async { true })
            .await
            .unwrap();
        let (joined, admitted) = pairs(&bob, hosting).await;
        let bobs = joined.unwrap();
        admitted.unwrap();
        assert_eq!(bobs.level().await, Some(Level::Write));
        assert_eq!(grants(&alice, space.id(), bob.id()).await.unwrap().len(), 1);
        assert_eq!(session(&alice, space.id(), bob.id()).await, Some([7; 16]));
        reads_after(&space, &bobs, "after").await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_guest_whose_connection_dropped_is_admitted_to_a_new_session_when_it_pairs_again() {
        let alice = memory(1).await;
        let bob = memory(2).await;
        let space = alice.create_space().await.unwrap();
        let hosting = space
            .invite_guest(&Guest::new(Level::Write, [7; 16]), "Alice", |_, _| async {
                true
            })
            .await
            .unwrap();
        drops(&alice, space.id(), &bob, hosting).await;

        // The host went live again, under a new session.
        let hosting = space
            .invite_guest(&Guest::new(Level::Write, [8; 16]), "Alice", |_, _| async {
                true
            })
            .await
            .unwrap();
        let (joined, admitted) = pairs(&bob, hosting).await;
        let bobs = joined.unwrap();
        admitted.unwrap();
        assert_eq!(grants(&alice, space.id(), bob.id()).await.unwrap().len(), 1);
        assert_eq!(session(&alice, space.id(), bob.id()).await, Some([8; 16]));
        reads_after(&space, &bobs, "after").await;
    }

    /// A guest that took part in an earlier session, and wrote there, pairs
    /// again under a new one: it holds the space, so the host refuses and
    /// signs nothing; the application ends the earlier session first
    /// (ext-guests.md, 3.2 Ending a session).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_guest_of_an_earlier_session_that_wrote_there_is_refused() {
        let alice = memory(1).await;
        let bob = memory(2).await;
        let space = alice.create_space().await.unwrap();
        let hosting = space
            .invite_guest(&Guest::new(Level::Write, [7; 16]), "Alice", |_, _| async {
                true
            })
            .await
            .unwrap();
        let (joined, admitted) = pairs(&bob, hosting).await;
        let bobs = joined.unwrap();
        admitted.unwrap();
        acts(&alice, &bobs, "in the first session").await;
        let held = grants(&alice, space.id(), bob.id()).await.unwrap();

        let hosting = space
            .invite_guest(&Guest::new(Level::Write, [8; 16]), "Alice", |_, _| async {
                true
            })
            .await
            .unwrap();
        let (joined, admitted) = pairs(&bob, hosting).await;
        assert_eq!(admitted.unwrap_err(), Error::Class("AlreadyMember"));
        assert_eq!(joined.unwrap_err(), Error::Class("Cancelled"));
        assert_eq!(grants(&alice, space.id(), bob.id()).await.unwrap(), held);
        assert_eq!(session(&alice, space.id(), bob.id()).await, Some([7; 16]));
        acts(&alice, &bobs, "still in the first session").await;
    }

    /// A guest that holds the space under the session it is invited to
    /// again is refused, and keeps its grant.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_guest_that_holds_the_space_under_the_same_session_is_refused() {
        let alice = memory(1).await;
        let bob = memory(2).await;
        let space = alice.create_space().await.unwrap();
        let guest = Guest::new(Level::Write, [7; 16]);
        let hosting = space
            .invite_guest(&guest, "Alice", |_, _| async { true })
            .await
            .unwrap();
        let (joined, admitted) = pairs(&bob, hosting).await;
        let bobs = joined.unwrap();
        admitted.unwrap();
        acts(&alice, &bobs, "mine").await;
        let held = grants(&alice, space.id(), bob.id()).await.unwrap();

        let hosting = space
            .invite_guest(&guest, "Alice", |_, _| async { true })
            .await
            .unwrap();
        let (joined, admitted) = pairs(&bob, hosting).await;
        assert_eq!(admitted.unwrap_err(), Error::Class("AlreadyMember"));
        assert_eq!(joined.unwrap_err(), Error::Class("Cancelled"));
        assert_eq!(grants(&alice, space.id(), bob.id()).await.unwrap(), held);
        acts(&alice, &bobs, "still mine").await;
    }
}

/// A device set up by its setup code whose earlier grant it never took,
/// as when the connection dropped before the Result: it is set up again,
/// and the roster holds one grant of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_set_up_again_after_a_grant_it_never_took_is_provisioned() {
    let engine = |key: u8| async move {
        Engine::create(
            Platform::memory(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("a device")
        .0
    };
    let alice = engine(1).await;
    let dave = engine(9).await;
    let space = alice.create_space().await.unwrap();
    // The grant an earlier setup signed, whose Result never reached Dave.
    let earlier = alice
        .sign_roster(
            space,
            vec![Change::grant_device(
                dave.public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )],
        )
        .await
        .unwrap();
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let dave_node = Node::loopback(dave.clone()).await.unwrap();
    let (code, provisioned) = dave_node.await_setup("Thermostat").unwrap();
    let admitting = within(alice_node.set_up(
        &dave_node.ticket(TicketKind::Nearby),
        &code,
        space,
        frasil_admission::Offer::new(Level::Write, HistoryMode::FromNowOn),
        "Alice's laptop",
    ))
    .await
    .unwrap();
    assert_ne!(admitting, earlier);
    let provisioned = within(provisioned).await.unwrap().unwrap();
    assert_eq!(provisioned.admitting, admitting);
    let held = alice
        .read(&space, |replica| {
            replica
                .roster()
                .state(&MemberRef::device(dave.device_id()))
                .map(|state| state.grants.clone())
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held, BTreeSet::from([admitting]));
    assert_eq!(
        dave.read(&space, |r| r.level_of(&dave.device_id()))
            .await
            .unwrap(),
        Some(Level::Write)
    );
}

/// A joiner that reveals the host's own keys, as one that holds them: the
/// host refuses with `SelfGrant`, signs nothing, and keeps the space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_with_the_hosts_own_keys_is_refused_and_nothing_is_signed() {
    /// The system's random source, after the probe and the four draws of
    /// a device's keys come from a fixed seed: two devices made on it hold
    /// the same keys.
    struct SameKeys(std::sync::atomic::AtomicUsize);
    impl frasil::advanced::Random for SameKeys {
        fn fill(&self, out: &mut [u8]) -> frasil::Result<()> {
            if self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 5 {
                out.fill(0x5a);
                return Ok(());
            }
            frasil::advanced::OsRandom.fill(out)
        }
    }
    let same = || async {
        let platform = Platform::memory().with_random(std::sync::Arc::new(SameKeys(
            std::sync::atomic::AtomicUsize::new(0),
        )));
        let (engine, _) = Engine::create(platform, &[1; 32], AdapterRegistry::with_builtins())
            .await
            .unwrap();
        Device::from_engine(engine, Options::new().loopback().never_restored()).unwrap()
    };
    let alice = same().await;
    let twin = same().await;
    assert_eq!(twin.id(), alice.id());
    let space = alice.create_space().await.unwrap();
    let before = roster(&alice, space.id()).await;
    let hosting = space
        .invite(Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    let (joined, admitted) = pairs(&twin, hosting).await;
    assert_eq!(admitted.unwrap_err(), Error::Class("SelfGrant"));
    assert_eq!(joined.unwrap_err(), Error::Class("Cancelled"));
    assert_eq!(roster(&alice, space.id()).await, before, "no roster event");
    assert_eq!(space.level().await, Some(Level::Administer));
}

/// A third member's replica takes the removal and the new grant, and ends
/// with the one grant the host's roster holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_third_replica_converges_on_the_removal_and_the_new_grant() {
    let alice = memory(1).await;
    let bob = memory(2).await;
    let carol = memory(3).await;
    let space = alice.create_space().await.unwrap();
    let hosting = space
        .invite(Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    let (joined, admitted) = pairs(&carol, hosting).await;
    let carols = joined.unwrap();
    admitted.unwrap();

    let hosting = space
        .invite(Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    answers_no(&alice, space.id(), &bob, hosting).await;
    let hosting = space
        .invite(Level::Write, "Alice", |_, _| async { true })
        .await
        .unwrap();
    let (joined, admitted) = pairs(&bob, hosting).await;
    let bobs = joined.unwrap();
    admitted.unwrap();
    let now = grants(&alice, space.id(), bob.id()).await.unwrap();
    assert_eq!(now.len(), 1);
    until(|| async { grants(&carol, space.id(), bob.id()).await.as_ref() == Some(&now) }).await;
    until(|| async { roster(&carol, space.id()).await == roster(&alice, space.id()).await }).await;
    acts(&carol, &bobs, "seen by the third").await;
    drop(carols);
}

/// Setup refuses a device the roster grants on other terms before it sends
/// the Offer: the administrator signs nothing and closes the connection,
/// and the device, bound to nothing, waits for the next administrator, who
/// sets it up on the terms of its grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_set_up_on_other_terms_than_its_grant_is_refused_and_stays_unbound() {
    let engine = |key: u8| async move {
        Engine::create(
            Platform::memory(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("a device")
        .0
    };
    let alice = engine(1).await;
    let dave = engine(9).await;
    let space = alice.create_space().await.unwrap();
    let earlier = alice
        .sign_roster(
            space,
            vec![Change::grant_device(
                dave.public_keys().clone(),
                Level::Read,
                HistoryMode::FromNowOn,
                Via::Code,
            )],
        )
        .await
        .unwrap();
    let before = alice
        .read(&space, |replica| replica.roster().clone())
        .await
        .unwrap();
    let alice_node = Node::loopback(alice.clone()).await.unwrap();
    let dave_node = Node::loopback(dave.clone()).await.unwrap();
    let (code, provisioned) = dave_node.await_setup("Thermostat").unwrap();
    let refused = within(alice_node.set_up(
        &dave_node.ticket(TicketKind::Nearby),
        &code,
        space,
        frasil_admission::Offer::new(Level::Write, HistoryMode::FromNowOn),
        "Alice's laptop",
    ))
    .await;
    assert_eq!(refused.unwrap_err(), Error::Class("AlreadyMember"));
    let after = alice
        .read(&space, |replica| replica.roster().clone())
        .await
        .unwrap();
    assert_eq!(after, before, "no roster event");

    // Bound to no Offer, the device takes the next administrator's.
    let admitting = within(alice_node.set_up(
        &dave_node.ticket(TicketKind::Nearby),
        &code,
        space,
        frasil_admission::Offer::new(Level::Read, HistoryMode::FromNowOn),
        "Alice's laptop",
    ))
    .await
    .unwrap();
    assert_ne!(admitting, earlier);
    let provisioned = within(provisioned).await.unwrap().unwrap();
    assert_eq!(provisioned.admitting, admitting);
    assert_eq!(
        dave.read(&space, |r| r.level_of(&dave.device_id()))
            .await
            .unwrap(),
        Some(Level::Read)
    );
}
