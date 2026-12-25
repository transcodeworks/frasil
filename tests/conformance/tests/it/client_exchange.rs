//! Admission by code through an exchange mailbox at a peer, on loopback
//! (admission.md, "Without a nearby connection"): the newcomer shows a QR
//! code naming the peer, the administrator enters it, both compare one
//! code, and the newcomer fetches its snapshot and the space from the
//! peer. A Cancel reaches the other side.

use frasil::{Device, Error, Level, Options, Storage};
use frasil_conformance::spawn_loopback;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_joins_through_an_exchange_mailbox() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let note = space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "Hello"))
        .await
        .unwrap();

    let bob = device(2).await;
    let shown = Arc::new(Mutex::new(String::new()));
    let bobs_code = shown.clone();
    let joining = within(
        bob.join_via_peer(&peer.origin, "Bob's browser", move |code, host| {
            *bobs_code.lock().unwrap() = code;
            async move { host == "Alice's laptop" }
        }),
    )
    .await
    .unwrap();
    assert!(joining.text().starts_with("FRASIL-ADMIT:"));

    let seen = Arc::new(Mutex::new(String::new()));
    let alices = seen.clone();
    within(space.admit(
        joining.text(),
        Level::Write,
        "Alice's laptop",
        move |code, newcomer| {
            *alices.lock().unwrap() = code;
            async move { newcomer == "Bob's browser" }
        },
    ))
    .await
    .unwrap();
    let alices_code = seen.lock().unwrap().clone();
    let bobs_space = within(joining.joined()).await.unwrap();
    assert_eq!(*shown.lock().unwrap(), alices_code);
    assert_eq!(alices_code.len(), 6);
    assert_eq!(bobs_space.id(), space.id());
    assert_eq!(bobs_space.level().await, Some(Level::Write));
    let bobs_note = within(async {
        loop {
            if let Ok(note) = bobs_space.document(note.id()).await
                && note.text("body").await.unwrap() == "Hello"
            {
                break note;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    bobs_note
        .edit(|doc| doc.get_text("body").insert(5, ", Alice"))
        .await
        .unwrap();
    within(async {
        while note.text("body").await.unwrap() != "Hello, Alice" {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    // A code a person declines admits no one.
    let carol = device(3).await;
    let joining =
        within(carol.join_via_peer(&peer.origin, "Carol's browser", |_, _| async { true }))
            .await
            .unwrap();
    let declined = within(space.admit(
        joining.text(),
        Level::Read,
        "Alice's laptop",
        |_, _| async { false },
    ))
    .await;
    assert_eq!(declined, Err(Error::Class("Mismatch")));
    // Carol's device reads the Cancel at the peer and stops, long before
    // the code's lifetime ends.
    let stopped = tokio::time::timeout(Duration::from_secs(15), joining.joined())
        .await
        .expect("the joiner stops at the Cancel");
    assert_eq!(stopped.unwrap_err(), Error::Class("Cancelled"));

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    carol.close().await.unwrap();
    peer.shutdown().await;
}

/// Sets its flag when dropped: whether a future was dropped.
struct Dropped(Arc<AtomicBool>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// How soon a side learns of the other's no through the mailbox: a few
/// polls, well under the code's lifetime.
const PROMPTLY: Duration = Duration::from_secs(15);

/// The newcomer's person answers no while the approver's person is still
/// comparing: the approver, which polls the mailbox meanwhile, stops at the
/// newcomer's Cancel, drops its `confirm` future and signs nothing
/// (admission.md, 3.2 The approver, "While the person compares").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_newcomers_no_stops_the_approver_while_its_person_compares() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(11).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let bob = device(12).await;
    let (shown, asked) = tokio::sync::oneshot::channel();
    let joining =
        within(
            bob.join_via_peer(&peer.origin, "Bob's browser", move |_, _| async move {
                // Once the approver's person is asked too.
                asked.await.unwrap();
                false
            }),
        )
        .await
        .unwrap();
    let dropped = Arc::new(AtomicBool::new(false));
    let guard = Dropped(dropped.clone());
    // The approver's person never answers.
    let admitted = tokio::time::timeout(
        PROMPTLY,
        space.admit(
            joining.text(),
            Level::Write,
            "Alice's laptop",
            move |_, _| async move {
                let _guard = guard;
                let _ = shown.send(());
                std::future::pending::<bool>().await
            },
        ),
    )
    .await
    .expect("the approver stops at the newcomer's Cancel");
    assert_eq!(admitted, Err(Error::Class("Mismatch")));
    assert!(
        dropped.load(Ordering::SeqCst),
        "the confirm future is dropped"
    );
    assert_eq!(
        within(joining.joined()).await.unwrap_err(),
        Error::Class("Mismatch")
    );
    assert_eq!(space.members().await.unwrap().len(), 1, "nothing is signed");
    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// The newcomer's person answers no, and the approver's person yes once
/// the newcomer has ended, which it does only once its Cancel is in the
/// mailbox: the approver finds the Cancel, at the latest by its last poll
/// after the yes, and signs nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yes_after_the_newcomers_no_signs_nothing_through_the_mailbox() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(13).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let bob = device(14).await;
    let joining = within(bob.join_via_peer(&peer.origin, "Bob's browser", |_, _| async { false }))
        .await
        .unwrap();
    let text = joining.text().to_owned();
    let (ended, newcomer_ended) = tokio::sync::oneshot::channel::<()>();
    let admitting = tokio::spawn({
        let space = space.clone();
        async move {
            space
                .admit(
                    &text,
                    Level::Write,
                    "Alice's laptop",
                    move |_, _| async move {
                        let _ = newcomer_ended.await;
                        true
                    },
                )
                .await
        }
    });
    assert_eq!(
        within(joining.joined()).await.unwrap_err(),
        Error::Class("Mismatch")
    );
    let _ = ended.send(());
    let admitted = within(admitting).await.unwrap();
    assert_eq!(admitted, Err(Error::Class("Mismatch")));
    assert_eq!(space.members().await.unwrap().len(), 1, "nothing is signed");
    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// The approver's person answers no while the newcomer's person is still
/// comparing: the newcomer, which polls the mailbox meanwhile, stops at the
/// Cancel and drops its `confirm` future.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_approvers_no_stops_the_newcomer_while_its_person_compares() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(15).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let bob = device(16).await;
    let dropped = Arc::new(AtomicBool::new(false));
    let guard = Dropped(dropped.clone());
    let (shown, asked) = tokio::sync::oneshot::channel();
    // The newcomer's person never answers.
    let joining =
        within(
            bob.join_via_peer(&peer.origin, "Bob's browser", move |_, _| async move {
                let _guard = guard;
                let _ = shown.send(());
                std::future::pending::<bool>().await
            }),
        )
        .await
        .unwrap();
    let declined = within(space.admit(
        joining.text(),
        Level::Write,
        "Alice's laptop",
        move |_, _| async move {
            asked.await.unwrap();
            false
        },
    ))
    .await;
    assert_eq!(declined, Err(Error::Class("Mismatch")));
    let stopped = tokio::time::timeout(PROMPTLY, joining.joined())
        .await
        .expect("the newcomer stops at the Cancel while its person compares");
    assert_eq!(stopped.unwrap_err(), Error::Class("Cancelled"));
    assert!(
        dropped.load(Ordering::SeqCst),
        "the confirm future is dropped"
    );
    assert_eq!(space.members().await.unwrap().len(), 1, "nothing is signed");
    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// A guest's person answers no while the approver's person compares: the
/// same as for a member.
#[cfg(feature = "ext-guests")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guests_no_stops_the_approver_the_same_way() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(17).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let bob = device(18).await;
    let (shown, asked) = tokio::sync::oneshot::channel();
    let joining =
        within(
            bob.join_via_peer(&peer.origin, "Bob's browser", move |_, _| async move {
                asked.await.unwrap();
                false
            }),
        )
        .await
        .unwrap();
    let guest = frasil::Guest::new(Level::Write, [7; 16]);
    let admitted = tokio::time::timeout(
        PROMPTLY,
        space.admit_guest(
            joining.text(),
            &guest,
            "Alice's laptop",
            move |_, _| async move {
                let _ = shown.send(());
                std::future::pending::<bool>().await
            },
        ),
    )
    .await
    .expect("the approver stops at the guest's Cancel");
    assert_eq!(admitted, Err(Error::Class("Mismatch")));
    assert_eq!(space.members().await.unwrap().len(), 1, "nothing is signed");
    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// A peer that keeps no space without a library ticket: one that trusts an
/// issuer and has no open library.
#[cfg(feature = "ext-libraries")]
async fn peer_without_open_library() -> frasil_relay::testing::TestPeer {
    use frasil_libraries::{Issuer, TrustedIssuers};
    let issuer = Issuer::from_seed(&[5; 32]);
    let mut settings = frasil_conformance::settings();
    settings.libraries.issuers = TrustedIssuers::new([*issuer.public()]).unwrap();
    frasil_relay::testing::spawn_with(frasil_relay::testing::Options {
        settings,
        ..frasil_conformance::options()
    })
    .await
    .unwrap()
}

/// The administrator's device approves, then cannot finish: the peer keeps
/// nothing of a space no library holds, so the newcomer's snapshot never
/// becomes durable there. The newcomer reads the Cancel and stops, rather
/// than wait for a Result until the code's lifetime ends.
#[cfg(feature = "ext-libraries")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_stops_when_the_approver_cannot_finish() {
    let peer = peer_without_open_library().await;
    let alice = device(1).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    assert!(!space.is_durable().await);

    let bob = device(2).await;
    let joining = within(bob.join_via_peer(&peer.origin, "Bob's browser", |_, _| async { true }))
        .await
        .unwrap();
    // The approver gives up once the snapshot is not taken within a minute.
    // That minute starts after the exchange, which takes its own time on a
    // slow runner, so the test allows three.
    let admitted = tokio::time::timeout(
        Duration::from_secs(180),
        space.admit_with(
            joining.text(),
            Level::Write,
            frasil::HistoryMode::FromNowOn,
            "Alice's laptop",
            |_, _| async { true },
        ),
    )
    .await
    .expect("the approver gives up");
    assert!(
        matches!(admitted, Err(Error::Connection(_))),
        "{admitted:?}"
    );
    let stopped = tokio::time::timeout(Duration::from_secs(15), joining.joined())
        .await
        .expect("the joiner stops at the Cancel");
    assert_eq!(stopped.unwrap_err(), Error::Class("Cancelled"));

    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// The time of day, in seconds.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A device whose clocks the test moves by hand, its wall clock starting
/// at `now`.
async fn device_with_clock(key: u8, now: u64) -> (Device, Arc<frasil::advanced::ManualClock>) {
    let clock = Arc::new(frasil::advanced::ManualClock::new(1_000, Some(now)));
    let device = Device::open_with(
        Storage::Memory,
        &[key; 32],
        Options::new().loopback().clock(clock.clone()),
    )
    .await
    .expect("a device");
    (device, clock)
}

/// The code's lifetime: an exchange's `expires_at` is this long after its
/// Request.
const LIFETIME: u64 = 900;

/// The newcomer's person still compares when `expires_at` passes: the
/// newcomer stops polling and ends with `Expired`, its `confirm` future
/// dropped (admission.md, 3.6 Exchange mailboxes, "Without a nearby
/// connection").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_newcomer_stops_at_expires_at_while_its_person_compares() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(19).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let (bob, clock) = device_with_clock(20, now()).await;
    let dropped = Arc::new(AtomicBool::new(false));
    let guard = Dropped(dropped.clone());
    let (shown, asked) = tokio::sync::oneshot::channel();
    let joining =
        within(
            bob.join_via_peer(&peer.origin, "Bob's browser", move |_, _| async move {
                let _guard = guard;
                let _ = shown.send(());
                std::future::pending::<bool>().await
            }),
        )
        .await
        .unwrap();
    let text = joining.text().to_owned();
    let admitting = tokio::spawn({
        let space = space.clone();
        async move {
            space
                .admit(&text, Level::Write, "Alice's laptop", |_, _| {
                    std::future::pending::<bool>()
                })
                .await
        }
    });
    within(asked).await.unwrap();
    clock.advance(LIFETIME + 1);
    let stopped = tokio::time::timeout(PROMPTLY, joining.joined())
        .await
        .expect("the newcomer stops at expires_at");
    assert_eq!(stopped.unwrap_err(), Error::Class("Expired"));
    assert!(
        dropped.load(Ordering::SeqCst),
        "the confirm future is dropped"
    );
    admitting.abort();
    assert_eq!(space.members().await.unwrap().len(), 1, "nothing is signed");
    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// The approver's person still compares when `expires_at` passes: the
/// approver stops polling, drops its `confirm` future, signs nothing and
/// ends with `Expired`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_approver_stops_at_expires_at_while_its_person_compares() {
    let peer = spawn_loopback().await.unwrap();
    // The newcomer's clock sets `expires_at`, and the approver's decides
    // when it has passed: both start at one reading and stand still, so
    // that `expires_at` is the lifetime after the approver's reading
    // however long the steps before the request take.
    let start = now();
    let (alice, clock) = device_with_clock(21, start).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let (bob, _bobs_clock) = device_with_clock(22, start).await;
    let joining = within(bob.join_via_peer(&peer.origin, "Bob's browser", |_, _| {
        std::future::pending::<bool>()
    }))
    .await
    .unwrap();
    let dropped = Arc::new(AtomicBool::new(false));
    let guard = Dropped(dropped.clone());
    let (shown, asked) = tokio::sync::oneshot::channel();
    let text = joining.text().to_owned();
    let admitting = tokio::spawn({
        let space = space.clone();
        async move {
            space
                .admit(
                    &text,
                    Level::Write,
                    "Alice's laptop",
                    move |_, _| async move {
                        let _guard = guard;
                        let _ = shown.send(());
                        std::future::pending::<bool>().await
                    },
                )
                .await
        }
    });
    within(asked).await.unwrap();
    clock.advance(LIFETIME + 1);
    let admitted = tokio::time::timeout(PROMPTLY, admitting)
        .await
        .expect("the approver stops at expires_at")
        .unwrap();
    assert_eq!(admitted, Err(Error::Class("Expired")));
    assert!(
        dropped.load(Ordering::SeqCst),
        "the confirm future is dropped"
    );
    assert_eq!(space.members().await.unwrap().len(), 1, "nothing is signed");
    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// The approver's last poll, after its person's yes, fails, as when the
/// peer is gone: nothing is signed, and the approver ends with the poll's
/// failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_last_poll_signs_nothing() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(23).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let bob = device(24).await;
    let joining = within(bob.join_via_peer(&peer.origin, "Bob's browser", |_, _| {
        std::future::pending::<bool>()
    }))
    .await
    .unwrap();
    let (shown, asked) = tokio::sync::oneshot::channel();
    let (gone, peer_gone) = tokio::sync::oneshot::channel::<()>();
    let text = joining.text().to_owned();
    let admitting = tokio::spawn({
        let space = space.clone();
        async move {
            space
                .admit(
                    &text,
                    Level::Write,
                    "Alice's laptop",
                    move |_, _| async move {
                        let _ = shown.send(());
                        let _ = peer_gone.await;
                        true
                    },
                )
                .await
        }
    });
    within(asked).await.unwrap();
    peer.shutdown().await;
    let _ = gone.send(());
    let admitted = within(admitting).await.unwrap();
    assert!(
        matches!(admitted, Err(Error::Connection(_) | Error::Timeout)),
        "{admitted:?}"
    );
    assert_eq!(space.members().await.unwrap().len(), 1, "nothing is signed");
    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

/// The newcomer's person answers no once the approver has signed the
/// grant, after the approver's last poll, and its Cancel reaches the
/// mailbox before the Result: the approver is held in between, since the
/// newcomer's snapshot it publishes before the Result waits while its sync
/// with the peer is paused. The peer refuses the Result, and the approver
/// removes the grant the newcomer took nothing of and ends with `Mismatch`
/// (admission.md, 3.2 The approver, "A Cancel after the Result").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_no_whose_cancel_comes_before_the_result_removes_the_grant() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(25).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    within(space.flush()).await.unwrap();
    space.pause_sync();
    let bob = device(26).await;
    let watched = space.clone();
    let joining =
        within(
            bob.join_via_peer(&peer.origin, "Bob's browser", move |_, _| async move {
                while watched.members().await.unwrap().len() < 2 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                false
            }),
        )
        .await
        .unwrap();
    let text = joining.text().to_owned();
    let admitting = tokio::spawn({
        let space = space.clone();
        async move {
            space
                .admit_with(
                    &text,
                    Level::Write,
                    frasil::HistoryMode::FromNowOn,
                    "Alice's laptop",
                    |_, _| async { true },
                )
                .await
        }
    });
    // The newcomer's join ends once its Cancel is in the mailbox.
    assert_eq!(
        within(joining.joined()).await.unwrap_err(),
        Error::Class("Mismatch")
    );
    assert!(!admitting.is_finished(), "the Result is not sent yet");
    space.resume_sync();
    let admitted = within(admitting).await.unwrap();
    assert_eq!(admitted, Err(Error::Class("Mismatch")));
    assert_eq!(
        space.members().await.unwrap().len(),
        1,
        "the grant is removed"
    );
    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}

/// The newcomer's person answers no only once the approver's Result is in
/// the mailbox: the peer takes the Result, the approver ends as for an
/// admission the newcomer took, and the grant stands (admission.md,
/// section 4, "A Cancel in flight").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_no_after_the_result_leaves_the_grant_standing() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(27).await;
    let space = alice.create_space().await.unwrap();
    alice.connect(&peer.origin).await.unwrap();
    let bob = device(28).await;
    let (sent, result_sent) = tokio::sync::oneshot::channel::<()>();
    let joining =
        within(
            bob.join_via_peer(&peer.origin, "Bob's browser", move |_, _| async move {
                let _ = result_sent.await;
                false
            }),
        )
        .await
        .unwrap();
    let admitted = within(space.admit(
        joining.text(),
        Level::Write,
        "Alice's laptop",
        |_, _| async { true },
    ))
    .await;
    assert_eq!(admitted, Ok(()));
    let _ = sent.send(());
    assert_eq!(
        within(joining.joined()).await.unwrap_err(),
        Error::Class("Mismatch")
    );
    assert_eq!(space.members().await.unwrap().len(), 2, "the grant stands");
    alice.close().await.unwrap();
    bob.close().await.unwrap();
    peer.shutdown().await;
}
