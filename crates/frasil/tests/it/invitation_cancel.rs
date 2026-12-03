//! Cancelling a nearby invitation (admission.md, 3.7 Nearby pairing): the
//! host stops hosting that invitation, an exchange under way ends with the
//! approver's Cancel and signs nothing, an admission whose grant is signed
//! completes, and a newer invitation is never touched.
#![cfg(feature = "iroh")]

use frasil::{Device, Error, Invitation, InvitationCanceller, Level, Options, Space, Storage};
use frasil_admission::joiner::{JoinerKeys, JoinerStart, expires_at};
use frasil_admission::{Ctx, Joiner, MessageType};
use frasil_crypto::schemes::Signer;
use frasil_iroh::{Alpn, Config, Connection, Endpoint, FrameReceiver, FrameSender};
use frasil_transport::messages::Pairing;
use frasil_transport::ticket::Ticket;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

const DEADLINE: Duration = Duration::from_secs(60);

/// How soon a waiter learns of a cancel: well under the pairing deadline
/// and under the wait for a newcomer to read a Cancel.
const PROMPTLY: Duration = Duration::from_secs(3);

const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<Invitation>();
    shared::<InvitationCanceller>();
};

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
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

/// A host with a space it administers, and a newcomer.
async fn pair(key: u8) -> (Device, Device, Space) {
    let host = memory(key).await;
    let newcomer = memory(key + 1).await;
    let space = host.create_space().await.unwrap();
    (host, newcomer, space)
}

async fn members(space: &Space) -> usize {
    space.members().await.unwrap().len()
}

fn cancelled() -> Error {
    Error::Class("Cancelled")
}

/// A newcomer run by hand, which has sent its Request and read the
/// host's Response, and holds its Reveal.
struct ByHand {
    endpoint: Endpoint,
    connection: Connection,
    sender: FrameSender,
    receiver: FrameReceiver,
    reveal: Vec<u8>,
}

impl ByHand {
    async fn dial(text: &str, key: u8) -> Self {
        let ticket = Ticket::read(text).expect("a nearby ticket");
        let endpoint = Endpoint::bind(Config::new([key; 32], &[Alpn::Nearby]).loopback())
            .await
            .unwrap();
        let connection = endpoint.dial(&ticket).await.unwrap();
        let (mut sender, mut receiver) = connection.control().await.unwrap();
        let signer = Signer::from_seeds(
            &[key; 32],
            &[key; 32],
            Some(&frasil_crypto::wrap::xwing_public(&[key; 32])),
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (mut joiner, request) = Joiner::start_with(
            JoinerStart {
                ctx: Ctx::Space,
                request: [key; 16],
                expires_at: expires_at(now),
                nonce: Zeroizing::new([key; 32]),
                eph_seed: Zeroizing::new([key; 32]),
                display: "newcomer".into(),
                channel: connection.channel().to_vec(),
            },
            JoinerKeys::Device { signer: &signer },
        )
        .unwrap();
        send(&mut sender, request).await;
        let response = next_pairing(&mut receiver).await.expect("the Response");
        let reveal = joiner
            .on_response_with(&response, now, &[key; 64])
            .expect("a Reveal")
            .message;
        Self {
            endpoint,
            connection,
            sender,
            receiver,
            reveal,
        }
    }

    /// Sends the Reveal it held; the connection may be closed already.
    async fn reveal(&mut self) {
        let frame = Pairing {
            message: self.reveal.clone(),
            ticket: None,
        };
        let _ = self.sender.send(&frame.encode()).await;
    }
}

async fn send(sender: &mut FrameSender, message: Vec<u8>) {
    let frame = Pairing {
        message,
        ticket: None,
    };
    sender.send(&frame.encode()).await.unwrap();
}

/// The next admission message on the stream, or `None` once it ends.
async fn next_pairing(receiver: &mut FrameReceiver) -> Option<Vec<u8>> {
    loop {
        let message = receiver.receive().await.ok()??;
        if message.kind == frasil_transport::frame::MessageType::Pairing {
            return Some(Pairing::read(&message).unwrap().message);
        }
    }
}

/// Whether the host closed the connection as one closes a newcomer that
/// dials a withdrawn invitation.
fn closed_as_done(closed: &frasil_iroh::Error) -> bool {
    matches!(
        closed,
        frasil_iroh::Error::ClosedByPeer(code) if *code == frasil_transport::Code::Done.number()
    )
}

/// Sets its flag when dropped: whether a future was dropped.
struct Dropped(Arc<AtomicBool>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_cancelled_before_anyone_dials_serves_no_one() {
    let (_host, newcomer, space) = pair(10).await;
    let invitation = space
        .invite(Level::Write, "host", |_, _| async { true })
        .await
        .unwrap();
    invitation.cancel();
    let joined = within(newcomer.join(invitation.text(), "newcomer", |_, _| async { true })).await;
    assert!(joined.is_err(), "a cancelled invitation admits no one");
    assert_eq!(
        within(invitation.admitted()).await.unwrap_err(),
        cancelled()
    );
    assert_eq!(members(&space).await, 1, "only the founder");
    assert!(newcomer.spaces().await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_for_the_newcomer_ends_when_another_task_cancels() {
    let (_host, _newcomer, space) = pair(20).await;
    let invitation = space
        .invite(Level::Write, "host", |_, _| async { true })
        .await
        .unwrap();
    let canceller = invitation.canceller();
    let waiting = tokio::spawn(invitation.admitted());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !waiting.is_finished(),
        "the invitation waits for a newcomer"
    );
    canceller.cancel();
    assert_eq!(within(waiting).await.unwrap().unwrap_err(), cancelled());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_while_the_code_is_shown_sends_the_newcomer_a_cancel() {
    let (_host, newcomer, space) = pair(30).await;
    let (shown, asked) = oneshot::channel();
    let dropped = Arc::new(AtomicBool::new(false));
    let guard = Dropped(dropped.clone());
    // The host's person never answers.
    let invitation = space
        .invite(Level::Write, "host", move |_, _| async move {
            let _guard = guard;
            let _ = shown.send(());
            std::future::pending::<bool>().await
        })
        .await
        .unwrap();
    let canceller = invitation.canceller();
    let text = invitation.text().to_owned();
    let waiting = tokio::spawn(invitation.admitted());
    let joining = tokio::spawn({
        let newcomer = newcomer.clone();
        async move {
            newcomer
                .join(&text, "newcomer", |_, _| async { true })
                .await
                .map(|_| ())
        }
    });
    within(asked).await.unwrap();
    canceller.cancel();
    assert_eq!(within(joining).await.unwrap().unwrap_err(), cancelled());
    assert_eq!(within(waiting).await.unwrap().unwrap_err(), cancelled());
    assert!(
        dropped.load(Ordering::SeqCst),
        "the confirm future is dropped"
    );
    assert_eq!(members(&space).await, 1, "nothing is signed");
    assert!(newcomer.spaces().await.is_empty());
}

/// A cancel that comes before the person's yes is decided wins, however
/// close the two are: the yes counts for nothing and nothing is signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_as_the_person_says_yes_signs_nothing() {
    let (_host, newcomer, space) = pair(80).await;
    let (canceller_to, canceller_from) = oneshot::channel::<frasil::InvitationCanceller>();
    let invitation = space
        .invite(Level::Write, "host", move |_, _| async move {
            canceller_from.await.unwrap().cancel();
            true
        })
        .await
        .unwrap();
    let _ = canceller_to.send(invitation.canceller());
    let text = invitation.text().to_owned();
    let joined = within(newcomer.join(&text, "newcomer", |_, _| async { true })).await;
    assert_eq!(joined.map(|_| ()).unwrap_err(), cancelled());
    assert_eq!(
        within(invitation.admitted()).await.unwrap_err(),
        cancelled()
    );
    assert_eq!(members(&space).await, 1, "nothing is signed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_after_the_grant_is_signed_leaves_the_admission_to_complete() {
    let (_host, newcomer, space) = pair(40).await;
    let invitation = space
        .invite(Level::Write, "host", |_, _| async { true })
        .await
        .unwrap();
    let canceller = invitation.canceller();
    let text = invitation.text().to_owned();
    let waiting = tokio::spawn(invitation.admitted());
    // The newcomer's person answers once the host has signed the grant,
    // and the host's application cancels just before.
    let watched = space.clone();
    let joined = within(newcomer.join(&text, "newcomer", move |_, _| async move {
        while members(&watched).await < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        canceller.cancel();
        true
    }))
    .await
    .unwrap();
    assert_eq!(joined.id(), space.id());
    within(waiting).await.unwrap().unwrap();
    assert_eq!(members(&space).await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_a_replaced_invitation_leaves_the_newer_one() {
    let (_host, newcomer, space) = pair(50).await;
    let older = space
        .invite(Level::Read, "host", |_, _| async { true })
        .await
        .unwrap();
    let newer = space
        .invite(Level::Write, "host", |_, _| async { true })
        .await
        .unwrap();
    older.cancel();
    let joined = within(newcomer.join(newer.text(), "newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(newer.admitted()).await.unwrap();
    assert_eq!(joined.id(), space.id());
    let member = space
        .members()
        .await
        .unwrap()
        .into_iter()
        .find(|member| member.id == newcomer.id())
        .expect("the newcomer is a member");
    assert_eq!(
        member.level,
        Level::Write,
        "admitted by the newer invitation"
    );
    // The older one was replaced, not cancelled by this application.
    assert_ne!(within(older.admitted()).await.unwrap_err(), cancelled());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_twice_after_the_end_and_after_close_does_nothing_more() {
    let (host, newcomer, space) = pair(60).await;
    let invitation = space
        .invite(Level::Write, "host", |_, _| async { true })
        .await
        .unwrap();
    invitation.cancel();
    invitation.cancel();
    let canceller = invitation.canceller();
    canceller.cancel();
    assert_eq!(
        within(invitation.admitted()).await.unwrap_err(),
        cancelled()
    );
    canceller.cancel();

    // An invitation that admitted its newcomer: cancelling it changes
    // nothing, and a newer invitation is still hosted afterwards.
    let admitted = space
        .invite(Level::Write, "host", |_, _| async { true })
        .await
        .unwrap();
    let ended = admitted.canceller();
    within(newcomer.join(admitted.text(), "newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(admitted.admitted()).await.unwrap();
    ended.cancel();
    assert_eq!(members(&space).await, 2);

    // After the device closed.
    let last = space
        .invite(Level::Write, "host", |_, _| async { true })
        .await
        .unwrap();
    host.close().await.unwrap();
    last.cancel();
    last.cancel();
    ended.cancel();
}

#[cfg(feature = "ext-guests")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_invitation_cancels_the_same_way() {
    let (_host, newcomer, space) = pair(70).await;
    let guest = frasil::Guest::new(Level::Write, [7; 16]);
    let invitation = space
        .invite_guest(&guest, "host", |_, _| async { true })
        .await
        .unwrap();
    let canceller = invitation.canceller();
    let text = invitation.text().to_owned();
    let waiting = tokio::spawn(invitation.admitted());
    canceller.cancel();
    assert_eq!(within(waiting).await.unwrap().unwrap_err(), cancelled());
    assert!(
        within(newcomer.join(&text, "newcomer", |_, _| async { true }))
            .await
            .is_err()
    );
    assert_eq!(members(&space).await, 1);
}

/// A newcomer that stalls before its Reveal: the cancel ends the wait at
/// once and closes the connection, and the next invitation serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_before_the_code_closes_the_connection_at_once() {
    let (_host, newcomer, space) = pair(100).await;
    let invitation = space
        .invite(Level::Write, "host", |_, _| async { true })
        .await
        .unwrap();
    let canceller = invitation.canceller();
    let text = invitation.text().to_owned();
    let waiting = tokio::spawn(invitation.admitted());
    let stalled = within(ByHand::dial(&text, 102)).await;
    let cancelled_at = Instant::now();
    canceller.cancel();
    assert_eq!(within(waiting).await.unwrap().unwrap_err(), cancelled());
    assert!(
        cancelled_at.elapsed() < PROMPTLY,
        "the waiter learns of the cancel at once, not after {:?}",
        cancelled_at.elapsed()
    );
    let closed = within(stalled.connection.closed()).await;
    assert!(closed_as_done(&closed), "{closed}");
    stalled.endpoint.close().await;

    let second = space
        .invite(Level::Write, "host", |_, _| async { true })
        .await
        .unwrap();
    let joined = within(newcomer.join(second.text(), "newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(second.admitted()).await.unwrap();
    assert_eq!(joined.id(), space.id());
    assert_eq!(members(&space).await, 2);
}

/// A cancel before the code: a Reveal that comes after it never reaches
/// the host's person, even through a `confirm` that does its work as it
/// is called, such as showing the code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reveal_after_the_cancel_never_asks_the_hosts_person() {
    let (_host, _newcomer, space) = pair(110).await;
    let called = Arc::new(AtomicBool::new(false));
    let flag = called.clone();
    let invitation = space
        .invite(Level::Write, "host", move |_, _| {
            flag.store(true, Ordering::SeqCst);
            async { true }
        })
        .await
        .unwrap();
    let canceller = invitation.canceller();
    let text = invitation.text().to_owned();
    let waiting = tokio::spawn(invitation.admitted());
    let mut late = within(ByHand::dial(&text, 112)).await;
    canceller.cancel();
    late.reveal().await;
    assert_eq!(within(waiting).await.unwrap().unwrap_err(), cancelled());
    let closed = within(late.connection.closed()).await;
    assert!(closed_as_done(&closed), "{closed}");
    assert!(
        !called.load(Ordering::SeqCst),
        "the host's person is never asked"
    );
    assert_eq!(members(&space).await, 1);
    late.endpoint.close().await;
}

/// A cancel while the host's person is asked: the waiter learns of it at
/// once, even when the newcomer never closes the connection, and the
/// newcomer is sent the Cancel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_at_the_code_ends_the_wait_before_the_newcomer_closes() {
    let (_host, _newcomer, space) = pair(120).await;
    let (shown, asked) = oneshot::channel();
    let invitation = space
        .invite(Level::Write, "host", move |_, _| async move {
            let _ = shown.send(());
            std::future::pending::<bool>().await
        })
        .await
        .unwrap();
    let canceller = invitation.canceller();
    let text = invitation.text().to_owned();
    let waiting = tokio::spawn(invitation.admitted());
    let mut newcomer = within(ByHand::dial(&text, 122)).await;
    newcomer.reveal().await;
    within(asked).await.unwrap();
    let cancelled_at = Instant::now();
    canceller.cancel();
    assert_eq!(within(waiting).await.unwrap().unwrap_err(), cancelled());
    assert!(
        cancelled_at.elapsed() < PROMPTLY,
        "the waiter learns of the cancel at once, not after {:?}",
        cancelled_at.elapsed()
    );
    let cancel = within(next_pairing(&mut newcomer.receiver))
        .await
        .expect("the host's Cancel");
    let read = frasil_admission::message::read_message(&cancel).unwrap();
    assert_eq!(read.kind, MessageType::Cancel);
    assert_eq!(members(&space).await, 1, "nothing is signed");
    newcomer.endpoint.close().await;
}

/// A cancel of the hosted invitation racing a replacement by a newer one:
/// whichever comes first, the newer invitation stays hosted and admits
/// its newcomer, and the older one admits no one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_racing_a_replacement_leaves_the_newer_invitation() {
    let (_host, _newcomer, space) = pair(130).await;
    for round in 0..4u8 {
        let older = space
            .invite(Level::Write, "host", |_, _| async { true })
            .await
            .unwrap();
        let canceller = older.canceller();
        let cancelling = tokio::spawn(async move { canceller.cancel() });
        let newer = space
            .invite(Level::Write, "host", |_, _| async { true })
            .await
            .unwrap();
        cancelling.await.unwrap();
        assert!(
            within(older.admitted()).await.is_err(),
            "the older invitation admits no one"
        );
        let newcomer = memory(140 + round).await;
        within(newcomer.join(newer.text(), "newcomer", |_, _| async { true }))
            .await
            .unwrap();
        within(newer.admitted()).await.unwrap();
        assert_eq!(members(&space).await, 2 + usize::from(round));
    }
}

fn mismatch() -> Error {
    Error::Class("Mismatch")
}

/// The newcomer's person answers no while the host's person is still
/// comparing: the host's wait ends without its person's answer, the
/// `confirm` future is dropped, and nothing is signed (admission.md, 3.2
/// The approver, "While the person compares").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_newcomers_no_ends_the_hosts_wait_while_its_person_compares() {
    let (_host, newcomer, space) = pair(150).await;
    let dropped = Arc::new(AtomicBool::new(false));
    let guard = Dropped(dropped.clone());
    let (shown, asked) = oneshot::channel();
    // The host's person never answers.
    let invitation = space
        .invite(Level::Write, "host", move |_, _| async move {
            let _guard = guard;
            let _ = shown.send(());
            std::future::pending::<bool>().await
        })
        .await
        .unwrap();
    let text = invitation.text().to_owned();
    let waiting = tokio::spawn(invitation.admitted());
    // The newcomer's person answers no once the host's is asked.
    let answered = Arc::new(std::sync::Mutex::new(None));
    let answered_at = answered.clone();
    let joined = within(newcomer.join(&text, "newcomer", move |_, _| async move {
        asked.await.unwrap();
        *answered_at.lock().unwrap() = Some(Instant::now());
        false
    }))
    .await;
    assert_eq!(joined.map(|_| ()).unwrap_err(), mismatch());
    assert_eq!(within(waiting).await.unwrap().unwrap_err(), mismatch());
    let elapsed = answered.lock().unwrap().expect("asked").elapsed();
    assert!(
        elapsed < PROMPTLY,
        "both sides end at once after the newcomer's no, not after {elapsed:?}"
    );
    assert!(
        dropped.load(Ordering::SeqCst),
        "the host's confirm future is dropped"
    );
    assert_eq!(members(&space).await, 1, "nothing is signed");
    assert!(newcomer.spaces().await.is_empty());
}

/// The newcomer's person answers no, and the host's person would answer
/// yes once the newcomer has ended: the newcomer ends only once the host
/// closed the connection on reading its Cancel, so the yes is never
/// given, and nothing is signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yes_after_the_newcomers_no_signs_nothing() {
    let (_host, newcomer, space) = pair(160).await;
    let (ended, newcomer_ended) = oneshot::channel::<()>();
    let answered = Arc::new(AtomicBool::new(false));
    let yes = answered.clone();
    let invitation = space
        .invite(Level::Write, "host", move |_, _| async move {
            let _ = newcomer_ended.await;
            yes.store(true, Ordering::SeqCst);
            true
        })
        .await
        .unwrap();
    let text = invitation.text().to_owned();
    let waiting = tokio::spawn(invitation.admitted());
    let joined = within(newcomer.join(&text, "newcomer", |_, _| async { false })).await;
    assert_eq!(joined.map(|_| ()).unwrap_err(), mismatch());
    let _ = ended.send(());
    assert_eq!(within(waiting).await.unwrap().unwrap_err(), mismatch());
    assert!(
        !answered.load(Ordering::SeqCst),
        "the host's person is no longer asked once the newcomer's Cancel is read"
    );
    assert_eq!(members(&space).await, 1, "nothing is signed");
}

/// The host's person answers no while the newcomer's person is still
/// comparing: the newcomer's join ends with `Cancelled` at once, its
/// `confirm` future dropped, and the host's result comes at once too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hosts_no_ends_the_newcomers_join_while_its_person_compares() {
    let (_host, newcomer, space) = pair(170).await;
    let (shown, asked) = oneshot::channel();
    let answered = Arc::new(std::sync::Mutex::new(None));
    let answered_at = answered.clone();
    let invitation = space
        .invite(Level::Write, "host", move |_, _| async move {
            // Once the newcomer's person is asked too.
            asked.await.unwrap();
            *answered_at.lock().unwrap() = Some(Instant::now());
            false
        })
        .await
        .unwrap();
    let text = invitation.text().to_owned();
    let waiting = tokio::spawn(invitation.admitted());
    let dropped = Arc::new(AtomicBool::new(false));
    let guard = Dropped(dropped.clone());
    // The newcomer's person never answers.
    let joined = within(newcomer.join(&text, "newcomer", move |_, _| async move {
        let _guard = guard;
        let _ = shown.send(());
        std::future::pending::<bool>().await
    }))
    .await;
    assert_eq!(joined.map(|_| ()).unwrap_err(), cancelled());
    assert_eq!(within(waiting).await.unwrap().unwrap_err(), mismatch());
    let elapsed = answered.lock().unwrap().expect("asked").elapsed();
    assert!(
        elapsed < PROMPTLY,
        "both sides end at once after the host's no, not after {elapsed:?}"
    );
    assert!(
        dropped.load(Ordering::SeqCst),
        "the newcomer's confirm future is dropped"
    );
    assert_eq!(members(&space).await, 1, "nothing is signed");
    assert!(newcomer.spaces().await.is_empty());
}

/// The application cancels the invitation at the code while the
/// newcomer's person is still comparing: the newcomer's join ends with
/// `Cancelled` at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_at_the_code_ends_the_join_while_the_newcomer_compares() {
    let (_host, newcomer, space) = pair(180).await;
    let (shown, asked) = oneshot::channel();
    let invitation = space
        .invite(Level::Write, "host", move |_, _| async move {
            let _ = shown.send(());
            std::future::pending::<bool>().await
        })
        .await
        .unwrap();
    let canceller = invitation.canceller();
    let text = invitation.text().to_owned();
    let waiting = tokio::spawn(invitation.admitted());
    let dropped = Arc::new(AtomicBool::new(false));
    let guard = Dropped(dropped.clone());
    let (comparing, compares) = oneshot::channel();
    let joining = tokio::spawn({
        let newcomer = newcomer.clone();
        async move {
            newcomer
                .join(&text, "newcomer", move |_, _| async move {
                    let _guard = guard;
                    let _ = comparing.send(());
                    std::future::pending::<bool>().await
                })
                .await
                .map(|_| ())
        }
    });
    within(asked).await.unwrap();
    within(compares).await.unwrap();
    let cancelled_at = Instant::now();
    canceller.cancel();
    assert_eq!(within(joining).await.unwrap().unwrap_err(), cancelled());
    assert!(
        cancelled_at.elapsed() < PROMPTLY,
        "the newcomer stops at once, not after {:?}",
        cancelled_at.elapsed()
    );
    assert_eq!(within(waiting).await.unwrap().unwrap_err(), cancelled());
    assert!(
        dropped.load(Ordering::SeqCst),
        "the newcomer's confirm future is dropped"
    );
    assert_eq!(members(&space).await, 1, "nothing is signed");
}

/// A newcomer that does not read while its person compares: the host's
/// person answers no, the host's result comes at once, and the host still
/// keeps the connection open for its Cancel until the newcomer reads it,
/// closing it a few seconds later at most.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_that_does_not_read_still_gets_the_cancel_and_holds_no_waiter() {
    let (_host, _newcomer, space) = pair(190).await;
    let invitation = space
        .invite(Level::Write, "host", |_, _| async { false })
        .await
        .unwrap();
    let text = invitation.text().to_owned();
    let waiting = tokio::spawn(invitation.admitted());
    let mut newcomer = within(ByHand::dial(&text, 192)).await;
    let revealed_at = Instant::now();
    newcomer.reveal().await;
    assert_eq!(within(waiting).await.unwrap().unwrap_err(), mismatch());
    assert!(
        revealed_at.elapsed() < PROMPTLY,
        "the waiter does not wait for the newcomer to close, it waited {:?}",
        revealed_at.elapsed()
    );
    // The newcomer's person answers now, and it reads on.
    let cancel = within(next_pairing(&mut newcomer.receiver))
        .await
        .expect("the host's Cancel, on a connection still open");
    let read = frasil_admission::message::read_message(&cancel).unwrap();
    assert_eq!(read.kind, MessageType::Cancel);
    // The host gives up waiting for the close, within its few seconds.
    within(newcomer.connection.closed()).await;
    assert_eq!(members(&space).await, 1, "nothing is signed");
    newcomer.endpoint.close().await;
}

/// A guest whose person answers no while the host's person compares: the
/// same as for a member.
#[cfg(feature = "ext-guests")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guests_no_ends_the_hosts_wait_the_same_way() {
    let (_host, newcomer, space) = pair(200).await;
    let guest = frasil::Guest::new(Level::Write, [7; 16]);
    let dropped = Arc::new(AtomicBool::new(false));
    let guard = Dropped(dropped.clone());
    let (shown, asked) = oneshot::channel();
    let invitation = space
        .invite_guest(&guest, "host", move |_, _| async move {
            let _guard = guard;
            let _ = shown.send(());
            std::future::pending::<bool>().await
        })
        .await
        .unwrap();
    let text = invitation.text().to_owned();
    let waiting = tokio::spawn(invitation.admitted());
    let joined = within(newcomer.join(&text, "newcomer", move |_, _| async move {
        asked.await.unwrap();
        false
    }))
    .await;
    assert_eq!(joined.map(|_| ()).unwrap_err(), mismatch());
    assert_eq!(within(waiting).await.unwrap().unwrap_err(), mismatch());
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(members(&space).await, 1, "nothing is signed");
}

/// How many grants in force `space`'s roster at `at` holds of `device`.
async fn grants(at: &Device, space: &Space, device: &Device) -> usize {
    let member = frasil_space::MemberRef::device(device.engine().device_id());
    at.engine()
        .read(&frasil_events::EventId(*space.id().as_bytes()), |replica| {
            replica
                .roster()
                .state(&member)
                .map_or(0, |state| state.grants.len())
        })
        .await
        .unwrap()
}

/// The newcomer's person answers no once the host has signed the grant:
/// the host reads the Cancel, which comes after its Result, removes the
/// grant the newcomer took nothing of, and ends with `Mismatch`; another
/// member's replica ends with the newcomer out, and a later invitation
/// admits it with one grant (admission.md, 3.2 The approver, "A Cancel
/// after the Result").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_no_after_the_grant_is_signed_removes_the_grant() {
    let (host, newcomer, space) = pair(210).await;
    let third = memory(212).await;
    let first = space
        .invite(Level::Write, "host", |_, _| async { true })
        .await
        .unwrap();
    within(third.join(first.text(), "third", |_, _| async { true }))
        .await
        .unwrap();
    within(first.admitted()).await.unwrap();

    let invitation = space
        .invite(Level::Write, "host", |_, _| async { true })
        .await
        .unwrap();
    let text = invitation.text().to_owned();
    let waiting = tokio::spawn(invitation.admitted());
    let (watching, watched) = (host.clone(), space.clone());
    let late = newcomer.clone();
    let joined = within(newcomer.join(&text, "newcomer", move |_, _| async move {
        while grants(&watching, &watched, &late).await == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        false
    }))
    .await;
    assert_eq!(joined.map(|_| ()).unwrap_err(), mismatch());
    assert_eq!(within(waiting).await.unwrap().unwrap_err(), mismatch());
    assert!(newcomer.spaces().await.is_empty());
    assert_eq!(grants(&host, &space, &newcomer).await, 0, "removed");
    assert_eq!(members(&space).await, 2, "the host and the third member");

    // The third member's replica takes the grant and its removal.
    let id = frasil_events::EventId(*space.id().as_bytes());
    within(async {
        while third.engine().events(&id).await.len() < host.engine().events(&id).await.len()
            || grants(&third, &space, &newcomer).await != 0
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    // Invited again, the newcomer holds one grant.
    let again = space
        .invite(Level::Write, "host", |_, _| async { true })
        .await
        .unwrap();
    within(newcomer.join(again.text(), "newcomer", |_, _| async { true }))
        .await
        .unwrap();
    within(again.admitted()).await.unwrap();
    assert_eq!(grants(&host, &space, &newcomer).await, 1);
}
