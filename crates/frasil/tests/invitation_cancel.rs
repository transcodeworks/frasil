//! Cancelling a nearby invitation (admission.md, 3.7 Nearby pairing): the
//! host stops hosting that invitation, an exchange under way ends with the
//! approver's Cancel and signs nothing, an admission whose grant is signed
//! completes, and a newer invitation is never touched.
#![cfg(feature = "iroh")]

use frasil::{Device, Error, Level, Options, Space, Storage};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::oneshot;

const DEADLINE: Duration = Duration::from_secs(60);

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
