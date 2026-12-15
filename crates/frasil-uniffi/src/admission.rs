//! Admitting a device into a space over a nearby connection: one device
//! invites, the other joins by the invitation's text, and both people
//! compare an admission code (admission.md, "Nearby pairing").

use crate::cancel::{cancelled, flag_of, raised, run_while_awaited};
use crate::{Cancellation, Device, FrasilError, Result, Space, run};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::oneshot;

/// How long a listener has to answer: `admission_code_lifetime`
/// (overview.md, "Every timer"), which the newcomer counts from the moment
/// it asks. Past it the inviting device refuses the admission as `Expired`
/// whatever the people answer.
const CONFIRM_WITHIN: Duration = Duration::from_secs(900);

/// Asks this device's person whether an admission goes on.
#[uniffi::export(with_foreign)]
pub trait AdmissionListener: Send + Sync {
    /// Both screens show the six-digit `code`, and `name` is what the
    /// other device calls itself: `true` when this device's person saw
    /// that code on both. `false` refuses the admission, and so does a
    /// listener that throws.
    ///
    /// It is called once, on a thread started for it, and may wait there
    /// for the person's answer. The admission waits at most 15 minutes,
    /// the life of an admission code, and counts no answer by then as
    /// `false`. When the call that gave the listener ends first, because
    /// it was cancelled or the time passed, or the application calls
    /// `Invitation.cancel()` while it is asked, the answer counts for
    /// nothing and nothing waits for it: take the question off the screen
    /// and return, since the thread is the listener's until it does.
    fn confirm(&self, code: String, name: String) -> Result<bool>;
}

/// Asks `listener` on a thread of its own, for at most `within`: `false`
/// for no answer by then, for a listener that failed, and when no thread
/// could be started. Dropping the future stops the wait. The thread is not
/// one of the runtime's: a listener that never answers holds none of the
/// threads the device works on.
async fn confirmed(
    listener: Arc<dyn AdmissionListener>,
    code: String,
    name: String,
    within: Duration,
) -> bool {
    let (answer, answered) = oneshot::channel();
    let asking = std::thread::Builder::new()
        .name("frasil-admission".into())
        .spawn(move || {
            let confirmed = matches!(listener.confirm(code, name), Ok(true));
            // Nothing waits for an answer that comes too late.
            let _ = answer.send(confirmed);
        });
    if asking.is_err() {
        return false;
    }
    tokio::select! {
        biased;
        () = tokio::time::sleep(within) => false,
        // A listener that panicked gave no answer.
        answer = answered => answer.unwrap_or(false),
    }
}

/// The level of a nearby admission by its name. Nearby admission carries
/// no rank, so it admits at most `write` (roster.md, 2.3 Changes,
/// "Ranks").
fn nearby_level(name: &str) -> Result<frasil::Level> {
    match frasil::Level::from_name(name) {
        Some(level) if level != frasil::Level::Administer => Ok(level),
        _ => Err(FrasilError::Failed {
            reason: "the level of a nearby admission is read or write; to make the newcomer \
                     an administrator, admit it at write, then raise it at a rank"
                .into(),
        }),
    }
}

/// A history mode by its name: `with-history` or `from-now-on`.
fn history_mode(name: &str) -> Result<frasil::HistoryMode> {
    match name {
        "with-history" => Ok(frasil::HistoryMode::WithHistory),
        "from-now-on" => Ok(frasil::HistoryMode::FromNowOn),
        _ => Err(FrasilError::Failed {
            reason: "history is with-history or from-now-on".into(),
        }),
    }
}

/// Where an invitation stands.
enum Stage {
    /// Hosted, and no call has waited for its newcomer.
    Hosted(frasil::Invitation),
    /// A call waits for its newcomer.
    Waiting,
    /// A call waited until the admission ended, admitted or refused.
    Ended,
    /// The call that waited was cancelled, which cancelled the invitation.
    Abandoned,
}

impl Stage {
    /// Why an invitation at this stage cannot be waited for.
    fn spent(&self) -> FrasilError {
        FrasilError::Failed {
            reason: match self {
                Self::Hosted(_) | Self::Waiting => {
                    "another call is waiting for this invitation's newcomer"
                }
                Self::Ended => {
                    "the invitation is spent: its admission ended, and an invitation admits \
                     one newcomer; invite again"
                }
                Self::Abandoned => {
                    "the invitation is spent: the call that waited for its newcomer was \
                     cancelled, which cancelled the invitation; invite again"
                }
            }
            .into(),
        }
    }
}

/// Cancels an invitation when the call that waits for its newcomer ends
/// before the admission does.
struct Wait {
    stage: Arc<Mutex<Stage>>,
    canceller: frasil::InvitationCanceller,
    ended: bool,
}

impl Wait {
    /// The admission ended while the call waited.
    fn end(&mut self) {
        self.ended = true;
        *self.stage.lock().unwrap_or_else(PoisonError::into_inner) = Stage::Ended;
    }
}

impl Drop for Wait {
    fn drop(&mut self) {
        if !self.ended {
            *self.stage.lock().unwrap_or_else(PoisonError::into_inner) = Stage::Abandoned;
            self.canceller.cancel();
        }
    }
}

/// An invitation into a space, waiting for its newcomer.
#[derive(uniffi::Object)]
pub struct Invitation {
    text: String,
    stage: Arc<Mutex<Stage>>,
    canceller: frasil::InvitationCanceller,
}

#[uniffi::export(async_runtime = "tokio")]
impl Invitation {
    /// The text the newcomer enters in `Device::join`: show it, or a QR
    /// code of it, or send it to the person invited. It names nothing of
    /// the space and admits no one by itself; whoever reads it learns the
    /// addresses this device listens on.
    pub fn text(&self) -> String {
        self.text.clone()
    }

    /// Cancels the invitation: this device stops hosting it, and admits
    /// no one by it. A newcomer that comes later is not served by it;
    /// every invitation of this device has the same text, so a later
    /// invitation, while it is hosted, serves a newcomer that holds this
    /// one's. A newcomer whose exchange has not reached the code is
    /// disconnected at once, no code shown, and its `join` fails with a
    /// connection error. One whose code is shown, while this device's
    /// listener is asked, is sent a Cancel, and its `join` fails with
    /// `Cancelled`. Nothing is signed. Once the listener has said `true`,
    /// the admission goes ahead and cancelling has no effect; until then,
    /// a call waiting in `admitted` fails with `Cancelled` at once.
    ///
    /// Dropping or releasing the invitation does not cancel it: the device
    /// goes on hosting it until a newcomer is admitted or another
    /// invitation replaces it. Cancelling an invitation that has ended or
    /// been replaced does nothing, and leaves the newer one hosted; it may
    /// be called more than once, and after the device shut down.
    pub fn cancel(&self) {
        self.canceller.cancel();
    }

    /// Waits until the newcomer is admitted, however long one takes to
    /// come: only the comparison of the code has a time limit, 15 minutes
    /// from the newcomer's asking. It fails when either person did not
    /// confirm the code, when the connection fails, and with `Cancelled`
    /// once `cancel` withdrew the invitation.
    ///
    /// Cancelling the call cancels the invitation, as `cancel` does:
    /// `cancellation` cancelled, or the caller no longer waiting, as a
    /// cancelled coroutine. The call fails, a listener being asked is
    /// waited for no longer, and the newcomer, if one came, is treated as
    /// `cancel` says.
    ///
    /// An invitation is waited for once. A second call fails and says
    /// why: the invitation is spent, because its admission ended or
    /// because the first call was cancelled; invite again.
    #[uniffi::method(default(cancellation = None))]
    pub async fn admitted(&self, cancellation: Option<Arc<Cancellation>>) -> Result<()> {
        let hosted = {
            let mut stage = self.stage.lock().unwrap_or_else(PoisonError::into_inner);
            match std::mem::replace(&mut *stage, Stage::Waiting) {
                Stage::Hosted(hosted) => hosted,
                other => {
                    let spent = other.spent();
                    *stage = other;
                    return Err(spent);
                }
            }
        };
        let mut wait = Wait {
            stage: self.stage.clone(),
            canceller: self.canceller.clone(),
            ended: false,
        };
        let mut cancel = flag_of(cancellation.as_ref());
        run_while_awaited(async move {
            tokio::select! {
                biased;
                () = raised(cancel.as_mut()) => Err(cancelled("the admission")),
                admitted = hosted.admitted() => {
                    wait.end();
                    Ok(admitted?)
                }
            }
        })
        .await
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl Space {
    /// Invites a device into the space at `level`: `read` or `write`. A
    /// nearby admission makes no administrator: admit the newcomer at
    /// `write`, then `raise` it at a rank. The invitation's text goes to
    /// the newcomer, whose person enters it in `Device::join`; `name` is
    /// what the newcomer's screen shows for this device, and `listener` is
    /// asked whether this device's person saw the same admission code on
    /// both screens. The newcomer is admitted with history: it reads what
    /// the space held before. `inviteWith`, `invite_with` in Rust, admits
    /// it from now on when asked. A device hosts one
    /// invitation at a time; a new one replaces the last. It fails unless
    /// this device administers the space.
    pub async fn invite(
        &self,
        level: String,
        name: String,
        listener: Arc<dyn AdmissionListener>,
    ) -> Result<Arc<Invitation>> {
        self.invite_with(level, "with-history".into(), name, listener)
            .await
    }

    /// `invite`, admitting the newcomer with `history`: `with-history`, or
    /// `from-now-on` for a newcomer that must not read the past, which
    /// then reads only what is written after its admission. One admitted
    /// from now on starts from a snapshot of the space, and a document a
    /// member edits concurrently with the admission can stop updating on
    /// it. It fails for any other `history`, as `invite` does.
    pub async fn invite_with(
        &self,
        level: String,
        history: String,
        name: String,
        listener: Arc<dyn AdmissionListener>,
    ) -> Result<Arc<Invitation>> {
        let level = nearby_level(&level)?;
        let history = history_mode(&history)?;
        let space = self.inner.clone();
        let invitation = run(async move {
            space
                .invite_with(level, history, &name, move |code, newcomer| {
                    confirmed(listener, code, newcomer, CONFIRM_WITHIN)
                })
                .await
        })
        .await?;
        Ok(Arc::new(Invitation {
            text: invitation.text().to_owned(),
            canceller: invitation.canceller(),
            stage: Arc::new(Mutex::new(Stage::Hosted(invitation))),
        }))
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl Device {
    /// Joins a space by the text of an invitation another device shows.
    /// `name` is what the other screen shows for this device, and
    /// `listener` is asked whether this device's person saw the same
    /// admission code on both screens, within 15 minutes of this call's
    /// asking the other device. It fails for text that is no invitation;
    /// with `Mismatch` when this device's person did not confirm the code;
    /// with `Cancelled` when the other device's person did not confirm it,
    /// or the other device cancelled the invitation while the code was
    /// shown, which this device cannot tell apart; and when the other
    /// device is not reachable or closes the connection, as it does when
    /// it cancels the invitation before the code is shown.
    ///
    /// Cancelling it abandons the admission: `cancellation` cancelled, or
    /// the caller no longer waiting, as a cancelled coroutine. The call
    /// fails, its work stops where it stands, and a listener being asked
    /// is waited for no longer. The device has joined nothing.
    #[uniffi::method(default(cancellation = None))]
    pub async fn join(
        &self,
        invitation: String,
        name: String,
        listener: Arc<dyn AdmissionListener>,
        cancellation: Option<Arc<Cancellation>>,
    ) -> Result<Arc<Space>> {
        let device = self.inner.clone();
        let mut cancel = flag_of(cancellation.as_ref());
        let space = run_while_awaited(async move {
            tokio::select! {
                biased;
                () = raised(cancel.as_mut()) => Err(cancelled("the admission")),
                joined = device.join(&invitation, &name, move |code, host| {
                    confirmed(listener, code, host, CONFIRM_WITHIN)
                }) => Ok(joined?),
            }
        })
        .await?;
        Ok(self.space_of(space))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AdmissionListener, CONFIRM_WITHIN, Invitation, confirmed, history_mode, nearby_level,
    };
    use crate::{Cancellation, Device, DeviceOptions, FrasilError, Result, Space};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    /// A listener that notes what it is shown, waits until it is released,
    /// then gives its answer.
    struct Asked {
        answer: Result<bool>,
        state: Mutex<State>,
        changed: Condvar,
    }

    #[derive(Default)]
    struct State {
        shown: Option<(String, String)>,
        released: bool,
        returned: bool,
    }

    impl Asked {
        /// A listener that answers `answer` as soon as it is asked.
        fn answering(answer: bool) -> Arc<Self> {
            let asked = Self::held(Ok(answer));
            asked.release();
            asked
        }

        /// A listener that waits for [`release`](Self::release).
        fn held(answer: Result<bool>) -> Arc<Self> {
            Arc::new(Self {
                answer,
                state: Mutex::default(),
                changed: Condvar::new(),
            })
        }

        fn release(&self) {
            self.state.lock().unwrap().released = true;
            self.changed.notify_all();
        }

        /// Waits until `check` holds of the listener.
        fn until(&self, check: impl Fn(&State) -> bool) {
            let state = self.state.lock().unwrap();
            let (_state, timed_out) = self
                .changed
                .wait_timeout_while(state, Duration::from_secs(30), |state| !check(state))
                .unwrap();
            assert!(!timed_out.timed_out(), "the listener was not asked in time");
        }

        /// The code and the name the listener was shown, once it is asked.
        async fn shown(self: &Arc<Self>) -> (String, String) {
            let asked = self.clone();
            tokio::task::spawn_blocking(move || {
                asked.until(|state| state.shown.is_some());
                asked.state.lock().unwrap().shown.clone().unwrap()
            })
            .await
            .unwrap()
        }

        /// Waits until the listener's thread has its answer back.
        async fn returned(self: &Arc<Self>) {
            let asked = self.clone();
            tokio::task::spawn_blocking(move || asked.until(|state| state.returned))
                .await
                .unwrap();
        }
    }

    impl AdmissionListener for Asked {
        fn confirm(&self, code: String, name: String) -> Result<bool> {
            let mut state = self.state.lock().unwrap();
            state.shown = Some((code, name));
            self.changed.notify_all();
            let mut state = self
                .changed
                .wait_while(state, |state| !state.released)
                .unwrap();
            state.returned = true;
            self.changed.notify_all();
            self.answer.clone()
        }
    }

    fn says(error: &FrasilError, part: &str) -> bool {
        error.to_string().contains(part)
    }

    async fn device(key: u8) -> Arc<Device> {
        let options = DeviceOptions {
            blob_cache: None,
            keep_all_blobs: false,
            loopback: true,
            welcome_policy: None,
        };
        Device::open_in_memory(vec![key; 32], Some(options))
            .await
            .unwrap()
    }

    /// The names of the levels a nearby admission grants, and the refusal
    /// of every other, which says what to do instead.
    #[test]
    fn a_nearby_admission_grants_read_or_write() {
        assert_eq!(nearby_level("read"), Ok(frasil::Level::Read));
        assert_eq!(nearby_level("write"), Ok(frasil::Level::Write));
        for refused in ["administer", "Write", "", "owner"] {
            let error = nearby_level(refused).unwrap_err();
            assert!(says(&error, "read or write"), "{error}");
            assert!(says(&error, "raise"), "{error}");
        }
    }

    /// The names of the history modes, and the refusal of every other.
    #[test]
    fn a_history_mode_is_with_history_or_from_now_on() {
        assert_eq!(
            history_mode("with-history"),
            Ok(frasil::HistoryMode::WithHistory)
        );
        assert_eq!(
            history_mode("from-now-on"),
            Ok(frasil::HistoryMode::FromNowOn)
        );
        for refused in ["", "With-History", "history", "from now on"] {
            let error = history_mode(refused).unwrap_err();
            assert!(says(&error, "with-history or from-now-on"), "{error}");
        }
    }

    /// `invite_with` hosts an invitation in either mode, and refuses a
    /// mode it does not name before anything is hosted.
    #[tokio::test]
    async fn an_invitation_names_its_history_mode() {
        let host = device(2).await;
        let space = host.create_space().await.unwrap();
        for history in ["from-now-on", "with-history"] {
            let invitation = space
                .invite_with(
                    "read".into(),
                    history.into(),
                    "host".into(),
                    Asked::answering(true),
                )
                .await
                .unwrap();
            invitation.cancel();
        }
        let refused = space
            .invite_with(
                "read".into(),
                "everything".into(),
                "host".into(),
                Asked::answering(true),
            )
            .await;
        assert!(refused.is_err_and(|error| says(&error, "with-history or from-now-on")));
        host.shutdown().await.unwrap();
    }

    /// The history of the grant `host`'s roster of `space` holds for
    /// `newcomer`.
    async fn granted_history(
        host: &Device,
        space: &Space,
        newcomer: &Device,
    ) -> Option<frasil::HistoryMode> {
        let engine = host.inner.engine();
        let event = engine
            .spaces()
            .await
            .into_iter()
            .find(|event| event.0 == *space.inner.id().as_bytes())?;
        let device = *newcomer.inner.id().as_bytes();
        engine
            .read(&event, |replica| {
                replica
                    .roster()
                    .members_in()
                    .find(|(member, _)| member.id == device)
                    .map(|(_, state)| state.history)
            })
            .await
            .ok()
            .flatten()
    }

    /// `newcomer` pairs with `invitation`, both persons confirming.
    async fn pairs(newcomer: &Arc<Device>, invitation: Arc<Invitation>) {
        let joining = tokio::spawn({
            let (newcomer, text) = (newcomer.clone(), invitation.text());
            async move {
                newcomer
                    .join(text, "newcomer".into(), Asked::answering(true), None)
                    .await
            }
        });
        invitation.admitted(None).await.unwrap();
        joining.await.unwrap().unwrap();
    }

    /// `invite` admits with history, and `invite_with` with `from-now-on`
    /// from now on: each grant says so in the host's roster.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_invitation_admits_with_history_unless_asked_from_now_on() {
        let host = device(61).await;
        let space = host.create_space().await.unwrap();
        let by_default = device(62).await;
        let invitation = space
            .invite("write".into(), "host".into(), Asked::answering(true))
            .await
            .unwrap();
        pairs(&by_default, invitation).await;
        assert_eq!(
            granted_history(&host, &space, &by_default).await,
            Some(frasil::HistoryMode::WithHistory)
        );
        let from_now_on = device(63).await;
        let invitation = space
            .invite_with(
                "write".into(),
                "from-now-on".into(),
                "host".into(),
                Asked::answering(true),
            )
            .await
            .unwrap();
        pairs(&from_now_on, invitation).await;
        assert_eq!(
            granted_history(&host, &space, &from_now_on).await,
            Some(frasil::HistoryMode::FromNowOn)
        );
        for device in [by_default, from_now_on, host] {
            device.shutdown().await.unwrap();
        }
    }

    /// An invitation at `administer` is refused before anything is hosted.
    #[tokio::test]
    async fn an_invitation_to_administer_is_refused() {
        let host = device(1).await;
        let space = host.create_space().await.unwrap();
        let invited = space
            .invite("administer".into(), "host".into(), Asked::answering(true))
            .await;
        assert!(invited.is_err_and(|error| says(&error, "read or write")));
        host.shutdown().await.unwrap();
    }

    /// A listener's answer counts; one that fails, and one that does not
    /// answer in time, refuse, and nothing waits for the listener after
    /// that.
    #[tokio::test]
    async fn a_listener_that_fails_or_does_not_answer_refuses() {
        let ask = |listener: Arc<Asked>, within| {
            confirmed(listener, "123456".into(), "other".into(), within)
        };
        assert!(ask(Asked::answering(true), CONFIRM_WITHIN).await);
        assert!(!ask(Asked::answering(false), CONFIRM_WITHIN).await);
        let failing = Asked::held(Err(FrasilError::Failed {
            reason: "the screen is gone".into(),
        }));
        failing.release();
        assert!(!ask(failing, CONFIRM_WITHIN).await);

        // No answer in time: refused, with the listener still asked.
        let slow = Asked::held(Ok(true));
        assert!(!ask(slow.clone(), Duration::from_millis(20)).await);
        assert_eq!(slow.shown().await.0, "123456");
        slow.release();
        slow.returned().await;

        // Dropped while the listener is asked: nothing waits for it.
        let parked = Asked::held(Ok(true));
        let asking = tokio::spawn(ask(parked.clone(), CONFIRM_WITHIN));
        parked.shown().await;
        asking.abort();
        assert!(asking.await.is_err_and(|ended| ended.is_cancelled()));
        parked.release();
        parked.returned().await;
    }

    /// A join whose listener never answers ends when it is cancelled and
    /// when its caller stops waiting, and the device joins nothing; the
    /// same device then joins by a new invitation.
    #[tokio::test]
    async fn a_join_is_abandoned_while_its_listener_is_asked() {
        let host = device(11).await;
        let newcomer = device(12).await;
        let space = host.create_space().await.unwrap();

        // Cancelled by its cancellation. The inviting device's person does
        // not answer here: a device that confirmed has granted, whatever
        // the newcomer does after, and one that answers no ends the join
        // with its Cancel, which the newcomer reads while its person is
        // asked.
        let hosts = Asked::held(Ok(false));
        let invitation = space
            .invite("write".into(), "host".into(), hosts.clone())
            .await
            .unwrap();
        let parked = Asked::held(Ok(true));
        let cancellation = Cancellation::new();
        let joining = tokio::spawn({
            let (newcomer, listener, text) = (newcomer.clone(), parked.clone(), invitation.text());
            let cancellation = cancellation.clone();
            async move {
                newcomer
                    .join(text, "newcomer".into(), listener, Some(cancellation))
                    .await
            }
        });
        let (code, name) = parked.shown().await;
        assert_eq!((code.len(), name.as_str()), (6, "host"));
        hosts.shown().await;
        cancellation.cancel();
        let joined = tokio::time::timeout(Duration::from_secs(30), joining)
            .await
            .expect("a cancelled join ends")
            .unwrap();
        assert!(joined.is_err_and(|error| says(&error, "the admission was cancelled")));
        assert!(newcomer.spaces().await.is_empty());
        parked.release();
        parked.returned().await;
        hosts.release();
        hosts.returned().await;

        // Abandoned by its caller, as a cancelled coroutine does.
        let hosts = Asked::held(Ok(false));
        let invitation = space
            .invite("write".into(), "host".into(), hosts.clone())
            .await
            .unwrap();
        let parked = Asked::held(Ok(true));
        let joining = tokio::spawn({
            let (newcomer, listener, text) = (newcomer.clone(), parked.clone(), invitation.text());
            async move { newcomer.join(text, "newcomer".into(), listener, None).await }
        });
        parked.shown().await;
        hosts.shown().await;
        joining.abort();
        assert!(joining.await.is_err_and(|ended| ended.is_cancelled()));
        // The listener's answer goes nowhere: nothing is joined by it.
        parked.release();
        parked.returned().await;
        assert!(newcomer.spaces().await.is_empty());
        hosts.release();
        hosts.returned().await;

        // A join given a cancellation that was cancelled fails at once.
        let joined = newcomer
            .join(
                invitation.text(),
                "newcomer".into(),
                Asked::answering(true),
                Some(cancellation),
            )
            .await;
        assert!(joined.is_err_and(|error| says(&error, "cancelled")));

        let invitation = space
            .invite("write".into(), "host".into(), Asked::answering(true))
            .await
            .unwrap();
        let joined = newcomer
            .join(
                invitation.text(),
                "newcomer".into(),
                Asked::answering(true),
                None,
            )
            .await
            .unwrap();
        invitation.admitted(None).await.unwrap();
        assert_eq!(joined.id(), space.id());
        newcomer.shutdown().await.unwrap();
        host.shutdown().await.unwrap();
    }

    /// A cancelled invitation ends the call that waits for its newcomer,
    /// sends a newcomer whose code is shown a Cancel, and admits no one;
    /// cancelling again, and after the device shut down, does nothing.
    #[tokio::test]
    async fn a_cancelled_invitation_admits_no_one() {
        let host = device(31).await;
        let newcomer = device(32).await;
        let space = host.create_space().await.unwrap();

        // Cancelled while nobody has come.
        let invitation = space
            .invite("write".into(), "host".into(), Asked::answering(true))
            .await
            .unwrap();
        let waiting = tokio::spawn({
            let invitation = invitation.clone();
            async move { invitation.admitted(None).await }
        });
        invitation.cancel();
        let waited = waiting.await.unwrap().unwrap_err();
        assert!(says(&waited, "Cancelled"), "{waited}");
        let joined = newcomer
            .join(
                invitation.text(),
                "newcomer".into(),
                Asked::answering(true),
                None,
            )
            .await;
        assert!(joined.is_err());

        // Cancelled while the inviting device's listener is asked.
        let parked = Asked::held(Ok(true));
        let invitation = space
            .invite("write".into(), "host".into(), parked.clone())
            .await
            .unwrap();
        let joining = tokio::spawn({
            let (newcomer, text) = (newcomer.clone(), invitation.text());
            async move {
                newcomer
                    .join(text, "newcomer".into(), Asked::answering(true), None)
                    .await
            }
        });
        parked.shown().await;
        invitation.cancel();
        invitation.cancel();
        let joined = tokio::time::timeout(Duration::from_secs(30), joining)
            .await
            .expect("the newcomer is sent a Cancel")
            .unwrap();
        assert!(
            joined.is_err_and(|error| says(&error, "Cancelled")),
            "the newcomer reads the Cancel"
        );
        let waited = invitation.admitted(None).await.unwrap_err();
        assert!(says(&waited, "Cancelled"), "{waited}");
        assert!(newcomer.spaces().await.is_empty());
        assert_eq!(space.members().await.unwrap().len(), 1);
        parked.release();
        parked.returned().await;
        newcomer.shutdown().await.unwrap();
        host.shutdown().await.unwrap();
        invitation.cancel();
    }

    /// A wait cancelled before anyone came cancels the invitation: the
    /// next newcomer is not served, and no code is shown to its person.
    #[tokio::test]
    async fn a_cancelled_wait_serves_no_later_newcomer() {
        let host = device(41).await;
        let newcomer = device(42).await;
        let space = host.create_space().await.unwrap();
        let invitation = space
            .invite("write".into(), "host".into(), Asked::answering(true))
            .await
            .unwrap();
        let cancellation = Cancellation::new();
        cancellation.cancel();
        assert!(invitation.admitted(Some(cancellation)).await.is_err());
        let asked = Asked::answering(true);
        let joined = tokio::time::timeout(
            Duration::from_secs(30),
            newcomer.join(invitation.text(), "newcomer".into(), asked.clone(), None),
        )
        .await
        .expect("the newcomer is turned away");
        assert!(joined.is_err());
        assert!(
            asked.state.lock().unwrap().shown.is_none(),
            "the newcomer's listener is never asked"
        );
        assert!(newcomer.spaces().await.is_empty());
        assert_eq!(space.members().await.unwrap().len(), 1);
        let spent = invitation.admitted(None).await.unwrap_err();
        assert!(says(&spent, "was cancelled"), "{spent}");
        newcomer.shutdown().await.unwrap();
        host.shutdown().await.unwrap();
    }

    /// An invitation whose wait is dropped, as a cancelled coroutine drops
    /// it, is abandoned: the newcomer is refused without the inviting
    /// device's listener being waited for, and a second wait says why the
    /// invitation is spent.
    #[tokio::test]
    async fn an_invitation_is_abandoned_when_its_wait_is_dropped() {
        let host = device(21).await;
        let newcomer = device(22).await;
        let space = host.create_space().await.unwrap();
        let parked = Asked::held(Ok(true));
        let invitation = space
            .invite("write".into(), "host".into(), parked.clone())
            .await
            .unwrap();
        let waiting = tokio::spawn({
            let invitation = invitation.clone();
            async move { invitation.admitted(None).await }
        });
        let joining = tokio::spawn({
            let (newcomer, text) = (newcomer.clone(), invitation.text());
            async move {
                newcomer
                    .join(text, "newcomer".into(), Asked::answering(true), None)
                    .await
            }
        });
        // A second wait while the first waits.
        parked.shown().await;
        let second = invitation.admitted(None).await;
        assert!(second.is_err_and(|error| says(&error, "another call is waiting")));

        waiting.abort();
        assert!(waiting.await.is_err_and(|ended| ended.is_cancelled()));
        let joined = tokio::time::timeout(Duration::from_secs(30), joining)
            .await
            .expect("the newcomer is refused")
            .unwrap();
        assert!(joined.is_err());
        assert!(newcomer.spaces().await.is_empty());
        assert_eq!(space.members().await.unwrap().len(), 1);

        let spent = invitation.admitted(None).await.unwrap_err();
        assert!(says(&spent, "the invitation is spent"), "{spent}");
        assert!(says(&spent, "was cancelled"), "{spent}");
        assert!(says(&spent, "invite again"), "{spent}");
        parked.release();
        parked.returned().await;
        newcomer.shutdown().await.unwrap();
        host.shutdown().await.unwrap();
    }

    /// What a welcome listener hears.
    #[derive(Default)]
    struct Welcomes {
        held: Mutex<Vec<crate::HeldWelcome>>,
        welcomed: Mutex<Vec<String>>,
        /// Each decline settled: its space, and whether it was confirmed.
        settled: Mutex<Vec<(String, bool)>>,
    }

    impl crate::WelcomeListener for Welcomes {
        fn held(&self, welcome: crate::HeldWelcome) {
            self.held.lock().unwrap().push(welcome);
        }

        fn welcomed(&self, space: String) {
            self.welcomed.lock().unwrap().push(space);
        }

        fn decline_confirmed(&self, space: String) {
            self.settled.lock().unwrap().push((space, true));
        }

        fn decline_unconfirmed(&self, space: String) {
            self.settled.lock().unwrap().push((space, false));
        }

        fn declined_elsewhere(&self, _: String) {}
    }

    /// Waits up to a minute until `done`.
    async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
        let waited = tokio::time::timeout(Duration::from_secs(60), async {
            while !done().await {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(waited.is_ok(), "not within a minute: {what}");
    }

    /// A device opened to hold unrequested welcomes joins a space by a
    /// code, which it keeps, and is then admitted to another over the
    /// member connection: that space is held, listed by `held_welcomes`
    /// alone and heard by the listener, until the application accepts it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_unrequested_welcome_is_held_until_accepted() {
        let host = device(51).await;
        let options = DeviceOptions {
            blob_cache: None,
            keep_all_blobs: false,
            loopback: true,
            welcome_policy: Some(crate::WelcomePolicy::HoldUnrequested),
        };
        let newcomer = Device::open_in_memory(vec![52; 32], Some(options))
            .await
            .unwrap();
        let heard = Arc::new(Welcomes::default());
        let reports = newcomer.welcome_reports(heard.clone());
        let known = host.create_space().await.unwrap();
        let invitation = known
            .invite("write".into(), "host".into(), Asked::answering(true))
            .await
            .unwrap();
        let joining = tokio::spawn({
            let (newcomer, text) = (newcomer.clone(), invitation.text());
            async move {
                newcomer
                    .join(text, "newcomer".into(), Asked::answering(true), None)
                    .await
            }
        });
        invitation.admitted(None).await.unwrap();
        joining.await.unwrap().unwrap();
        assert_eq!(newcomer.spaces().await, vec![known.id()]);

        let other = host.create_space().await.unwrap();
        other
            .admit_member(known.id(), newcomer.id(), "read".into())
            .await
            .unwrap();
        until("the space held", async || {
            !newcomer.held_welcomes().await.is_empty()
        })
        .await;
        let held = newcomer.held_welcomes().await;
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].space, other.id());
        assert_eq!(held[0].granter, Some(host.id()));
        assert_eq!(held[0].level, "read");
        assert!(!held[0].unhosted);
        assert_eq!(newcomer.spaces().await, vec![known.id()]);
        until("the hold heard", async || {
            heard.held.lock().unwrap().len() == 1
        })
        .await;

        let accepted = newcomer.accept_welcome(other.id()).await.unwrap();
        assert_eq!(accepted.id(), other.id());
        assert!(newcomer.held_welcomes().await.is_empty());
        assert!(newcomer.spaces().await.contains(&other.id()));
        until("the welcome heard", async || {
            heard.welcomed.lock().unwrap().contains(&other.id())
        })
        .await;
        reports.cancel();
        newcomer.shutdown().await.unwrap();
        host.shutdown().await.unwrap();
    }
}
