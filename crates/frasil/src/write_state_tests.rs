//! What [`Engine::write_state`] answers, against what an edit does: the
//! helper every scene that reaches a write state checks it with.

use crate::advanced::Engine;
use crate::{Result, WriteState};
use frasil_events::EventId;
use std::future::Future;

/// Reads `engine`'s write state in `space` and its write readiness, then
/// makes the trial edit `trial`, and checks that the three agree: the
/// device is write-ready exactly while the state is not
/// [`WriteState::Waiting`], and the edit goes through exactly when the
/// state is [`WriteState::Ready`]. Returns the state read.
pub(crate) async fn agrees<T>(
    engine: &Engine,
    space: EventId,
    trial: impl Future<Output = Result<T>>,
) -> WriteState {
    let state = engine
        .write_state(&space)
        .await
        .expect("a space of its own");
    let ready = engine.may_write(&space).await;
    assert_eq!(ready, !state.is_waiting(), "{state:?}: write-ready {ready}");
    let wrote = trial.await.map(|_| ());
    assert_eq!(
        state == WriteState::Ready,
        wrote.is_ok(),
        "{state:?}, and the edit gave {wrote:?}"
    );
    state
}
