//! An administrator's first event after the kept checkpoint follows a
//! checkpoint that administrator proposed itself, when it signed nothing
//! between the two: its `prev` is then a checkpoint a device that forgot
//! dropped and keeps the envelope of. The cuts check reads what that
//! envelope declares and takes the parent for the checkpoint it is
//! (roster.md, 3.15.6, "Dropped parents"; events.md, 3.11 Cuts), so the
//! event is judged, counts as its author's vote (roster.md, 3.15.4 Votes
//! and effect), and the checkpoint after it is valid at that device.

use super::{Scene, WITH_HISTORY};
use crate::advanced::Engine;

impl Scene {
    /// Carol's second checkpoint, then Alice's third, which Carol votes for
    /// with nothing of hers between: her vote's `prev` is her checkpoint.
    async fn a_vote_after_its_authors_own_checkpoint() -> Self {
        let mut scene = Self::new(WITH_HISTORY, true).await;
        scene.run("k").await;
        scene.carol_checkpoints().await;
        scene.run("k").await;
        scene
    }

    /// `device` accepts in full every event it holds: none is held pending.
    async fn judges_everything(&self, device: &Engine) {
        let held = device
            .read(&self.space, |replica| {
                let log = replica.log().expect("a log");
                log.canonical()
                    .into_iter()
                    .filter(|id| !replica.accepted(id))
                    .map(|id| (id, replica.status(&id).copied()))
                    .collect::<Vec<_>>()
            })
            .await
            .unwrap();
        assert!(held.is_empty(), "no event is held: {held:?}");
    }
}

/// Carol forgets under the third checkpoint: she judges her own vote for
/// it, cites what follows it, and proposes the fourth.
#[tokio::test]
async fn an_administrator_whose_vote_follows_its_own_checkpoint_proposes_after_forgetting() {
    let mut scene = Scene::a_vote_after_its_authors_own_checkpoint().await;
    scene.run("f").await;
    scene.judges_everything(&scene.carol).await;
    scene.carol_checkpoints().await;
    scene.run("w").await;
}

/// Alice forgets under the third checkpoint, hers: she judges Carol's
/// vote, and her fourth checkpoint takes effect, her device opened again
/// before it or not.
#[tokio::test]
async fn a_device_that_forgot_judges_a_vote_that_follows_its_authors_own_checkpoint() {
    for reopens in [false, true] {
        let mut scene = Scene::a_vote_after_its_authors_own_checkpoint().await;
        scene.run("a").await;
        scene.judges_everything(&scene.alice).await;
        if reopens {
            scene.alice_reopens().await;
            scene.judges_everything(&scene.alice).await;
        }
        scene.run("kw").await;
    }
}

/// Carol forgets and her device is opened again: it holds no earlier
/// judgement of the third checkpoint's votes, counts her vote from what it
/// keeps, judges Alice's fourth checkpoint valid and votes for it.
#[tokio::test]
async fn a_device_opened_again_votes_for_the_checkpoint_after_such_a_vote() {
    let mut scene = Scene::a_vote_after_its_authors_own_checkpoint().await;
    scene.run("fo").await;
    scene.judges_everything(&scene.carol).await;
    scene.run("kw").await;
    scene.carol_checkpoints().await;
}
