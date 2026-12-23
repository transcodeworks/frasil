//! An administrator that forgot what came before a checkpoint proposes
//! the next one (roster.md, 3.15.7 Clients, "Proposing"): its skeleton cut
//! counts its epoch from the kept checkpoint's cut, which the device
//! trusts as a peer that truncated under it does (roster.md, 3.15.8,
//! "Twins and the skeleton"), and from the cuts in effect after it.

use super::{Scene, WITH_HISTORY, valid};

impl Scene {
    /// A checkpoint by Carol, who administers, takes effect at both
    /// devices: Alice votes, then Carol's pseudonym votes for its cut. Both
    /// judge it valid, and Alice writes after it.
    pub(super) async fn carol_checkpoints(&mut self) {
        let before = self.in_effect(&self.alice).await;
        let checkpoint = self
            .carol
            .propose_checkpoint(self.space)
            .await
            .expect("Carol proposes");
        self.exchange().await;
        for device in [&self.alice, &self.carol] {
            assert!(valid(device, self.space, checkpoint).await);
        }
        let _ = self.alice.acknowledge_checkpoint(self.space).await;
        self.exchange().await;
        let _ = self.carol.acknowledge_checkpoint(self.space).await;
        self.exchange().await;
        for device in [&self.alice, &self.carol] {
            let now = self.in_effect(device).await;
            assert!(
                now.is_some() && now != before,
                "the checkpoint is in effect"
            );
        }
        self.alice_writes().await;
    }
}

/// Carol administers, forgets under the first checkpoint and proposes the
/// second; then the third, without forgetting again.
#[tokio::test]
async fn an_administrator_that_forgot_proposes_the_next_checkpoint() {
    let mut scene = Scene::new(WITH_HISTORY, true).await;
    scene.run("kf").await;
    scene.carol_checkpoints().await;
    scene.carol_checkpoints().await;
    scene.run("w").await;
}

/// Carol forgot under the first checkpoint and keeps it while Alice's
/// second takes effect: she proposes the third, whose cut counts the
/// second's as in effect.
#[tokio::test]
async fn an_administrator_that_forgot_under_an_earlier_checkpoint_proposes() {
    let mut scene = Scene::new(WITH_HISTORY, true).await;
    scene.run("kfk").await;
    scene.carol_checkpoints().await;
    scene.run("w").await;
}

/// Alice, who signed the checkpoints, forgets under the first, or under
/// the second, and proposes the next.
#[tokio::test]
async fn the_signer_that_forgot_proposes_the_next_checkpoint() {
    for steps in ["kakw", "kkakw", "kakakw"] {
        let mut scene = Scene::new(WITH_HISTORY, false).await;
        scene.run(steps).await;
    }
}

/// Carol forgets under a checkpoint whose cut Alice's pseudonym has not
/// voted for yet: her proposal waits, as that of a device that kept
/// everything does, since its cut would be `CutPending` and the checkpoint
/// void (roster.md, 3.15.7 Clients, "Proposing"). Once Alice's pseudonym
/// has voted, she proposes.
#[tokio::test]
async fn an_administrator_that_forgot_waits_for_the_votes_for_the_kept_cut() {
    let mut scene = Scene::new(WITH_HISTORY, true).await;
    scene.alice.propose_checkpoint(scene.space).await.unwrap();
    scene.exchange().await;
    scene
        .carol
        .acknowledge_checkpoint(scene.space)
        .await
        .unwrap();
    scene.exchange().await;
    scene.run("f").await;
    let refused = scene.carol.propose_checkpoint(scene.space).await;
    assert!(
        matches!(refused, Err(crate::Error::NotAllowed(_))),
        "{refused:?}"
    );
    scene
        .alice
        .acknowledge_checkpoint(scene.space)
        .await
        .unwrap();
    scene.exchange().await;
    scene.carol_checkpoints().await;
    scene.run("w").await;
}
