//! An administrator that forgot under a checkpoint that follows another
//! proposes the next one, opened again or not: its skeleton cut cites the
//! skeleton events after the earlier checkpoint, the other
//! administrators' votes for the last cut among them (peers.md, "Skeleton
//! cuts"), and counts its epoch from its kept checkpoint's cut (roster.md,
//! 3.15.7 Clients, "Proposing").

use super::{Scene, WITH_HISTORY};

/// Carol administers and did not sign the checkpoints: she forgets under
/// the second and proposes the third, then again after her device is
/// opened again, and after a second forgetting.
#[tokio::test]
async fn an_administrator_that_forgot_under_a_second_checkpoint_proposes() {
    let mut scene = Scene::new(WITH_HISTORY, true).await;
    scene.run("kkf").await;
    scene.carol_checkpoints().await;
    scene.run("ow").await;
    scene.carol_checkpoints().await;
    scene.run("f").await;
    scene.carol_checkpoints().await;
    scene.run("w").await;
}

/// The same, her device opened again before she proposes.
#[tokio::test]
async fn an_administrator_opened_again_after_forgetting_proposes() {
    let mut scene = Scene::new(WITH_HISTORY, true).await;
    scene.run("kkfo").await;
    scene.carol_checkpoints().await;
    scene.run("w").await;
}

/// Alice, who signed the checkpoints, forgets under the second, is opened
/// again and proposes the third.
#[tokio::test]
async fn the_signer_opened_again_after_forgetting_proposes() {
    let mut scene = Scene::new(WITH_HISTORY, false).await;
    scene.run("kka").await;
    scene.alice_reopens().await;
    scene.run("kwkw").await;
}
