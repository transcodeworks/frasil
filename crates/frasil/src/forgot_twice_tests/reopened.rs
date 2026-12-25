//! A device that forgot under a checkpoint that follows another dropped
//! the earlier checkpoint and keeps its envelope. That checkpoint is a
//! dropped parent of the events kept after it (roster.md, 3.15.6, "What
//! must be kept"; events.md, 3.2 Placement and order): opened again, the
//! device places them on it, opens what is sealed under its rotation with
//! the secrets it kept (at-rest.md, "Forgetting before a checkpoint"), and
//! reads what it read; and it cites what others wrote after it.

use super::{Scene, WITH_HISTORY, text, write};
use crate::CheckpointPolicy;
use crate::advanced::{AdapterRegistry, Engine};
use crate::at_rest::Batch;
use frasil_events::EventId;
use frasil_space::HistoryMode;
use frasil_store::Table;

impl Scene {
    /// Alice's device is opened again from its store.
    pub(super) async fn alice_reopens(&mut self) {
        let (platform, sealed) = &self.alices;
        let alice = Engine::open(
            platform.clone(),
            sealed,
            &[1; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        alice.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        self.alice = alice;
        self.agree().await;
    }

    /// The checkpoints Carol keeps the envelope of.
    async fn carols_envelopes(&self) -> Vec<EventId> {
        self.carol
            .read(&self.space, |replica| {
                let log = replica.log().expect("a log");
                log.kept_envelopes().map(frasil_events::Event::id).collect()
            })
            .await
            .unwrap()
    }
}

/// One forgetting under the second checkpoint, or a later one, with and
/// without a unit of Carol's between the checkpoints or after the
/// forgetting; then her device is opened again, once or twice, and writes.
#[tokio::test]
async fn a_device_that_forgot_under_a_second_checkpoint_opens_again() {
    for steps in [
        "kkfow",
        "kkfoow",
        "kwkfow",
        "kkfwow",
        "kkkfow",
        "kwkwkfowow",
    ] {
        let mut scene = Scene::new(WITH_HISTORY, false).await;
        scene.run(steps).await;
    }
}

/// Two forgettings, the second under a checkpoint that follows the first's:
/// opened again after each, and after the second alone.
#[tokio::test]
async fn a_device_that_forgot_twice_opens_again() {
    for steps in ["kfkfow", "kfokfow", "kfwkfowkfow"] {
        let mut scene = Scene::new(WITH_HISTORY, false).await;
        scene.run(steps).await;
    }
}

/// Carol was admitted "from now on", and started from a checkpoint.
#[tokio::test]
async fn a_newcomer_that_forgot_under_a_second_checkpoint_opens_again() {
    let mut scene = Scene::new(HistoryMode::FromNowOn, false).await;
    scene.run("kkfow").await;
}

/// Carol administers and voted for each checkpoint.
#[tokio::test]
async fn an_administrator_that_forgot_under_a_second_checkpoint_opens_again() {
    let mut scene = Scene::new(WITH_HISTORY, true).await;
    scene.run("kkfow").await;
}

/// Alice, who signed the checkpoints, forgets under the second and opens
/// again: she reads what she read, and takes in what Carol writes. Then
/// both forget, and both open again.
#[tokio::test]
async fn the_signer_that_forgot_under_a_second_checkpoint_opens_again() {
    let mut scene = Scene::new(WITH_HISTORY, false).await;
    scene.run("kka").await;
    scene.alice_reopens().await;
    scene.run("w").await;
    scene.alice_reopens().await;
    scene.run("w").await;
    let mut scene = Scene::new(WITH_HISTORY, false).await;
    scene.run("kkaf").await;
    scene.alice_reopens().await;
    scene.run("oww").await;
}

/// A store that keeps the earlier checkpoint's envelope and no `dropped`
/// record of it: the device drops it as it opens, without a height, and
/// reads what it read.
#[tokio::test]
async fn a_store_without_the_dropped_record_of_a_kept_envelope_opens() {
    for steps in ["kkf", "kwkf", "kkfw"] {
        let mut scene = Scene::new(WITH_HISTORY, false).await;
        scene.run(steps).await;
        let envelopes = scene.carols_envelopes().await;
        assert!(!envelopes.is_empty(), "Carol keeps an envelope");
        {
            let mut state = scene.carol.lock().await;
            let mut batch = Batch::default();
            for id in &envelopes {
                state
                    .vault
                    .delete(&mut batch, &scene.space.0, Table::Dropped, &id.0);
            }
            state.vault.commit(batch).await.unwrap();
        }
        scene.run("owow").await;
    }
}

/// After forgetting under a second checkpoint, without opening again, the
/// unit Carol writes cites what Alice wrote last: an event whose parent is
/// the earlier checkpoint, and what follows it, is one she may cite
/// (events.md, 3.4 Accepted in full, and what is cited).
#[tokio::test]
async fn a_device_that_forgot_under_a_second_checkpoint_cites_what_others_wrote() {
    let mut scene = Scene::new(WITH_HISTORY, false).await;
    scene.run("kkf").await;
    let alices_last = scene
        .alice
        .read(&scene.space, |replica| {
            let log = replica.log().expect("a log");
            log.latest(&scene.alice.device_id()).expect("Alice wrote")
        })
        .await
        .unwrap();
    let unit = write(&scene.carol, scene.space, &scene.hers, " c")
        .await
        .expect("Carol writes");
    scene.expected.1.push_str(" c");
    let parents = scene
        .carol
        .read(&scene.space, |replica| {
            let log = replica.log().expect("a log");
            log.event(unit).expect("the unit").parents().to_vec()
        })
        .await
        .unwrap();
    assert!(
        parents.contains(&alices_last),
        "Carol cites Alice's last unit"
    );
    scene.exchange().await;
    scene.agree().await;
    assert_eq!(
        text(&scene.alice, scene.space, &scene.hers).await,
        scene.expected.1
    );
}
