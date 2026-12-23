//! A granted team whose grant state holds several rotations, which no
//! notice can name, and the project that grants it (keys.md, 3.12
//! Collapsing, "A grant state under a grant"): who collapses the team's
//! state, who waits for it meanwhile, what the project's answer breaks for,
//! and how collapses that cross settle.
#![cfg(feature = "adapter-loro")]

use frasil::CheckpointPolicy;
use frasil::advanced::platform::ManualClock;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::sync::Arc;

async fn device(clock: &Arc<ManualClock>) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone());
    let engine = Engine::create(platform, &[7; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device")
        .0;
    engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    engine
}

/// Every event of `space` that `from` holds, and the objects `to` then
/// lacks (a checkpoint's record among them), handed to `to`.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &object).await.unwrap();
        }
    }
}

async fn grant(by: &Engine, to: &Engine, space: EventId, level: Level, history: HistoryMode) {
    let keys = to.public_keys().clone();
    if level == Level::Administer {
        by.grant_administrator(space, keys, 10, history, Via::Code)
            .await
            .unwrap();
    } else {
        by.grant_device(space, keys, level, history, Via::Code)
            .await
            .unwrap();
    }
}

/// A team and a project that grants it at `write`. Device 0 administers
/// both and made them; then `admins` more administrators of the team, then
/// `writers` writers of it. Every device holds both logs.
struct Scene {
    clock: Arc<ManualClock>,
    devices: Vec<Engine>,
    team: EventId,
    project: EventId,
    doc: Opening,
}

impl Scene {
    async fn new(admins: usize, writers: usize) -> Self {
        let scene = Self::ungranted(admins, writers).await;
        scene.devices[0]
            .grant_space(scene.project, scene.team, Level::Write)
            .await
            .unwrap();
        scene.write(0, "start ").await.unwrap();
        let all: Vec<usize> = (0..scene.devices.len()).collect();
        scene.exchange(&all).await;
        scene
    }

    /// The scene before the project grants the team; nothing is written
    /// yet, and only device 0 holds the project's log.
    async fn ungranted(admins: usize, writers: usize) -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let mut devices = Vec::new();
        for _ in 0..1 + admins + writers {
            devices.push(device(&clock).await);
        }
        let team = devices[0].create_space().await.unwrap();
        for (i, other) in devices.iter().enumerate().skip(1) {
            let level = if i <= admins {
                Level::Administer
            } else {
                Level::Write
            };
            grant(&devices[0], other, team, level, HistoryMode::WithHistory).await;
        }
        let project = devices[0].create_space().await.unwrap();
        let doc = devices[0].new_document().unwrap();
        Self {
            clock,
            devices,
            team,
            project,
            doc,
        }
    }

    /// Adds a device the team grants at `in_team` and the project at
    /// `write` directly; it holds both logs.
    async fn add(&mut self, in_team: Level) -> usize {
        let new = device(&self.clock).await;
        grant(
            &self.devices[0],
            &new,
            self.team,
            in_team,
            HistoryMode::WithHistory,
        )
        .await;
        grant(
            &self.devices[0],
            &new,
            self.project,
            Level::Write,
            HistoryMode::WithHistory,
        )
        .await;
        self.devices.push(new);
        let all: Vec<usize> = (0..self.devices.len()).collect();
        self.exchange(&all).await;
        self.devices.len() - 1
    }

    /// Every event of both spaces, from each of `among` to each other one.
    async fn exchange(&self, among: &[usize]) {
        for _ in 0..2 {
            for &from in among {
                for &to in among {
                    if from != to {
                        for space in [self.team, self.project] {
                            carry(&self.devices[from], &self.devices[to], space).await;
                        }
                    }
                }
            }
        }
    }

    /// `by` remove device `who` from the team, none having seen the
    /// others' removals.
    async fn remove(&self, by: &[usize], who: usize) {
        for &admin in by {
            self.devices[admin]
                .remove(self.team, MemberRef::device(self.devices[who].device_id()))
                .await
                .unwrap();
        }
    }

    /// The number of rotations in the team's grant state at `at`.
    async fn grants(&self, at: usize) -> usize {
        self.devices[at]
            .read(&self.team, |r| {
                r.grant_current().map_or(0, |g| g.ids().len())
            })
            .await
            .unwrap()
    }

    /// Upkeep of both spaces at each of `by`, then an exchange among them,
    /// `passes` times, `step` seconds apart: the key events signed in the
    /// team and in the project.
    async fn upkeep(&self, by: &[usize], passes: usize, step: u64) -> (usize, usize) {
        let (mut team, mut project) = (0, 0);
        for _ in 0..passes {
            for &at in by {
                for (space, count) in [(self.team, &mut team), (self.project, &mut project)] {
                    let done = self.devices[at].maintain(space).await.unwrap();
                    *count +=
                        usize::from(done.rotation.is_some()) + usize::from(done.delivery.is_some());
                }
            }
            self.exchange(by).await;
            self.clock.advance(step);
        }
        (team, project)
    }

    async fn write(&self, at: usize, line: &str) -> Result<(), String> {
        self.devices[at]
            .edit_document(self.project, &self.doc, |d| {
                d.get_text("body").insert(0, line).unwrap();
            })
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// The project's text at `who`, after `from` handed it both logs.
    async fn text_at(&self, from: usize, who: &Engine) -> String {
        for space in [self.team, self.project] {
            carry(&self.devices[from], who, space).await;
            carry(&self.devices[from], who, space).await;
        }
        match who.document(&self.project, &self.doc.stream()).await {
            Ok(doc) => doc.get_text("body").to_string(),
            Err(_) => String::new(),
        }
    }

    /// The events of `space` that `at` holds.
    async fn held(&self, at: usize, space: EventId) -> usize {
        self.devices[at].events(&space).await.len()
    }
}

/// While a checkpoint of the team waits for votes, a collapse that would
/// follow it is not signed: replicas do not count it before the vote, so it
/// would be signed again at every pass. Writing in the project goes on
/// meanwhile, since no device can collapse. Once the checkpoint is in
/// effect, the team's grant state is a single rotation at every device,
/// collapsed once where the state is still of several.
#[tokio::test]
async fn a_collapse_waits_for_a_checkpoint_waiting_for_votes() {
    for removals_after in [false, true] {
        // 0 to 3 administer the team, and 3 is away until it votes; 4 is
        // removed; 5 and 6 write.
        let scene = Scene::new(3, 3).await;
        let online = [0, 1, 2, 5, 6];
        let all = [0, 1, 2, 3, 5, 6];
        if removals_after {
            scene.devices[0]
                .propose_checkpoint(scene.team)
                .await
                .unwrap();
            for to in [1, 2] {
                carry(&scene.devices[0], &scene.devices[to], scene.team).await;
            }
            scene.remove(&[1, 2], 4).await;
        } else {
            scene.remove(&[1, 2], 4).await;
            for from in [1, 2] {
                carry(&scene.devices[from], &scene.devices[0], scene.team).await;
            }
            scene.devices[0]
                .propose_checkpoint(scene.team)
                .await
                .unwrap();
        }
        scene.exchange(&online).await;
        scene.upkeep(&online, 6, 5).await;
        let before = scene.held(0, scene.team).await;
        scene.upkeep(&online, 12, 5).await;
        assert_eq!(
            scene.held(0, scene.team).await,
            before,
            "nothing signed in the team pass after pass while the checkpoint waits \
             ({removals_after})"
        );
        scene.write(5, "meanwhile ").await.unwrap();

        // Device 3 returns and votes, as do the others.
        for _ in 0..6 {
            for at in 0..4 {
                for from in 0..4 {
                    if at != from {
                        carry(&scene.devices[from], &scene.devices[at], scene.team).await;
                    }
                }
                let _ = scene.devices[at].acknowledge_checkpoint(scene.team).await;
            }
        }
        scene.exchange(&all).await;
        let in_effect = scene.devices[0]
            .checkpoint_status(&scene.team)
            .await
            .unwrap()
            .in_effect;
        assert!(in_effect.is_some(), "the checkpoint is in effect");
        // The team's upkeep alone: the project's answers to a checkpoint in
        // effect are another matter.
        let several = scene.grants(0).await > 1;
        let mut collapses = 0;
        for _ in 0..30 {
            for at in all {
                let done = scene.devices[at].maintain(scene.team).await.unwrap();
                collapses += usize::from(done.rotation.is_some());
                for to in all {
                    carry(&scene.devices[at], &scene.devices[to], scene.team).await;
                }
            }
            scene.clock.advance(1);
        }
        for at in all {
            assert_eq!(scene.grants(at).await, 1, "a single grant rotation at {at}");
        }
        assert_eq!(
            collapses,
            usize::from(several),
            "one collapse where the state is still of several ({removals_after})"
        );
    }
}

/// Only a device that can make the collapse itself now is refused writing
/// in the project, and its own collapse ends that. A reader of the team who
/// writes in the project directly cannot collapse: it writes on, and signs
/// nothing in either space for it.
#[tokio::test]
async fn only_a_device_that_can_collapse_waits_to_write() {
    let mut scene = Scene::new(2, 3).await;
    let reader = scene.add(Level::Read).await;
    scene.remove(&[1, 2], 3).await;
    let rest: Vec<usize> = (0..scene.devices.len()).filter(|d| *d != 3).collect();
    scene.exchange(&rest).await;
    assert_eq!(scene.grants(reader).await, 2);

    // The reader alone: it writes at once, for a minute, and signs nothing.
    for _ in 0..60 {
        scene.write(reader, "r").await.unwrap();
        assert_eq!(scene.upkeep(&[reader], 1, 1).await, (0, 0));
    }

    // A writer of the team, online with it: refused until it has
    // collapsed the team's state, after its own rank delay, and the
    // project has answered.
    let writer = 4;
    let mut refused = 0;
    let mut collapsed = false;
    while scene.write(writer, "w").await.is_err() {
        refused += 1;
        assert!(refused < 400, "refused for good");
        let (team, _) = scene.upkeep(&[writer, reader], 1, 1).await;
        collapsed |= team > 0;
    }
    assert!(refused > 0, "the writer waits for the collapse");
    assert!(collapsed, "the writer collapsed the team's state");
    assert_eq!(scene.grants(reader).await, 1);
}

/// A team that no space grants needs no collapse, nor does a device that
/// holds no log of a space granting it know that one is needed: it signs
/// nothing in the team.
#[tokio::test]
async fn only_a_device_that_could_respond_collapses() {
    let scene = Scene::new(2, 3).await;
    // A writer of the team that holds the team's log alone.
    let alone = device(&scene.clock).await;
    grant(
        &scene.devices[0],
        &alone,
        scene.team,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    carry(&scene.devices[0], &alone, scene.team).await;
    // A team that no space grants.
    let other = scene.devices[0].create_space().await.unwrap();
    grant(
        &scene.devices[0],
        &scene.devices[1],
        other,
        Level::Administer,
        HistoryMode::WithHistory,
    )
    .await;
    grant(
        &scene.devices[0],
        &scene.devices[2],
        other,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    for space in [scene.team, other] {
        for admin in [1, 2] {
            carry(&scene.devices[0], &scene.devices[admin], space).await;
        }
    }
    scene.remove(&[1, 2], 3).await;
    for admin in [0, 1] {
        scene.devices[admin]
            .remove(other, MemberRef::device(scene.devices[2].device_id()))
            .await
            .unwrap();
    }
    for from in [0, 1, 2] {
        carry(&scene.devices[from], &alone, scene.team).await;
        carry(&scene.devices[from], &scene.devices[0], other).await;
    }
    assert_eq!(
        alone
            .read(&scene.team, |r| r.grant_current().map(|g| g.ids().len()))
            .await
            .unwrap(),
        Some(2)
    );
    assert_eq!(
        scene.devices[0]
            .read(&other, |r| r.grant_current().map(|g| g.ids().len()))
            .await
            .unwrap(),
        Some(2)
    );
    for _ in 0..400 {
        let done = alone.maintain(scene.team).await.unwrap();
        assert!(
            done.rotation.is_none(),
            "no log of the project: no collapse"
        );
        let done = scene.devices[0].maintain(other).await.unwrap();
        assert!(done.rotation.is_none(), "granted by no space: no collapse");
        scene.clock.advance(1);
    }
}

/// A member admitted "from now on" beside a removal, or before a removal
/// the project has not answered yet, receives no key the project's text
/// before the admission is sealed under: the project's answer breaks for
/// every such admission since its last answer, not only for the change it
/// answers (keys.md, 3.10 Cascades). It receives the project's new key.
#[tokio::test]
async fn an_admission_from_now_on_the_answer_did_not_name_still_breaks() {
    for beside in [true, false] {
        let scene = Scene::new(2, 3).await;
        let nina = device(&scene.clock).await;
        scene.write(0, "OLD ").await.unwrap();
        let online = [0, 1, 2, 4, 5];
        scene.exchange(&online).await;
        grant(
            &scene.devices[1],
            &nina,
            scene.team,
            Level::Write,
            HistoryMode::FromNowOn,
        )
        .await;
        if !beside {
            // The removal follows the admission.
            carry(&scene.devices[1], &scene.devices[2], scene.team).await;
        }
        scene.remove(&[2], 3).await;
        scene.exchange(&online).await;
        assert_eq!(scene.grants(0).await, if beside { 2 } else { 1 });
        let (_, answers) = scene.upkeep(&online, 60, 1).await;
        assert!(answers > 0);
        assert_eq!(scene.grants(0).await, 1);
        scene.text_at(0, &nina).await;
        let project = scene.project;
        let current = scene.devices[0]
            .read(&project, |r| r.current().map(|s| s.ids().to_vec()))
            .await
            .unwrap()
            .unwrap();
        let held = |rotation: EventId| nina.read(&project, move |r| r.secrets_held(&rotation));
        // The genesis's key seals the text before the admission.
        assert!(
            !held(project).await.unwrap(),
            "Nina holds the key of the text before her admission ({beside})"
        );
        for rotation in current {
            assert!(held(rotation).await.unwrap(), "Nina holds the new key");
        }
    }
}

/// Two spaces that grant each other, each losing a member to two removals
/// beside each other: each collapses its own grant state without waiting
/// for the other's, and a device that can collapse both writes in both
/// again.
#[tokio::test]
async fn two_spaces_that_grant_each_other_do_not_block_each_other() {
    let scene = Scene::ungranted(2, 2).await;
    let (team, project) = (scene.team, scene.project);
    for admin in [1, 2] {
        grant(
            &scene.devices[0],
            &scene.devices[admin],
            project,
            Level::Administer,
            HistoryMode::WithHistory,
        )
        .await;
    }
    grant(
        &scene.devices[0],
        &scene.devices[3],
        project,
        Level::Write,
        HistoryMode::WithHistory,
    )
    .await;
    scene.write(0, "start ").await.unwrap();
    let all: Vec<usize> = (0..scene.devices.len()).collect();
    scene.exchange(&all).await;
    // Devices 0 and 1 each grant one space in the other before either sees
    // the other's grant: a client signs no grant that closes a cycle in its
    // own view (roster.md, 3.3).
    scene.devices[0]
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    scene.devices[1]
        .grant_space(team, project, Level::Write)
        .await
        .unwrap();
    scene.exchange(&all).await;
    let bob = MemberRef::device(scene.devices[3].device_id());
    for admin in [1, 2] {
        for space in [team, project] {
            scene.devices[admin].remove(space, bob).await.unwrap();
        }
    }
    let rest = [0, 1, 2, 4];
    scene.exchange(&rest).await;
    let notes = scene.devices[0].new_document().unwrap();
    let writes = async |at: usize| {
        let mut ok = 0;
        for (space, doc) in [(team, &notes), (project, &scene.doc)] {
            ok += usize::from(
                scene.devices[at]
                    .edit_document(space, doc, |d| {
                        d.get_text("body").insert(0, "x").unwrap();
                    })
                    .await
                    .is_ok(),
            );
        }
        ok
    };
    let mut both = false;
    for _ in 0..40 {
        scene.upkeep(&rest, 1, 1).await;
        if writes(0).await == 2 {
            both = true;
            break;
        }
    }
    assert!(both, "writing goes on in both spaces");
}

/// Key events that take twenty seconds to reach the other devices: collapses
/// signed within that time of each other cross and leave a state of
/// several rotations again. Their authors then come first, and with each
/// collapse since the removals the step doubles and every candidate waits
/// a step more, so a few collapses settle the team's grant state, where a
/// constant step would cross again and again (keys.md, 3.12
/// Collapsing, "Collapses that cross"). The team's upkeep alone: the
/// collapses are its key events.
#[tokio::test]
async fn collapses_that_cross_settle() {
    const LATE: u64 = 20;
    let scene = Scene::new(2, 3).await;
    scene.remove(&[1, 2], 3).await;
    let online = [0, 1, 2, 4, 5];
    scene.exchange(&online).await;
    assert_eq!(scene.grants(0).await, 2);
    // What is on its way: when it arrives, and from whom.
    let mut on_the_way: Vec<(u64, usize, Vec<Vec<u8>>)> = Vec::new();
    let (mut collapses, mut quiet) = (0, 0);
    for second in 0..900 {
        let (due, later) = on_the_way.into_iter().partition(|way| way.0 <= second);
        on_the_way = later;
        for (_, from, events) in due {
            for to in online.into_iter().filter(|to| *to != from) {
                scene.devices[to]
                    .ingest(scene.team, events.clone())
                    .await
                    .unwrap();
            }
        }
        let mut signed = false;
        for at in online {
            // Each device's upkeep every five seconds, at its own phase.
            if !(second + at as u64).is_multiple_of(5) {
                continue;
            }
            let done = scene.devices[at].maintain(scene.team).await.unwrap();
            if done.rotation.is_some() {
                signed = true;
                collapses += 1;
                let events = scene.devices[at].events(&scene.team).await;
                on_the_way.push((second + LATE, at, events));
            }
        }
        quiet = if signed || !on_the_way.is_empty() {
            0
        } else {
            quiet + 1
        };
        if quiet > 4 * LATE {
            break;
        }
        scene.clock.advance(1);
    }
    assert!(
        quiet > 4 * LATE,
        "the key changes settle; {collapses} collapses"
    );
    for at in online {
        assert_eq!(scene.grants(at).await, 1, "a single grant rotation at {at}");
    }
    assert!(collapses <= 14, "{collapses} collapses");
}

/// The team grants a space of its own whose checkpoint is in effect, which
/// the team answers. A device that can collapse the team's state after two
/// removals collapses it, since the collapse answers whatever the team
/// still owes that space too, and writes in the project again once the
/// project has answered.
#[tokio::test]
async fn a_collapse_comes_while_the_team_owes_a_delivery_at_every_pass() {
    let scene = Scene::new(2, 3).await;
    let below = scene.devices[0].create_space().await.unwrap();
    for (at, level) in [
        (1, Level::Administer),
        (2, Level::Administer),
        (4, Level::Write),
        (5, Level::Write),
    ] {
        grant(
            &scene.devices[0],
            &scene.devices[at],
            below,
            level,
            HistoryMode::WithHistory,
        )
        .await;
    }
    scene.devices[0]
        .grant_space(scene.team, below, Level::Write)
        .await
        .unwrap();
    let online = [0, 1, 2, 4, 5];
    let exchange = async || {
        scene.exchange(&[0, 1, 2, 3, 4, 5]).await;
        for _ in 0..2 {
            for from in online {
                for to in online.into_iter().filter(|to| *to != from) {
                    carry(&scene.devices[from], &scene.devices[to], below).await;
                }
            }
        }
    };
    exchange().await;
    scene.devices[0].propose_checkpoint(below).await.unwrap();
    exchange().await;
    for at in [0, 1, 2] {
        let _ = scene.devices[at].acknowledge_checkpoint(below).await;
    }
    exchange().await;
    let status = scene.devices[0].checkpoint_status(&below).await.unwrap();
    assert!(status.in_effect.is_some(), "the checkpoint is in effect");
    scene.upkeep(&online, 6, 5).await;

    scene.remove(&[1, 2], 3).await;
    scene.exchange(&online).await;
    assert_eq!(scene.grants(4).await, 2);
    let mut last_refused = 0;
    for pass in 1..=10 {
        scene.upkeep(&[0, 1, 4], 1, 5).await;
        if scene.write(4, "w").await.is_err() {
            last_refused = pass;
        }
    }
    assert_eq!(scene.grants(4).await, 1, "the team's state is collapsed");
    assert!(last_refused <= 5, "refused until pass {last_refused} of 10");
}

/// Key changes of the team that settled long before the removals, here
/// heals, do not count as collapses that crossed: each writer of the team,
/// alone, collapses after its rank delay with a step of a single crossing,
/// as with no such key changes behind it (keys.md, 3.12 Collapsing,
/// "Collapses that cross").
#[tokio::test]
async fn settled_key_changes_before_the_change_do_not_lengthen_the_collapse_delay() {
    let scene = Scene::new(2, 3).await;
    for _ in 0..6 {
        scene.devices[0].heal(scene.team).await.unwrap();
    }
    let all = [0, 1, 2, 3, 4, 5];
    scene.exchange(&all).await;
    scene.upkeep(&all, 10, 5).await;
    // A removal, and a heal beside it.
    scene.remove(&[1], 3).await;
    scene.devices[0].heal(scene.team).await.unwrap();
    let writers = [0, 1, 2, 4, 5];
    for from in [0, 1] {
        for to in writers {
            for space in [scene.team, scene.project] {
                carry(&scene.devices[from], &scene.devices[to], space).await;
            }
        }
    }
    // Each writer alone: the last of five candidates waits four steps of
    // four seconds and one more of two, where six heals counted as
    // collapses would make the step 128 seconds.
    for second in 0..=60 {
        let mut left = 0;
        for at in writers {
            if scene.grants(at).await > 1 {
                left += 1;
                scene.devices[at].maintain(scene.team).await.unwrap();
            }
        }
        if left == 0 {
            return;
        }
        assert!(
            second < 60,
            "{left} of 5 writers have not collapsed in 60 s"
        );
        scene.clock.advance(1);
    }
}

/// After a checkpoint of the team, an admission "from now on" there, then a
/// removal: the project does not break its keys pass after pass for that
/// admission.
#[tokio::test]
async fn an_admission_from_now_on_after_a_checkpoint_of_the_team_breaks_at_most_once() {
    let scene = Scene::new(2, 3).await;
    let nina = device(&scene.clock).await;
    let online = [0, 1, 2, 4, 5];
    scene.exchange(&online).await;
    scene.devices[0]
        .propose_checkpoint(scene.team)
        .await
        .unwrap();
    scene.exchange(&online).await;
    for at in [0, 1, 2] {
        let _ = scene.devices[at].acknowledge_checkpoint(scene.team).await;
    }
    scene.exchange(&online).await;
    let status = scene.devices[0]
        .checkpoint_status(&scene.team)
        .await
        .unwrap();
    assert!(status.in_effect.is_some(), "the checkpoint is in effect");
    grant(
        &scene.devices[1],
        &nina,
        scene.team,
        Level::Write,
        HistoryMode::FromNowOn,
    )
    .await;
    scene.exchange(&online).await;
    scene.upkeep(&online, 6, 5).await;

    scene.remove(&[2], 3).await;
    scene.exchange(&online).await;
    let mut rotations = 0;
    for _ in 0..6 {
        for at in online {
            let done = scene.devices[at].maintain(scene.project).await.unwrap();
            rotations += usize::from(done.rotation.is_some());
            scene.devices[at].maintain(scene.team).await.unwrap();
            // Nina, who is away, may rank first: the next two are then due
            // at the same pass, so each hears of the one before it.
            scene.exchange(&online).await;
        }
        scene.clock.advance(5);
    }
    assert_eq!(rotations, 1, "the project answers the removal once");
    scene.write(0, "AFTER ").await.unwrap();
    let removed = scene.text_at(0, &scene.devices[3]).await;
    assert!(!removed.contains("AFTER"), "{removed:?}");
    let admitted = scene.text_at(0, &nina).await;
    assert!(!admitted.contains("start"), "{admitted:?}");
}

/// While nobody can collapse the team's state, a person's new device still
/// receives the project's keys: a device of that person that cannot make
/// the collapse delivers to it after its rank delay.
#[tokio::test]
async fn a_persons_new_device_is_delivered_to_while_a_collapse_is_awaited() {
    let scene = Scene::new(2, 3).await;
    let (pat, tablet, phone) = (
        device(&scene.clock).await,
        device(&scene.clock).await,
        device(&scene.clock).await,
    );
    let person = pat.make_person(&[7; 32]).await.unwrap().person;
    // Pat's computer reads the team and writes in the project as the person.
    scene.devices[0]
        .grant_device(
            scene.team,
            pat.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let (keys, proof) = tablet.list_keys(&person, &pat.device_id());
    pat.add_device(keys, proof).await.unwrap();
    tablet
        .adopt_person(person, pat.list_events(&person).await, &[7; 32])
        .await
        .unwrap();
    scene.devices[0]
        .receive_list(pat.list_events(&person).await)
        .await
        .unwrap();
    scene.devices[0]
        .grant_person(
            scene.project,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    scene.exchange(&[0, 1, 2]).await;
    for space in [scene.team, scene.project] {
        carry(&scene.devices[0], &pat, space).await;
    }
    // Two removals beside each other, and no writer of the team online.
    scene.remove(&[1, 2], 3).await;
    for from in [1, 2] {
        carry(&scene.devices[from], &pat, scene.team).await;
    }
    let several = pat
        .read(&scene.team, |r| r.grant_current().map(|g| g.ids().len()))
        .await
        .unwrap();
    assert_eq!(several, Some(2));

    // The tablet adds a phone.
    let (keys, proof) = phone.list_keys(&person, &tablet.device_id());
    tablet.add_device(keys, proof).await.unwrap();
    pat.receive_list(tablet.list_events(&person).await)
        .await
        .unwrap();
    let mut delivered = false;
    for _ in 0..120 {
        if pat
            .maintain(scene.project)
            .await
            .unwrap()
            .delivery
            .is_some()
        {
            delivered = true;
            break;
        }
        scene.clock.advance(1);
    }
    assert!(delivered, "the phone receives the project's keys");
}

/// A writer of the team that answers every collapse with a rotation that
/// does not follow it keeps the team's grant state from settling. After as
/// many collapses as the delay counts, the other devices write in the
/// project all the same (keys.md, 3.12 Collapsing, "Writing meanwhile").
#[tokio::test]
async fn a_writer_of_the_team_that_keeps_crossing_the_collapses_holds_nobody_back_for_good() {
    let scene = Scene::new(2, 3).await;
    scene.remove(&[1], 3).await;
    let online = [0, 1, 2, 4];
    scene.exchange(&online).await;
    // Device 5 heals the team on its own events alone, and hands the heal to
    // the others at once.
    let cross = async || {
        scene.devices[5].heal(scene.team).await.unwrap();
        let events = scene.devices[5].events(&scene.team).await;
        for to in online {
            scene.devices[to]
                .ingest(scene.team, events.clone())
                .await
                .unwrap();
        }
    };
    cross().await;
    let mut last_refused = 0;
    for second in 0..400u64 {
        for at in online {
            if !(second + at as u64).is_multiple_of(5) {
                continue;
            }
            for space in [scene.team, scene.project] {
                let done = scene.devices[at].maintain(space).await.unwrap();
                if done.rotation.is_none() && done.delivery.is_none() {
                    continue;
                }
                for to in online.into_iter().filter(|to| *to != at) {
                    carry(&scene.devices[at], &scene.devices[to], space).await;
                }
                if space == scene.team && done.rotation.is_some() {
                    cross().await;
                }
            }
        }
        if second % 10 == 5 {
            for at in online {
                if scene.write(at, "w").await.is_err() {
                    last_refused = second;
                }
            }
        }
        scene.clock.advance(1);
    }
    assert!(
        last_refused < 200,
        "refused at second {last_refused} of 400"
    );
}
