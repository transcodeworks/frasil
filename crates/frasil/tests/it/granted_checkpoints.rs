//! A space that grants a team whose checkpoints take effect (roster.md,
//! 3.11 "Paths", 3.15.5 "The world after a checkpoint", 3.15.8 "Other logs
//! and extensions"): the space reads each stretch of the team's history as
//! it was judged, so upkeep answers the checkpoint once and then rests, a
//! removal from the team after it is answered, and what a member wrote
//! before leaving the team stays, after forgetting and a restart as well.
#![cfg(feature = "adapter-loro")]

use frasil::CheckpointPolicy;
use frasil::advanced::platform::ManualClock;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Status, Via};
use frasil_units::stream::Opening;
use std::sync::Arc;

/// A device on the scene's clock, with its platform and sealed keys, so
/// that it can be opened again from its store.
pub(crate) struct Device {
    pub(crate) engine: Engine,
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

pub(crate) async fn device_on(
    key: u8,
    clock: &Arc<ManualClock>,
    policy: CheckpointPolicy,
) -> Device {
    let platform = Platform::memory().with_clock(clock.clone());
    let (engine, sealed) = Engine::create(
        platform.clone(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    engine.set_checkpoint_policy(policy);
    Device {
        engine,
        platform,
        sealed: sealed.to_vec(),
        key,
    }
}

pub(crate) async fn write(device: &Engine, space: EventId, doc: &Opening, line: &str) -> EventId {
    device
        .edit_document(space, doc, |doc| {
            doc.get_text("body").insert(0, line).unwrap();
        })
        .await
        .unwrap()
}

pub(crate) async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    match device.document(&space, &doc.stream()).await {
        Ok(doc) => doc.get_text("body").to_string(),
        Err(_) => String::new(),
    }
}

pub(crate) async fn grant(by: &Engine, to: &Engine, space: EventId, level: Level) {
    let keys = to.public_keys().clone();
    let history = HistoryMode::WithHistory;
    match level {
        Level::Administer => by
            .grant_administrator(space, keys, 10, history, Via::Code)
            .await
            .unwrap(),
        _ => by
            .grant_device(space, keys, level, history, Via::Code)
            .await
            .unwrap(),
    };
}

pub(crate) async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &object).await.unwrap();
        }
    }
}

pub(crate) async fn in_effect(device: &Engine, space: EventId) -> Option<frasil::CheckpointId> {
    device.checkpoint_status(&space).await.unwrap().in_effect
}

/// The verdict of each event a device holds of a space, by class name:
/// `Valid`, or the class of a void or held one, or `none`.
pub(crate) async fn verdicts(device: &Engine, space: EventId) -> Vec<String> {
    let mut out = Vec::new();
    for signed in device.events(&space).await {
        let id = frasil_events::decode(&signed).unwrap().id();
        out.push(
            device
                .read(&space, |r| match r.status(&id) {
                    None => "none".to_owned(),
                    Some(status) => status.class().map_or("Valid".to_owned(), |class| {
                        frasil_base::errors::Class::name(class).to_owned()
                    }),
                })
                .await
                .unwrap(),
        );
    }
    out
}

async fn all_valid(device: &Engine, space: EventId) {
    let held = verdicts(device, space).await;
    assert!(
        held.iter().all(|class| class == "Valid"),
        "every event is valid: {held:?}"
    );
}

/// A team that Alice administers with `admins` more administrators and
/// `writers` writers, and a space above it that grants it at `write`, with
/// one document. Every device is on one clock, which only the test moves.
pub(crate) struct Scene {
    pub(crate) devs: Vec<Device>,
    pub(crate) admins: usize,
    pub(crate) team: EventId,
    pub(crate) above: EventId,
    pub(crate) doc: Opening,
    pub(crate) clock: Arc<ManualClock>,
}

pub(crate) async fn scene(admins: usize, writers: usize, policy: CheckpointPolicy) -> Scene {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let mut devs = Vec::new();
    for k in 0..(1 + admins + writers) {
        devs.push(device_on(10 + k as u8, &clock, policy).await);
    }
    let alice = &devs[0].engine;
    let team = alice.create_space().await.unwrap();
    for (i, dev) in devs.iter().enumerate().skip(1) {
        let level = if i <= admins {
            Level::Administer
        } else {
            Level::Write
        };
        grant(alice, &dev.engine, team, level).await;
    }
    let above = alice.create_space().await.unwrap();
    alice.grant_space(above, team, Level::Write).await.unwrap();
    let doc = alice.new_document().unwrap();
    write(alice, above, &doc, "start ").await;
    let scene = Scene {
        devs,
        admins,
        team,
        above,
        doc,
        clock,
    };
    let all: Vec<usize> = (0..scene.devs.len()).collect();
    scene.exchange(&all).await;
    scene
}

impl Scene {
    pub(crate) fn at(&self, i: usize) -> &Engine {
        &self.devs[i].engine
    }

    /// The signer of device `i`, from its sealed device keys: what a
    /// changed client of that device could sign with.
    pub(crate) fn signer_of(&self, i: usize) -> frasil_crypto::schemes::Signer {
        let dev = &self.devs[i];
        frasil_store::open_device_keys(
            &dev.sealed,
            frasil_store::KeyKind::UnlockKey,
            &[dev.key; 32],
            &[0; 32],
            None,
        )
        .unwrap()
        .signer()
    }

    pub(crate) fn all(&self) -> Vec<usize> {
        (0..self.devs.len()).collect()
    }

    pub(crate) fn spaces(&self) -> Vec<EventId> {
        vec![self.team, self.above]
    }

    /// Every device among `among` carries every space of `spaces` from
    /// every other, twice, so that what a device signs on arrival travels
    /// too.
    pub(crate) async fn exchange_spaces(&self, among: &[usize], spaces: &[EventId]) {
        for _ in 0..2 {
            for &from in among {
                for &to in among {
                    if from != to {
                        for &space in spaces {
                            carry(self.at(from), self.at(to), space).await;
                        }
                    }
                }
            }
        }
    }

    pub(crate) async fn exchange(&self, among: &[usize]) {
        self.exchange_spaces(among, &self.spaces()).await;
    }

    /// A checkpoint of the team, proposed by Alice and voted into effect
    /// by every administrator, then carried to every device.
    pub(crate) async fn checkpoint(&self) {
        let team = self.team;
        let before = in_effect(self.at(0), team).await;
        self.at(0).propose_checkpoint(team).await.unwrap();
        for _ in 0..6 {
            for at in 0..=self.admins {
                for from in 0..=self.admins {
                    if at != from {
                        carry(self.at(from), self.at(at), team).await;
                    }
                }
                self.at(at).acknowledge_checkpoint(team).await.unwrap();
            }
        }
        for to in 1..self.devs.len() {
            carry(self.at(0), self.at(to), team).await;
        }
        for i in 0..=self.admins {
            let now = in_effect(self.at(i), team).await;
            assert!(
                now.is_some() && now != before,
                "the team's checkpoint is in effect at device {i}"
            );
        }
    }

    /// `rounds` passes of upkeep in `spaces` at each of `by`, every device
    /// of `among` exchanging after each pass, ten seconds apart: the key
    /// events signed in `space` at each pass.
    pub(crate) async fn upkeep_in(
        &self,
        by: &[usize],
        among: &[usize],
        spaces: &[EventId],
        space: EventId,
        rounds: usize,
    ) -> Vec<usize> {
        let mut out = Vec::new();
        for _ in 0..rounds {
            let mut signed = 0;
            for &at in by {
                for &s in spaces {
                    let done = self.at(at).maintain(s).await.unwrap();
                    if s == space {
                        signed += usize::from(done.rotation.is_some())
                            + usize::from(done.delivery.is_some());
                    }
                }
            }
            self.exchange_spaces(among, spaces).await;
            out.push(signed);
            self.clock.advance(10);
        }
        out
    }

    pub(crate) async fn upkeep(&self, by: &[usize], rounds: usize) -> Vec<usize> {
        self.upkeep_in(by, &self.all(), &self.spaces(), self.above, rounds)
            .await
    }

    pub(crate) async fn remove(&self, by: usize, who: usize) {
        self.at(by)
            .remove(self.team, MemberRef::device(self.at(who).device_id()))
            .await
            .unwrap();
    }

    /// Whether `who` reads a line that `by` writes in the space above now,
    /// given everything `by` holds.
    pub(crate) async fn reads_new(&self, by: usize, who: usize, line: &str) -> bool {
        write(self.at(by), self.above, &self.doc, line).await;
        for _ in 0..2 {
            for space in self.spaces() {
                carry(self.at(by), self.at(who), space).await;
            }
        }
        text(self.at(who), self.above, &self.doc)
            .await
            .contains(line.trim())
    }

    /// Opens device `i` again from its store.
    pub(crate) async fn restart(&mut self, i: usize) {
        let dev = &self.devs[i];
        let engine = Engine::open(
            dev.platform.clone(),
            &dev.sealed,
            &[dev.key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        self.devs[i].engine = engine;
    }
}

pub(crate) const NO_FORGETTING: CheckpointPolicy = CheckpointPolicy::MANUAL.forgetting(false);

/// The team's checkpoint takes effect: the space above answers it once, by
/// a key change that notices it, and then rests, whoever runs the upkeep,
/// and every event it holds is valid.
#[tokio::test]
async fn a_team_checkpoint_is_answered_once_in_the_space_above() {
    for by in [None, Some(vec![4])] {
        let s = scene(2, 3, NO_FORGETTING).await;
        let all = s.all();
        let by = by.unwrap_or(all.clone());
        assert_eq!(s.upkeep(&all, 2).await, [0, 0], "nothing is due before");
        s.checkpoint().await;
        let signed = s.upkeep(&by, 10).await;
        assert_eq!(
            signed.iter().sum::<usize>(),
            1,
            "one answer in ten passes, upkeep at {by:?}: {signed:?}"
        );
        for i in all {
            all_valid(s.at(i), s.above).await;
        }
    }
}

/// A member removed from the team after its checkpoint took effect is
/// answered in the space above: the space changes its keys, and the
/// member reads nothing written there afterwards.
#[tokio::test]
async fn a_removal_after_the_team_checkpoint_is_answered_above() {
    let s = scene(2, 3, NO_FORGETTING).await;
    let bob = 3;
    let rest = [0, 1, 2, 4, 5];
    s.checkpoint().await;
    s.upkeep(&[0], 3).await;
    s.remove(0, bob).await;
    s.exchange(&rest).await;
    let signed = s.upkeep(&[0], 6).await;
    assert!(
        signed.iter().sum::<usize>() >= 1,
        "the space above answers the removal: {signed:?}"
    );
    assert_eq!(
        s.at(0)
            .read(&s.above, |r| r.level_of(&s.at(bob).device_id()))
            .await
            .unwrap(),
        None
    );
    for by in [0, 4] {
        assert!(
            !s.reads_new(by, bob, &format!("after{by} ")).await,
            "the space above stops answering the team for Bob"
        );
    }
    for i in rest {
        all_valid(s.at(i), s.above).await;
    }
}

/// Bob writes above, is removed from the team, the removal is answered,
/// and then the team's checkpoint takes effect. Under `policy`, upkeep
/// runs and every device forgets what it may; Dora is then opened again
/// from her store. Gives the scene, Bob's line and Erin's.
async fn removed_before_the_checkpoint(policy: CheckpointPolicy) -> Scene {
    let mut s = scene(2, 4, policy).await;
    let (bob, erin) = (3, 5);
    let all = s.all();
    write(s.at(bob), s.above, &s.doc, "BOB ").await;
    write(s.at(erin), s.above, &s.doc, "ERIN ").await;
    s.exchange(&all).await;
    s.remove(0, bob).await;
    let rest: Vec<usize> = all.iter().copied().filter(|&i| i != bob).collect();
    s.exchange(&rest).await;
    let answered = s.upkeep(&[0], 4).await;
    assert!(answered.iter().sum::<usize>() >= 1, "{answered:?}");
    s.checkpoint().await;
    for _ in 0..2 {
        for &i in &rest {
            s.at(i).maintain_checkpoints(s.team).await.unwrap();
            s.at(i).maintain_checkpoints(s.above).await.unwrap();
        }
        s.clock.advance(60);
    }
    s.upkeep(&rest, 4).await;
    let dora = 6;
    s.restart(dora).await;
    s.exchange(&rest).await;
    s
}

/// Text in the space above by a member removed from the team before its
/// checkpoint stays, with the default forgetting, at a device opened again
/// from its store.
#[tokio::test]
async fn text_by_a_member_removed_before_the_team_checkpoint_stays_after_a_restart() {
    let s = removed_before_the_checkpoint(CheckpointPolicy::MANUAL).await;
    let dora = 6;
    let shown = text(s.at(dora), s.above, &s.doc).await;
    assert!(
        shown.contains("BOB") && shown.contains("ERIN"),
        "Dora, opened again, shows {shown:?}"
    );
    all_valid(s.at(dora), s.above).await;
}

/// A device that forgets and one that does not show the same text, the
/// line of a member removed from the team before its checkpoint included.
#[tokio::test]
async fn devices_show_the_same_text_whether_they_forget_or_not() {
    let s = removed_before_the_checkpoint(CheckpointPolicy::MANUAL).await;
    let keeping = 4;
    s.at(keeping)
        .set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    let rest = [0, 1, 2, 4, 5, 6];
    write(s.at(0), s.above, &s.doc, "LATER ").await;
    s.exchange(&rest).await;
    let first = text(s.at(0), s.above, &s.doc).await;
    assert!(first.contains("BOB"), "{first:?}");
    for i in rest {
        assert_eq!(text(s.at(i), s.above, &s.doc).await, first, "device {i}");
    }
}

/// The team's second and third checkpoints, with a removal answered in the
/// stretch before each: the space above answers each checkpoint once,
/// answers a removal after the last, and keeps every line, its events all
/// valid.
#[tokio::test]
async fn a_team_with_three_checkpoints_is_read_stretch_by_stretch() {
    let s = scene(2, 4, NO_FORGETTING).await;
    let (bob, erin, frank) = (3, 4, 5);
    let mut here = s.all();
    for (who, line) in [(bob, "BOB "), (erin, "ERIN ")] {
        write(s.at(who), s.above, &s.doc, line).await;
        s.exchange(&here).await;
        s.remove(0, who).await;
        here.retain(|&i| i != who);
        s.exchange(&here).await;
        let answered = s.upkeep(&[0], 4).await;
        assert!(answered.iter().sum::<usize>() >= 1, "{answered:?}");
        s.checkpoint().await;
        let signed = s.upkeep(&here, 6).await;
        assert!(signed.iter().sum::<usize>() <= 1, "{signed:?}");
    }
    s.checkpoint().await;
    let signed = s.upkeep(&here, 10).await;
    assert!(
        signed.iter().sum::<usize>() <= 1,
        "the third checkpoint is answered once: {signed:?}"
    );
    s.remove(0, frank).await;
    here.retain(|&i| i != frank);
    s.exchange(&here).await;
    let answered = s.upkeep(&[0], 6).await;
    assert!(answered.iter().sum::<usize>() >= 1, "{answered:?}");
    assert!(!s.reads_new(0, frank, "after ").await);
    for &i in &here {
        let shown = text(s.at(i), s.above, &s.doc).await;
        assert!(
            shown.contains("BOB") && shown.contains("ERIN"),
            "{i}: {shown:?}"
        );
        all_valid(s.at(i), s.above).await;
    }
}

/// Capabilities through the team, merged over the stretches of its
/// history (roster.md, 3.11, "Paths"): Carol is a suggester in the team
/// for a while before its checkpoint, a full writer again at it, and is
/// removed after it. Once she no longer writes in the team, her direct
/// edit above is read with the narrowing of every earlier place where she
/// wrote, as without a checkpoint: refused.
#[tokio::test]
async fn a_narrowing_before_the_team_checkpoint_applies_once_the_member_leaves() {
    for checkpoint in [false, true] {
        let s = scene(1, 2, NO_FORGETTING).await;
        let carol = 2;
        let all = s.all();
        let member = MemberRef::device(s.at(carol).device_id());
        s.at(0)
            .set_suggester(s.team, member, true)
            .await
            .unwrap()
            .expect("Carol becomes a suggester");
        s.at(0)
            .set_suggester(s.team, member, false)
            .await
            .unwrap()
            .expect("Carol writes again");
        s.exchange(&all).await;
        let unit = write(s.at(carol), s.above, &s.doc, "CAROL ").await;
        s.exchange(&all).await;
        if checkpoint {
            s.checkpoint().await;
        }
        assert!(
            text(s.at(0), s.above, &s.doc).await.contains("CAROL"),
            "a full writer's direct edit is applied (checkpoint: {checkpoint})"
        );
        s.remove(0, carol).await;
        s.exchange(&[0, 1, 3]).await;
        let (status, shown) = (
            s.at(0)
                .read(&s.above, |r| r.status(&unit).copied())
                .await
                .unwrap(),
            text(s.at(0), s.above, &s.doc).await,
        );
        assert!(matches!(status, Some(Status::Valid(_))), "{status:?}");
        assert!(
            !shown.contains("CAROL"),
            "the narrowing of an earlier place applies (checkpoint: {checkpoint}): {shown:?}"
        );
    }
}

/// A restricted space under the space above grants the team: once the
/// team's checkpoint takes effect it is answered once there too.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn a_restricted_space_that_grants_the_team_answers_its_checkpoint_once() {
    let s = scene(2, 3, NO_FORGETTING).await;
    let inner = s.at(0).create_restricted(s.above).await.unwrap();
    s.at(0)
        .grant_space(inner, s.team, Level::Write)
        .await
        .unwrap();
    let all = s.all();
    let spaces = [s.team, s.above, inner];
    s.exchange_spaces(&all, &spaces).await;
    s.upkeep_in(&all, &all, &spaces, inner, 2).await;
    s.checkpoint().await;
    let signed = s.upkeep_in(&all, &all, &spaces, inner, 8).await;
    assert!(signed.iter().sum::<usize>() <= 1, "{signed:?}");
    for i in all {
        all_valid(s.at(i), inner).await;
    }
}

/// A document carved out of a space for a guest: the carve-out grants the
/// space it came from, so that space's checkpoint is answered there once,
/// and every event of the carve-out stays valid.
#[cfg(all(feature = "ext-restricted-spaces", feature = "ext-guests"))]
#[tokio::test]
async fn a_carve_out_answers_its_parents_checkpoint_once() {
    let s = scene(2, 2, NO_FORGETTING).await;
    let (parent, all) = (s.team, s.all());
    let doc = s.at(0).new_document().unwrap();
    write(s.at(0), parent, &doc, "hello").await;
    s.exchange_spaces(&all, &[parent]).await;
    let carve = s
        .at(3)
        .create_carve_out(parent, doc.stream())
        .await
        .unwrap();
    let n = carve.space;
    let spaces = [parent, n];
    s.exchange_spaces(&all, &spaces).await;
    let mut preset = frasil_space::ext_guests::Preset::new(Level::Write, [7; 16]);
    preset.history = HistoryMode::FromNowOn;
    preset.via = Via::Code;
    let guest = device_on(99, &s.clock, NO_FORGETTING).await;
    let admitting = s
        .at(3)
        .grant_guest(n, guest.engine.public_keys().clone(), &preset)
        .await
        .unwrap();
    let snapshot = s.at(3).newcomer_snapshot(&n, admitting).await.unwrap();
    guest
        .engine
        .adopt_snapshot(n, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    s.exchange_spaces(&all, &spaces).await;
    s.upkeep_in(&all, &all, &spaces, n, 2).await;
    s.checkpoint().await;
    let signed = s.upkeep_in(&all, &all, &spaces, n, 10).await;
    assert!(signed.iter().sum::<usize>() <= 1, "{signed:?}");
    for i in all {
        all_valid(s.at(i), n).await;
    }
    guest
        .engine
        .ingest(n, s.at(3).events(&n).await)
        .await
        .unwrap();
    assert_eq!(
        text(&guest.engine, n, &carve.opening).await,
        "hello",
        "the guest reads the document"
    );
}

/// Gwen joins the team and forgets its past before she follows the space
/// above, so she cannot tell whether Bob, removed from the team before its
/// checkpoint, wrote there through it (roster.md, 3.15.8, "What was
/// forgotten"): Bob's unit stays pending at her, never `Dropped`, and she
/// keeps it across a restart, while she shows everything else and Alice,
/// who holds the team's past, shows it too.
#[tokio::test]
async fn a_device_that_forgot_the_team_past_holds_a_former_members_text_pending() {
    let mut s = scene(2, 3, NO_FORGETTING).await;
    let (bob, erin) = (3, 4);
    let all = s.all();
    let unit = write(s.at(bob), s.above, &s.doc, "BOB ").await;
    write(s.at(erin), s.above, &s.doc, "ERIN ").await;
    s.exchange(&all).await;
    s.remove(0, bob).await;
    let rest: Vec<usize> = all.iter().copied().filter(|&i| i != bob).collect();
    s.exchange(&rest).await;
    s.upkeep(&[0], 4).await;
    s.checkpoint().await;
    s.upkeep(&rest, 3).await;
    let gwen = device_on(77, &s.clock, CheckpointPolicy::MANUAL).await;
    grant(s.at(0), &gwen.engine, s.team, Level::Write).await;
    s.devs.push(gwen);
    let gwen = s.devs.len() - 1;
    s.exchange_spaces(&[0, gwen], &[s.team]).await;
    assert!(
        s.at(gwen).forget_before_checkpoint(s.team).await.unwrap() > 0,
        "Gwen forgets the team's past"
    );
    let mut here = rest.clone();
    here.push(gwen);
    let above = [s.above];
    s.exchange_spaces(&here, &above).await;
    let status = async |s: &Scene| {
        s.at(gwen)
            .read(&s.above, |r| r.status(&unit).copied())
            .await
            .unwrap()
    };
    for round in 0..2 {
        let held = status(&s).await.expect("Gwen holds Bob's text");
        let class = held.class().map(frasil_base::errors::Class::name);
        assert_eq!(class, Some("Pending"), "round {round}");
        let shown = text(s.at(gwen), s.above, &s.doc).await;
        assert!(
            shown.contains("ERIN") && shown.contains("start") && !shown.contains("BOB"),
            "Gwen shows {shown:?}"
        );
        assert!(text(s.at(0), s.above, &s.doc).await.contains("BOB"));
        s.restart(gwen).await;
    }
}

/// A device keeps the team's past while a space it holds grants the team,
/// and after that space removes the team too, since the space's earlier
/// units are judged by their paths through it; once the device forgets
/// that space, the team's past is forgotten as any other (roster.md,
/// 3.15.6, 3.15.8 "What was forgotten").
#[tokio::test]
async fn the_team_past_stays_while_a_space_held_grants_it_or_did() {
    let s = scene(2, 3, NO_FORGETTING).await;
    // Erin signed nothing in the team, so nothing of hers there waits to
    // be durable at a peer.
    let erin = 4;
    s.checkpoint().await;
    s.upkeep(&[0], 3).await;
    assert_eq!(
        s.at(erin).forget_before_checkpoint(s.team).await.unwrap(),
        0,
        "kept while the space above grants the team"
    );
    s.at(0)
        .remove(s.above, MemberRef::space(s.team.0))
        .await
        .unwrap();
    s.exchange(&s.all()).await;
    assert_eq!(
        s.at(erin).forget_before_checkpoint(s.team).await.unwrap(),
        0,
        "kept once the space above removed the team"
    );
    s.at(erin).forget_space(&s.above).await.unwrap();
    assert!(
        s.at(erin).forget_before_checkpoint(s.team).await.unwrap() > 0,
        "forgotten once no space held names the team"
    );
}

/// The class name of one event's verdict at a device: `Valid`, the class
/// of a void or held one, or `none`.
pub(crate) async fn class_of(device: &Engine, space: EventId, id: EventId) -> String {
    device
        .read(&space, |r| match r.status(&id) {
            None => "none".to_owned(),
            Some(status) => status.class().map_or("Valid".to_owned(), |class| {
                frasil_base::errors::Class::name(class).to_owned()
            }),
        })
        .await
        .unwrap()
}

/// Every event's verdict a device holds of a space, by event.
pub(crate) async fn verdict_map(
    device: &Engine,
    space: EventId,
) -> std::collections::BTreeMap<EventId, String> {
    let mut out = std::collections::BTreeMap::new();
    for signed in device.events(&space).await {
        let id = frasil_events::decode(&signed).unwrap().id();
        out.insert(id, class_of(device, space, id).await);
    }
    out
}

impl Scene {
    /// A checkpoint of the team proposed by Alice and voted into effect by
    /// the administrators among `among`, carried among them only.
    pub(crate) async fn checkpoint_among(&self, among: &[usize]) {
        let team = self.team;
        self.at(0).propose_checkpoint(team).await.unwrap();
        for _ in 0..6 {
            for &at in among {
                for &from in among {
                    if at != from {
                        carry(self.at(from), self.at(at), team).await;
                    }
                }
                if at <= self.admins {
                    self.at(at).acknowledge_checkpoint(team).await.unwrap();
                }
            }
        }
        self.exchange_spaces(among, &[team]).await;
        assert!(in_effect(self.at(0), team).await.is_some());
    }

    /// A device that joins the team at `write`, takes the team from Alice
    /// and forgets its past, then follows `spaces` from Alice.
    pub(crate) async fn newcomer_that_forgot(&mut self, spaces: &[EventId]) -> usize {
        let gwen = device_on(77, &self.clock, CheckpointPolicy::MANUAL).await;
        grant(self.at(0), &gwen.engine, self.team, Level::Write).await;
        self.devs.push(gwen);
        let gwen = self.devs.len() - 1;
        self.exchange_spaces(&[0, gwen], &[self.team]).await;
        assert!(
            self.at(gwen)
                .forget_before_checkpoint(self.team)
                .await
                .unwrap()
                > 0,
            "the newcomer forgets the team's past"
        );
        self.exchange_spaces(&[0, gwen], spaces).await;
        gwen
    }
}

/// Bob is removed from the team before its checkpoint, and his device has
/// not heard of it. He writes above before the space answers his removal,
/// and again after: the first unit stands, as one in the past of every
/// response, and the second is refused, since the end of his path through
/// the team is read from the stretch before the checkpoint (roster.md,
/// 3.11, "Responses"). He reads nothing written above afterwards.
#[tokio::test]
async fn a_member_removed_before_the_team_checkpoint_who_writes_on_is_refused_once_answered() {
    let s = scene(1, 2, NO_FORGETTING).await;
    let bob = 2;
    let rest = [0, 1, 3];
    s.remove(0, bob).await;
    s.exchange(&rest).await;
    s.checkpoint_among(&rest).await;
    let before = write(s.at(bob), s.above, &s.doc, "BEFORE ").await;
    for i in rest {
        carry(s.at(bob), s.at(i), s.above).await;
    }
    assert_eq!(class_of(s.at(0), s.above, before).await, "Valid");
    let answered = s.upkeep_in(&[0], &rest, &s.spaces(), s.above, 5).await;
    assert!(answered.iter().sum::<usize>() >= 1, "{answered:?}");
    let after = write(s.at(bob), s.above, &s.doc, "AFTER ").await;
    for i in rest {
        carry(s.at(bob), s.at(i), s.above).await;
    }
    for i in rest {
        assert_eq!(class_of(s.at(i), s.above, before).await, "Valid", "{i}");
        assert_eq!(
            class_of(s.at(i), s.above, after).await,
            "RefusedAfterResponse",
            "device {i}"
        );
        let shown = text(s.at(i), s.above, &s.doc).await;
        assert!(
            shown.contains("BEFORE") && !shown.contains("AFTER"),
            "{shown:?}"
        );
    }
    assert!(!s.reads_new(0, bob, "SECRET ").await);
}

/// Bob leaves the team, the space above answers, the team's checkpoint
/// takes effect, and Bob is added to the team again. His units above name
/// the team's roster heads, which have his return in their past: what he
/// writes above stands at every member, his own device included, whatever
/// the responses to his removal (roster.md, 3.11, "Re-entries"), as it
/// does with no checkpoint, and he reads what is written there.
#[tokio::test]
async fn a_member_added_to_the_team_again_writes_above_again() {
    for checkpoint in [false, true] {
        let s = scene(1, 2, NO_FORGETTING).await;
        let bob = 2;
        let (all, rest) = (s.all(), [0, 1, 3]);
        write(s.at(bob), s.above, &s.doc, "ONE ").await;
        s.exchange(&all).await;
        s.remove(0, bob).await;
        s.exchange(&rest).await;
        s.upkeep_in(&[0], &rest, &s.spaces(), s.above, 4).await;
        if checkpoint {
            s.checkpoint_among(&rest).await;
            s.upkeep_in(&rest, &rest, &s.spaces(), s.above, 4).await;
        }
        grant(s.at(0), s.at(bob), s.team, Level::Write).await;
        s.exchange(&all).await;
        s.upkeep(&[0], 4).await;
        let two = write(s.at(bob), s.above, &s.doc, "TWO ").await;
        s.exchange(&all).await;
        for i in all.iter().copied() {
            assert_eq!(
                class_of(s.at(i), s.above, two).await,
                "Valid",
                "device {i}, checkpoint: {checkpoint}"
            );
            assert_eq!(text(s.at(i), s.above, &s.doc).await, "TWO ONE start ");
        }
        assert!(s.reads_new(0, bob, "FRESH ").await);
    }
}

/// Carol grants space U in the team and removes it again, then leaves;
/// Alice removed Carol beside all this, so her removal is late once the
/// team's checkpoint takes effect, and voids U's grant in the whole view:
/// neither the team's last world nor its whole view names U. The grant
/// stood in the stretch before the checkpoint, so a writer of U writes
/// above through it. U then makes Zed a writer: the device that follows
/// along and the one opened again from its store both judge Zed's unit
/// above valid.
#[tokio::test]
async fn a_grant_that_stood_only_in_an_earlier_stretch_is_read_as_its_space_changes() {
    let mut s = scene(2, 2, NO_FORGETTING).await;
    let (alice, carol) = (0, 1);
    let zed = device_on(91, &s.clock, NO_FORGETTING).await;
    let u = s.at(carol).create_space().await.unwrap();
    for i in [0, 2, 3, 4] {
        grant(s.at(carol), s.at(i), u, Level::Write).await;
    }
    grant(s.at(carol), &zed.engine, u, Level::Read).await;
    let late = s
        .at(alice)
        .remove(s.team, MemberRef::device(s.at(carol).device_id()))
        .await
        .unwrap();
    s.at(carol)
        .grant_space(s.team, u, Level::Write)
        .await
        .unwrap();
    for to in [2, 3, 4] {
        carry(s.at(carol), s.at(to), u).await;
        carry(s.at(carol), s.at(to), s.team).await;
    }
    s.at(carol)
        .remove(s.team, MemberRef::space(u.0))
        .await
        .unwrap();
    for to in [2, 3, 4] {
        carry(s.at(carol), s.at(to), s.team).await;
    }
    s.at(carol)
        .remove(s.team, MemberRef::device(s.at(carol).device_id()))
        .await
        .unwrap();
    for to in [2, 3, 4] {
        carry(s.at(carol), s.at(to), s.team).await;
    }
    s.at(2).propose_checkpoint(s.team).await.unwrap();
    for _ in 0..3 {
        for to in [3, 4] {
            carry(s.at(2), s.at(to), s.team).await;
        }
    }
    carry(s.at(2), s.at(alice), u).await;
    carry(s.at(2), s.at(alice), s.team).await;
    s.at(alice).acknowledge_checkpoint(s.team).await.unwrap();
    for _ in 0..2 {
        for to in [1, 2, 3, 4] {
            carry(s.at(alice), s.at(to), s.team).await;
        }
    }
    for i in [0, 2, 3, 4] {
        assert!(in_effect(s.at(i), s.team).await.is_some(), "device {i}");
        assert_eq!(class_of(s.at(i), s.team, late).await, "Late", "device {i}");
    }
    // A change of the team that the space above reads, and one more
    // member, so that each device has refreshed both since.
    let doc = s.at(0).new_document().unwrap();
    for line in ["a", "b"] {
        write(s.at(0), s.team, &doc, line).await;
        for to in [3, 4] {
            carry(s.at(0), s.at(to), s.team).await;
        }
    }
    let other = device_on(95, &s.clock, NO_FORGETTING).await;
    grant(s.at(0), &other.engine, s.team, Level::Read).await;
    for to in [3, 4] {
        carry(s.at(0), s.at(to), s.team).await;
    }
    s.at(carol)
        .set_level(u, MemberRef::device(zed.engine.device_id()), Level::Write)
        .await
        .unwrap();
    carry(s.at(carol), s.at(3), u).await;
    for space in [u, s.team, s.above] {
        carry(s.at(3), &zed.engine, space).await;
    }
    s.restart(3).await;
    carry(s.at(carol), s.at(4), u).await;
    write(s.at(0), s.team, &doc, "c").await;
    carry(s.at(0), s.at(4), s.team).await;
    let unit = write(&zed.engine, s.above, &s.doc, "ZED ").await;
    for i in [3, 4] {
        carry(&zed.engine, s.at(i), s.above).await;
        assert_eq!(
            class_of(s.at(i), s.above, unit).await,
            "Valid",
            "device {i}"
        );
    }
}

/// A space restricted under the team: Bob writes there and leaves the
/// team before its checkpoint. Read through the team's earlier stretch,
/// his text stays at a device that forgets by default, before and after a
/// restart, since it keeps the team's past while it holds the restricted
/// space. A newcomer that forgot the team's past first holds his unit
/// pending, never `NotAWriter`, and shows neither it nor a later edit of
/// the document that builds on it.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn a_space_restricted_under_the_team_keeps_a_former_members_text() {
    let mut s = scene(1, 2, CheckpointPolicy::MANUAL).await;
    let (bob, dora) = (2, 3);
    let inner = s.at(0).create_restricted(s.team).await.unwrap();
    for i in [1, bob, dora] {
        grant(s.at(0), s.at(i), inner, Level::Write).await;
    }
    let spaces = [s.team, inner];
    let all = s.all();
    s.exchange_spaces(&all, &spaces).await;
    let doc = s.at(0).new_document().unwrap();
    write(s.at(0), inner, &doc, "start ").await;
    let unit = write(s.at(bob), inner, &doc, "BOB ").await;
    s.exchange_spaces(&all, &spaces).await;
    s.remove(0, bob).await;
    let rest = [0, 1, dora];
    s.exchange_spaces(&rest, &spaces).await;
    s.upkeep_in(&[0], &rest, &spaces, inner, 3).await;
    s.checkpoint_among(&rest).await;
    for i in rest {
        s.at(i).forget_space(&s.above).await.unwrap();
    }
    assert_eq!(
        s.at(dora).forget_before_checkpoint(s.team).await.unwrap(),
        0,
        "kept while a space restricted under the team is held"
    );
    let later = write(s.at(0), inner, &doc, "LATER ").await;
    s.exchange_spaces(&rest, &spaces).await;
    for round in 0..2 {
        assert_eq!(class_of(s.at(dora), inner, unit).await, "Valid", "{round}");
        let shown = text(s.at(dora), inner, &doc).await;
        assert!(
            shown.contains("LATER") && shown.contains("BOB"),
            "{shown:?}"
        );
        s.restart(dora).await;
    }
    let gwen = s.newcomer_that_forgot(&[]).await;
    grant(s.at(0), s.at(gwen), inner, Level::Write).await;
    s.exchange_spaces(&[0, gwen], &spaces).await;
    s.upkeep_in(&[0], &[0, gwen], &spaces, inner, 2).await;
    assert_eq!(class_of(s.at(gwen), inner, unit).await, "Pending");
    assert_eq!(class_of(s.at(gwen), inner, later).await, "Valid");
    // The later line builds on Bob's, so it waits with it.
    assert_eq!(text(s.at(gwen), inner, &doc).await, "start ");
}

/// W grants the space above, which grants the team. Bob writes in W and
/// leaves the team; the team's checkpoint takes effect. Gwen joins the
/// team and forgets its past before she follows the two spaces: the space
/// above holds its own history whole, but reads one she does not, so
/// Bob's unit in W stays pending at her, also after a restart, and is
/// never `Dropped`.
#[tokio::test]
async fn a_newcomer_two_levels_up_holds_a_former_members_text_pending() {
    let mut s = scene(1, 2, NO_FORGETTING).await;
    let bob = 2;
    let w = s.at(0).create_space().await.unwrap();
    s.at(0).grant_space(w, s.above, Level::Write).await.unwrap();
    let doc = s.at(0).new_document().unwrap();
    write(s.at(0), w, &doc, "start ").await;
    let spaces = [s.team, s.above, w];
    let all = s.all();
    s.exchange_spaces(&all, &spaces).await;
    let unit = write(s.at(bob), w, &doc, "BOB ").await;
    s.exchange_spaces(&all, &spaces).await;
    s.remove(0, bob).await;
    let rest = [0, 1, 3];
    s.exchange_spaces(&rest, &spaces).await;
    s.upkeep_in(&[0], &rest, &spaces, w, 4).await;
    s.checkpoint_among(&rest).await;
    s.upkeep_in(&rest, &rest, &spaces, w, 4).await;
    let gwen = s.newcomer_that_forgot(&[s.above, w]).await;
    for round in 0..2 {
        assert_eq!(class_of(s.at(gwen), w, unit).await, "Pending", "{round}");
        assert_eq!(text(s.at(gwen), w, &doc).await, "start ");
        s.restart(gwen).await;
    }
}

/// W grants A, which grants the team T, with space IDs in the order W, A,
/// T, so that a pass over the spaces at opening refreshes each one before
/// the space it reads. Dora, opened again from her store, judges W as
/// before: she reaches it, and Bob's unit there through A and T is valid.
#[tokio::test]
async fn a_device_opened_again_reads_a_team_of_a_team_as_before() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let mut devs = Vec::new();
    for k in 0..4 {
        devs.push(device_on(10 + k, &clock, NO_FORGETTING).await);
    }
    let alice = &devs[0].engine;
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(alice.create_space().await.unwrap());
    }
    ids.sort();
    let (w, a, t) = (ids[0], ids[1], ids[2]);
    for dev in &devs[1..] {
        grant(alice, &dev.engine, t, Level::Write).await;
    }
    alice.grant_space(a, t, Level::Write).await.unwrap();
    alice.grant_space(w, a, Level::Write).await.unwrap();
    let doc = alice.new_document().unwrap();
    write(alice, w, &doc, "start ").await;
    let mut s = Scene {
        devs,
        admins: 0,
        team: t,
        above: a,
        doc,
        clock,
    };
    let (bob, dora) = (2, 3);
    let spaces = [t, a, w];
    s.exchange_spaces(&s.all(), &spaces).await;
    let unit = write(s.at(bob), w, &s.doc, "BOB ").await;
    s.exchange_spaces(&s.all(), &spaces).await;
    let before = verdict_map(s.at(dora), w).await;
    assert_eq!(before.get(&unit).map(String::as_str), Some("Valid"));
    s.restart(dora).await;
    assert_eq!(verdict_map(s.at(dora), w).await, before);
    assert_eq!(
        s.at(dora)
            .read(&w, |r| r.level_of(&s.at(dora).device_id()))
            .await
            .unwrap(),
        Some(Level::Write)
    );
    assert_eq!(text(s.at(dora), w, &s.doc).await, "BOB start ");
}

/// Dora takes the team's checkpoint after everything else: the space
/// above first, then the team's events, then its objects, the
/// checkpoint's record last. Fay joined the team after its checkpoint and
/// wrote above; only the record lets Dora read the team's last world,
/// where Fay's grant is. The space above reads the team as the record
/// gives it at once, with no other event: Dora judges it as Alice does
/// and shows the same text.
#[tokio::test]
async fn the_space_above_reads_a_team_record_that_arrives_last() {
    let mut s = scene(1, 3, NO_FORGETTING).await;
    let dora = 4;
    let rest = [0, 1, 2, 3];
    s.checkpoint_among(&rest).await;
    s.upkeep_in(&rest, &rest, &s.spaces(), s.above, 3).await;
    let fay = device_on(66, &s.clock, NO_FORGETTING).await;
    grant(s.at(0), &fay.engine, s.team, Level::Write).await;
    s.devs.push(fay);
    let fay = s.devs.len() - 1;
    let here = [0, 1, 2, 3, fay];
    s.exchange(&here).await;
    s.upkeep_in(&[0], &here, &s.spaces(), s.above, 3).await;
    let line = write(s.at(fay), s.above, &s.doc, "FAY ").await;
    s.exchange(&here).await;
    assert_eq!(class_of(s.at(0), s.above, line).await, "Valid");
    carry(s.at(0), s.at(dora), s.above).await;
    s.at(dora)
        .ingest(s.team, s.at(0).events(&s.team).await)
        .await
        .unwrap();
    let missing = s.at(dora).missing_objects(&s.team).await;
    assert!(!missing.is_empty(), "the record comes after the events");
    for locator in missing {
        if let Some(object) = s.at(0).stored_object(&s.team, &locator).await {
            s.at(dora)
                .receive_object(s.team, &locator, &object)
                .await
                .unwrap();
        }
    }
    assert!(in_effect(s.at(dora), s.team).await.is_some());
    assert_eq!(class_of(s.at(dora), s.above, line).await, "Valid");
    assert_eq!(
        verdict_map(s.at(dora), s.above).await,
        verdict_map(s.at(0), s.above).await
    );
    assert_eq!(
        text(s.at(dora), s.above, &s.doc).await,
        text(s.at(0), s.above, &s.doc).await
    );
}

/// Bob is removed from the team before its checkpoint and the space above
/// answers, naming the team's rotation. Gwen joins the team and forgets
/// its past, then follows the space above, whose events name that
/// rotation and others she forgot. They are held for her (roster.md,
/// 3.15.8, "What was forgotten"): she reaches the space above, sees no
/// response owed there, and her upkeep signs no key event. Erin, a member granted before the
/// checkpoint, whose keys Gwen has only from the checkpoint's record,
/// writes above afterwards: her line is valid at Gwen and shown.
#[tokio::test]
async fn a_newcomer_that_forgot_the_team_past_rests_above_and_reads_older_members() {
    let mut s = scene(1, 3, NO_FORGETTING).await;
    let (bob, erin) = (2, 3);
    write(s.at(erin), s.above, &s.doc, "ERIN ").await;
    s.exchange(&s.all()).await;
    s.remove(0, bob).await;
    let rest = [0, 1, 3, 4];
    s.exchange(&rest).await;
    let answered = s.upkeep_in(&[0], &rest, &s.spaces(), s.above, 3).await;
    assert!(answered.iter().sum::<usize>() >= 1, "{answered:?}");
    s.checkpoint_among(&rest).await;
    s.upkeep_in(&rest, &rest, &s.spaces(), s.above, 3).await;
    let gwen = s.newcomer_that_forgot(&[s.above]).await;
    let here = [0, 1, 3, 4, gwen];
    assert_eq!(
        s.at(gwen)
            .read(&s.above, |r| r.level_of(&s.at(gwen).device_id()))
            .await
            .unwrap(),
        Some(Level::Write)
    );
    assert_eq!(s.at(gwen).owed_responses(&s.above).await, []);
    let signed = s.upkeep_in(&[gwen], &here, &s.spaces(), s.above, 6).await;
    assert_eq!(signed.iter().sum::<usize>(), 0, "{signed:?}");
    let line = write(s.at(erin), s.above, &s.doc, "AGAIN ").await;
    s.exchange(&here).await;
    assert_eq!(class_of(s.at(gwen), s.above, line).await, "Valid");
    assert_eq!(
        text(s.at(gwen), s.above, &s.doc).await,
        text(s.at(0), s.above, &s.doc).await
    );
    all_valid(s.at(gwen), s.above).await;
}

/// Alice removes Bob from the team, and the space above answers at once,
/// beside a checkpoint that the other administrator proposes; Alice votes
/// for it after her removal, which is then late (roster.md, 3.15.5). Her
/// device signs the removal again after the checkpoint before it votes
/// (3.15.7, "Work concurrent with a checkpoint"), so Bob stays out. The
/// space's first response names that late event of the team, held and
/// void: upkeep answers the checkpoint and the removal signed again, then
/// rests, every event above is valid, and Bob reads nothing written there
/// afterwards.
#[tokio::test]
async fn a_response_above_to_a_late_removal_in_the_team_rests() {
    let s = scene(1, 2, NO_FORGETTING).await;
    let bob = 2;
    let all = s.all();
    let removal = s
        .at(0)
        .remove(s.team, MemberRef::device(s.at(bob).device_id()))
        .await
        .unwrap();
    let answered = s.upkeep_in(&[0], &[0], &s.spaces(), s.above, 2).await;
    assert!(answered.iter().sum::<usize>() >= 1, "{answered:?}");
    s.at(1).propose_checkpoint(s.team).await.unwrap();
    carry(s.at(1), s.at(0), s.team).await;
    s.at(0).acknowledge_checkpoint(s.team).await.unwrap();
    for _ in 0..3 {
        for (from, to) in [(0, 1), (1, 0)] {
            carry(s.at(from), s.at(to), s.team).await;
            s.at(to).acknowledge_checkpoint(s.team).await.unwrap();
        }
    }
    s.exchange(&all).await;
    for i in all.iter().copied().filter(|&i| i != bob) {
        assert!(in_effect(s.at(i), s.team).await.is_some(), "device {i}");
        assert_eq!(
            class_of(s.at(i), s.team, removal).await,
            "Late",
            "device {i}"
        );
        assert!(
            !s.at(i)
                .read(&s.team, |r| r
                    .roster()
                    .is_in(&MemberRef::device(s.at(bob).device_id())))
                .await
                .unwrap(),
            "device {i}"
        );
    }
    // Bob cannot open the rotation that left him out, so he does not
    // run upkeep: he would answer with the state he holds.
    let signed = s
        .upkeep_in(&[0, 1, 3], &all, &s.spaces(), s.above, 10)
        .await;
    assert!(
        signed[2..].iter().sum::<usize>() == 0,
        "answered, then at rest: {signed:?}"
    );
    for i in all.into_iter().filter(|&i| i != bob) {
        all_valid(s.at(i), s.above).await;
    }
    assert!(!s.reads_new(0, bob, "AFTER ").await);
}

/// As above, but the removal is by Dora, the team's recovery member,
/// `administer` and marked `frasil.dormant`, whom the checkpoint does not
/// wait for (roster.md, 3.15.4, "Votes and effect"). She removes Bob and
/// the space above answers at once, beside a checkpoint the other
/// administrator proposes; Alice and that administrator vote it into
/// effect without her. Nothing signs her removal again before the effect,
/// so it is late and Bob a member of the team again: upkeep answers the
/// checkpoint and then rests, every event above is valid, and Bob reads
/// what is written there.
#[tokio::test]
async fn a_response_above_to_a_late_removal_not_signed_again_rests_and_lets_the_member_back() {
    let mut s = scene(1, 2, NO_FORGETTING).await;
    let bob = 2;
    let dora = device_on(70, &s.clock, NO_FORGETTING).await;
    s.at(0)
        .grant_recovery_member(
            s.team,
            dora.engine.public_keys().clone(),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    s.devs.push(dora);
    let dora = s.devs.len() - 1;
    let all = s.all();
    s.exchange(&all).await;
    let removal = s
        .at(dora)
        .remove(s.team, MemberRef::device(s.at(bob).device_id()))
        .await
        .unwrap();
    let answered = s.upkeep_in(&[dora], &[dora], &s.spaces(), s.above, 2).await;
    assert!(answered.iter().sum::<usize>() >= 1, "{answered:?}");
    s.at(1).propose_checkpoint(s.team).await.unwrap();
    for _ in 0..3 {
        for (from, to) in [(1, 0), (0, 1)] {
            carry(s.at(from), s.at(to), s.team).await;
            s.at(to).acknowledge_checkpoint(s.team).await.unwrap();
        }
    }
    s.exchange(&all).await;
    for i in all.iter().copied().filter(|&i| i != dora) {
        assert!(in_effect(s.at(i), s.team).await.is_some(), "device {i}");
        assert_eq!(
            class_of(s.at(i), s.team, removal).await,
            "Late",
            "device {i}"
        );
        assert!(
            s.at(i)
                .read(&s.team, |r| r
                    .roster()
                    .is_in(&MemberRef::device(s.at(bob).device_id())))
                .await
                .unwrap(),
            "device {i}"
        );
    }
    let signed = s
        .upkeep_in(&[0, 1, 3], &all, &s.spaces(), s.above, 10)
        .await;
    assert!(
        signed[2..].iter().sum::<usize>() == 0,
        "answered, then at rest: {signed:?}"
    );
    for i in all.iter().copied().filter(|&i| i != dora) {
        all_valid(s.at(i), s.above).await;
    }
    assert!(s.reads_new(0, bob, "AFTER ").await);
}

/// Bob is removed from the team before its checkpoint and the space above
/// answers; the checkpoint takes effect; Hugo, a direct member of the
/// space above, is then removed there. The rotation that answers him
/// seals to the team's rotations in force, read across the team's
/// stretches: Bob reads nothing written above afterwards, and every
/// member does.
#[tokio::test]
async fn a_member_removed_before_the_team_checkpoint_reads_nothing_after_a_later_rotation() {
    let mut s = scene(1, 2, NO_FORGETTING).await;
    let bob = 2;
    let hugo = device_on(60, &s.clock, NO_FORGETTING).await;
    grant(s.at(0), &hugo.engine, s.above, Level::Write).await;
    s.devs.push(hugo);
    let hugo = s.devs.len() - 1;
    s.exchange(&s.all()).await;
    s.remove(0, bob).await;
    let rest = [0, 1, 3, hugo];
    s.exchange(&rest).await;
    let answered = s.upkeep_in(&[0], &rest, &s.spaces(), s.above, 3).await;
    assert!(answered.iter().sum::<usize>() >= 1, "{answered:?}");
    s.checkpoint_among(&[0, 1, 3]).await;
    s.exchange(&rest).await;
    s.at(0)
        .remove(s.above, MemberRef::device(s.at(hugo).device_id()))
        .await
        .unwrap();
    let others = [0, 1, 3];
    s.exchange(&others).await;
    let signed = s.upkeep_in(&[0], &others, &s.spaces(), s.above, 4).await;
    assert!(signed.iter().sum::<usize>() >= 1, "{signed:?}");
    for (who, line) in [(bob, "B "), (hugo, "H "), (1, "C "), (3, "D ")] {
        assert_eq!(
            s.reads_new(0, who, line).await,
            who != bob && who != hugo,
            "device {who}"
        );
    }
}

/// A device that forgot the team's past before the space above answered
/// the team's checkpoint finds no principal of the team in force there. An
/// admission "from now on" in the team, then a removal: its answer breaks
/// for the admission it did not name (keys.md, 3.10 Cascades), so the
/// member admitted reads nothing from before.
#[tokio::test]
async fn an_answer_with_no_principal_in_force_breaks_for_an_earlier_admission() {
    let mut s = scene(1, 2, NO_FORGETTING).await;
    s.checkpoint().await;
    let gwen = s.newcomer_that_forgot(&[s.above]).await;
    let nina = device_on(88, &s.clock, NO_FORGETTING).await;
    s.at(0)
        .grant_device(
            s.team,
            nina.engine.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    s.remove(0, 3).await;
    carry(s.at(0), s.at(gwen), s.team).await;
    let mut rotations = 0;
    for _ in 0..6 {
        let done = s.at(gwen).maintain(s.above).await.unwrap();
        rotations += usize::from(done.rotation.is_some());
        s.clock.advance(20);
    }
    assert_eq!(rotations, 1, "one answer, then rest");
    for space in s.spaces() {
        carry(s.at(gwen), &nina.engine, space).await;
    }
    assert_eq!(text(&nina.engine, s.above, &s.doc).await, "");
}

/// A member removed from the team and added again, whose removal the space
/// above answered: its key events there are refused, so its device signs
/// none, however long no other device answers a change of the team.
#[tokio::test]
async fn a_member_added_to_the_team_again_signs_no_key_event_above() {
    let s = scene(1, 2, NO_FORGETTING).await;
    let (bob, rest) = (2, [0, 1, 3]);
    s.remove(0, bob).await;
    s.exchange(&rest).await;
    s.upkeep_in(&[0], &rest, &s.spaces(), s.above, 4).await;
    grant(s.at(0), s.at(bob), s.team, Level::Write).await;
    s.exchange(&s.all()).await;
    // Another member leaves, and only Bob hears of it.
    s.remove(1, 3).await;
    carry(s.at(1), s.at(bob), s.team).await;
    let alone = s.upkeep_in(&[bob], &[bob], &s.spaces(), s.above, 5).await;
    assert_eq!(alone, [0; 5], "nothing every replica would refuse");
    let here = [0, 1, bob];
    s.exchange(&here).await;
    let answered = s.upkeep_in(&[0], &here, &s.spaces(), s.above, 4).await;
    assert_eq!(answered.iter().sum::<usize>(), 1, "{answered:?}");
}
