//! A space that grants a team answers each checkpoint of the team that
//! takes effect with a key change (keys.md, 3.10 Cascades, and 3.17 Keys
//! after a checkpoint; roster.md, 3.15.8, "A granted space checkpoints").
//! An event of the team the checkpoint left late counts for nothing there,
//! and neither do the keys it handed out; the space above changes its key
//! for the checkpoint's grant key alone, so a device such an event gave a
//! team grant key opens nothing written above after the answer. One
//! checkpoint costs one key change per granting space, which nothing
//! answers again, and a device that knows of the checkpoint writes nothing
//! above until the key has changed.
#![cfg(feature = "adapter-loro")]

use frasil::CheckpointPolicy;
use frasil::advanced::platform::ManualClock;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::sync::Arc;

/// Alice founds the team; two more administrators; Bob and Dora write.
const ALICE: usize = 0;
const ADMIN1: usize = 1;
const ADMIN2: usize = 2;
const BOB: usize = 3;
const DORA: usize = 4;
/// Finn was never in the team.
const FINN: usize = 5;

const NO_FORGETTING: CheckpointPolicy = CheckpointPolicy::MANUAL.forgetting(false);

/// A device on the scene's clock, with what opens it again from its store.
struct Device {
    engine: Engine,
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

async fn device_on(key: u8, clock: &Arc<ManualClock>, policy: CheckpointPolicy) -> Device {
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

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &object).await.unwrap();
        }
    }
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    match device.document(&space, &doc.stream()).await {
        Ok(doc) => doc.get_text("body").to_string(),
        Err(_) => String::new(),
    }
}

async fn class_of(device: &Engine, space: EventId, id: EventId) -> String {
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

async fn all_valid(device: &Engine, space: EventId) {
    for signed in device.events(&space).await {
        let id = frasil_events::decode(&signed).unwrap().id();
        assert_eq!(class_of(device, space, id).await, "Valid");
    }
}

async fn in_effect(device: &Engine, space: EventId) -> Option<frasil::CheckpointId> {
    device.checkpoint_status(&space).await.unwrap().in_effect
}

/// Whether the write failed because a key change is due first.
fn held_back<T: std::fmt::Debug>(written: &frasil::Result<T>) -> bool {
    matches!(written, Err(frasil::Error::RotationDue))
}

/// A key event upkeep signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KeyEvent {
    at: usize,
    space: EventId,
    id: EventId,
    rotates: bool,
}

/// The key events devices signed over a stretch of upkeep.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Signed(Vec<KeyEvent>);

impl Signed {
    /// The rotations signed in `space`, but by `outside`, a device no
    /// member counts in it.
    fn rotations(&self, space: EventId) -> usize {
        self.count(space, true)
    }

    fn deliveries(&self, space: EventId) -> usize {
        self.count(space, false)
    }

    fn count(&self, space: EventId, rotates: bool) -> usize {
        self.0
            .iter()
            .filter(|e| e.space == space && e.rotates == rotates && e.at != OUTSIDE)
            .count()
    }

    fn total(&self) -> usize {
        self.0.iter().filter(|e| e.at != OUTSIDE).count()
    }
}

/// Stands for the device the case hands keys, once the scene records it
/// (`Scene::outside`): what it signs is counted apart.
const OUTSIDE: usize = usize::MAX;

/// What a device opens of a line Alice writes above.
#[derive(Debug, PartialEq, Eq)]
struct Opened {
    /// It holds the content key of every rotation of the state the line is
    /// sealed under, so it derives that state.
    derives: bool,
    /// It shows the line.
    reads: bool,
}

/// Neither derives the state nor shows the line.
const NOTHING: Opened = Opened {
    derives: false,
    reads: false,
};

/// A team and a space above that grants it at `write`, directly or, with
/// `nested`, through a middle team; one document above.
struct Scene {
    devs: Vec<Device>,
    team: EventId,
    mid: Option<EventId>,
    above: EventId,
    doc: Opening,
    clock: Arc<ManualClock>,
    /// The device a late event handed keys, which no member counts in
    /// the team: it reads the team without the checkpoint that leaves it
    /// out, and what it signs every member refuses.
    outside: Option<usize>,
}

async fn scene(nested: bool) -> Scene {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let mut devs = Vec::new();
    for k in 0..6u8 {
        devs.push(device_on(10 + k, &clock, NO_FORGETTING).await);
    }
    let alice = &devs[ALICE].engine;
    let team = alice.create_space().await.unwrap();
    for (i, dev) in devs.iter().enumerate().take(FINN).skip(1) {
        let keys = dev.engine.public_keys().clone();
        let history = HistoryMode::WithHistory;
        if i <= ADMIN2 {
            alice
                .grant_administrator(team, keys, 10, history, Via::Code)
                .await
                .unwrap();
        } else {
            alice
                .grant_device(team, keys, Level::Write, history, Via::Code)
                .await
                .unwrap();
        }
    }
    let above = alice.create_space().await.unwrap();
    let mid = if nested {
        let mid = alice.create_space().await.unwrap();
        alice.grant_space(mid, team, Level::Write).await.unwrap();
        alice.grant_space(above, mid, Level::Write).await.unwrap();
        Some(mid)
    } else {
        alice.grant_space(above, team, Level::Write).await.unwrap();
        None
    };
    let doc = alice.new_document().unwrap();
    alice
        .edit_document(above, &doc, |d| {
            d.get_text("body").insert(0, "start ").unwrap();
        })
        .await
        .unwrap();
    let s = Scene {
        devs,
        team,
        mid,
        above,
        doc,
        clock,
        outside: None,
    };
    s.exchange(&[ALICE, ADMIN1, ADMIN2, BOB, DORA]).await;
    s
}

impl Scene {
    fn at(&self, i: usize) -> &Engine {
        &self.devs[i].engine
    }

    fn spaces(&self) -> Vec<EventId> {
        let mut out = vec![self.team];
        out.extend(self.mid);
        out.push(self.above);
        out
    }

    /// Every device among `among` carries every space from every other,
    /// twice, so that what a device signs on arrival travels too.
    async fn exchange(&self, among: &[usize]) {
        for _ in 0..2 {
            for &from in among {
                for &to in among {
                    if from != to {
                        for space in self.spaces() {
                            carry(self.at(from), self.at(to), space).await;
                        }
                    }
                }
            }
        }
    }

    async fn hand(&self, from: usize, to: usize) {
        for space in self.spaces() {
            carry(self.at(from), self.at(to), space).await;
        }
    }

    /// `rounds` passes of upkeep at each of `by`, in every space, `step`
    /// seconds apart. Every device of `among` is online: what one signs
    /// reaches the others before the next one's upkeep.
    async fn upkeep(&self, by: &[usize], among: &[usize], rounds: usize, step: u64) -> Signed {
        let mut out = Signed::default();
        for _ in 0..rounds {
            for &at in by {
                let who = if Some(at) == self.outside {
                    OUTSIDE
                } else {
                    at
                };
                for space in self.spaces() {
                    let done = self.at(at).maintain(space).await.unwrap();
                    for (id, rotates) in [(done.rotation, true), (done.delivery, false)] {
                        if let Some(id) = id {
                            out.0.push(KeyEvent {
                                at: who,
                                space,
                                id,
                                rotates,
                            });
                        }
                    }
                    let _ = self.at(at).top_up(space).await;
                }
                self.exchange(among).await;
            }
            self.clock.advance(step);
        }
        out
    }

    async fn remove(&self, by: usize, who: usize) -> EventId {
        self.at(by)
            .remove(self.team, MemberRef::device(self.at(who).device_id()))
            .await
            .unwrap()
    }

    async fn grant(&self, by: usize, who: usize, history: HistoryMode) -> EventId {
        self.at(by)
            .grant_device(
                self.team,
                self.at(who).public_keys().clone(),
                Level::Write,
                history,
                Via::Code,
            )
            .await
            .unwrap()
    }

    /// A checkpoint of the team that Alice proposes on her view, voted
    /// into effect by the administrators among `voters`.
    async fn team_checkpoint(&self, voters: &[usize]) {
        let team = self.team;
        self.at(ALICE).propose_checkpoint(team).await.unwrap();
        for _ in 0..3 {
            for &at in voters {
                for &from in voters {
                    if at != from {
                        carry(self.at(from), self.at(at), team).await;
                    }
                }
                self.at(at).acknowledge_checkpoint(team).await.unwrap();
            }
        }
        for &at in voters {
            assert!(
                in_effect(self.at(at), team).await.is_some(),
                "the team's checkpoint is in effect at device {at}"
            );
        }
    }

    /// Alice writes `line` above and hands what she holds to `who`: what
    /// `who` opens of it.
    async fn opens(&self, who: usize, line: &str) -> Opened {
        self.opens_from(ALICE, who, line).await
    }

    /// `by` writes `line` above and hands what it holds to `who`: what
    /// `who` opens of it.
    async fn opens_from(&self, by: usize, who: usize, line: &str) -> Opened {
        let sealed_under = self
            .at(by)
            .read(&self.above, |r| r.current().map(|c| c.ids().to_vec()))
            .await
            .unwrap()
            .unwrap();
        self.at(by)
            .edit_document(self.above, &self.doc, |d| {
                d.get_text("body").insert(0, line).unwrap();
            })
            .await
            .unwrap();
        self.hand(by, who).await;
        let mut derives = true;
        for rotation in sealed_under {
            derives &= self
                .at(who)
                .read(&self.above, move |r| r.secrets_held(&rotation))
                .await
                .unwrap_or(false);
        }
        let reads = text(self.at(who), self.above, &self.doc)
            .await
            .contains(line.trim());
        Opened { derives, reads }
    }

    /// Opens device `i` again from its store.
    async fn restart(&mut self, i: usize) {
        let dev = &self.devs[i];
        let engine = Engine::open(
            dev.platform.clone(),
            &dev.sealed,
            &[dev.key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        engine.set_checkpoint_policy(NO_FORGETTING);
        self.devs[i].engine = engine;
    }

    /// Whether `at` writes above now.
    async fn write(&self, at: usize, line: &str) -> frasil::Result<EventId> {
        self.at(at)
            .edit_document(self.above, &self.doc, |d| {
                d.get_text("body").insert(0, line).unwrap();
            })
            .await
    }
}

/// How the member handed keys came to hold them.
#[derive(Clone, Copy, Debug)]
struct Case {
    nested: bool,
    /// Another administrator removes Bob again after the return.
    second: bool,
    history: HistoryMode,
    remover: usize,
    returner: usize,
    /// The device handed keys is Finn, never in the team: no first removal.
    fresh: bool,
    /// The returner's upkeep answers the return above before the
    /// checkpoint.
    answer_return: bool,
    /// The team's checkpoint takes effect; otherwise none does.
    checkpoint: bool,
}

const BASE: Case = Case {
    nested: false,
    second: false,
    history: HistoryMode::WithHistory,
    remover: ADMIN1,
    returner: ADMIN2,
    fresh: false,
    answer_return: false,
    checkpoint: true,
};

/// What came of a case.
struct Outcome {
    s: Scene,
    who: usize,
    grant: EventId,
    /// Before the checkpoint, with the grant handed over: what `who` opens.
    before: Opened,
    /// The upkeep after the checkpoint, every device online.
    signed: Signed,
}

/// Bob is removed from the team (unless the case is `fresh`), and the
/// space above answers; an administrator grants him (or Finn) the team
/// again; Alice, who has not seen that grant, proposes a checkpoint of the
/// team, which the administrators vote into effect. The grant's signer
/// hands it to its device, and every device then runs upkeep online.
async fn late_grant(c: Case) -> Outcome {
    let (s, who, grant, before) = until_checkpoint(c).await;
    let all = [ALICE, ADMIN1, ADMIN2, DORA, who];
    s.exchange(&all).await;
    let signed = s.upkeep(&all, &all, 6, 10).await;
    // The device handed keys cannot open the checkpoint, which leaves it
    // out, so it does not judge the grant.
    if c.checkpoint {
        for i in [ALICE, ADMIN1, ADMIN2, DORA] {
            assert_eq!(class_of(s.at(i), s.team, grant).await, "Late", "device {i}");
        }
    }
    Outcome {
        s,
        who,
        grant,
        before,
        signed,
    }
}

/// [`late_grant`] up to the checkpoint and the hand-over, with no upkeep
/// after it: the scene, the device handed keys, the grant, and what that
/// device opened before the checkpoint.
async fn until_checkpoint(c: Case) -> (Scene, usize, EventId, Opened) {
    let mut s = scene(c.nested).await;
    let who = if c.fresh { FINN } else { BOB };
    let rest = [ALICE, ADMIN1, ADMIN2, DORA];
    if !c.fresh {
        s.remove(c.remover, BOB).await;
        s.exchange(&rest).await;
        let answered = s.upkeep(&rest, &rest, 3, 10).await;
        assert_eq!(answered.rotations(s.above), 1, "{answered:?}");
        s.hand(ALICE, BOB).await;
        assert!(
            !s.opens(BOB, "REMOVED ").await.reads,
            "the removal is answered above"
        );
        s.exchange(&rest).await;
    }
    let grant = s.grant(c.returner, who, c.history).await;
    if c.answer_return {
        for _ in 0..3 {
            s.at(c.returner).maintain(s.above).await.unwrap();
            if let Some(mid) = s.mid {
                s.at(c.returner).maintain(mid).await.unwrap();
            }
            s.clock.advance(60);
        }
    }
    if c.second {
        let by = if c.returner == ADMIN1 { ADMIN2 } else { ADMIN1 };
        carry(s.at(c.returner), s.at(by), s.team).await;
        s.remove(by, who).await;
    }
    s.hand(c.returner, who).await;
    let before = s.opens_from(c.returner, who, "BEFORE ").await;
    if c.checkpoint {
        s.team_checkpoint(&[ALICE, ADMIN1, ADMIN2]).await;
    }
    s.hand(c.returner, who).await;
    if c.checkpoint {
        s.outside = Some(who);
    }
    (s, who, grant, before)
}

/// After the answer, nothing is due anywhere: five more rounds of upkeep
/// at every member sign nothing, and a further pass signs nothing either.
/// The device handed keys holds the answer sealed, so what it signs is
/// beside the answer, never after it: every member judges it alike, valid
/// when the canonical order places it before the answer and refused when
/// after (roster.md, 3.10 The write rule, "Order"), and either way the
/// device opens nothing written above afterwards.
async fn at_rest(o: &Outcome) {
    let all = [ALICE, ADMIN1, ADMIN2, DORA, o.who];
    let more = o.s.upkeep(&all, &all, 5, 60).await;
    assert_eq!(more.total(), 0, "nothing after the answer: {more:?}");
    for e in more.0.iter().filter(|e| e.at == OUTSIDE) {
        let class = class_of(o.s.at(ALICE), e.space, e.id).await;
        assert!(
            class == "Valid" || class == "RefusedAfterResponse",
            "{e:?}: {class}"
        );
        for i in [ADMIN1, ADMIN2, DORA] {
            assert_eq!(class_of(o.s.at(i), e.space, e.id).await, class, "{e:?}");
        }
    }
    if o.s.outside.is_some() {
        assert_eq!(o.s.opens(o.who, "AT REST ").await, NOTHING);
        o.s.exchange(&all).await;
    }
    for i in [ALICE, ADMIN1, ADMIN2, DORA] {
        for space in o.s.spaces() {
            assert_eq!(
                o.s.at(i).maintain(space).await.unwrap(),
                frasil::advanced::maintenance::Maintained::default(),
                "device {i}"
            );
        }
    }
    // The device handed keys reads the team without the checkpoint, and
    // is in no space above: what it owes there it cannot sign.
    for i in [ALICE, ADMIN1, ADMIN2, DORA] {
        for space in o.s.spaces() {
            assert_eq!(o.s.at(i).owed_responses(&space).await, [], "device {i}");
        }
    }
}

/// A member removed from the team, answered above, and added back by
/// another administrator beside the team's checkpoint: the checkpoint
/// leaves the return late, and the space above answers it with one key
/// change, which Bob does not open. He derived the state above before the
/// checkpoint, through the return.
#[tokio::test]
async fn a_return_the_team_checkpoint_left_late_opens_nothing_above() {
    return_left_late(false).await;
}

/// As above, with a second removal of Bob beside the checkpoint, which the
/// checkpoint leaves late too: still one key change above.
#[tokio::test]
async fn a_return_and_a_second_removal_left_late_open_nothing_above() {
    return_left_late(true).await;
}

async fn return_left_late(second: bool) {
    let o = late_grant(Case { second, ..BASE }).await;
    assert!(o.before.derives, "second removal: {second}");
    assert_eq!(
        o.s.opens(BOB, "NEW ").await,
        NOTHING,
        "second removal: {second}"
    );
    assert_eq!(
        (
            o.signed.rotations(o.s.above),
            o.signed.deliveries(o.s.above)
        ),
        (1, 0),
        "one key change above, second removal: {second}: {:?}",
        o.signed
    );
    assert_eq!(o.signed.rotations(o.s.team), 0, "{:?}", o.signed);
    for i in [ALICE, ADMIN1, ADMIN2, DORA] {
        assert_eq!(
            o.s.at(i)
                .read(&o.s.team, |r| r.level_of(&o.s.at(BOB).device_id()))
                .await
                .unwrap(),
            None
        );
        all_valid(o.s.at(i), o.s.above).await;
    }
    assert!(o.s.opens(DORA, "DORA ").await.reads);
    at_rest(&o).await;
}

/// One administrator removes Bob and adds him back, while Alice proposes
/// the checkpoint on a view without the return.
#[tokio::test]
async fn one_administrator_removes_and_returns_beside_another_ones_checkpoint() {
    let o = late_grant(Case {
        remover: ADMIN2,
        returner: ADMIN2,
        ..BASE
    })
    .await;
    assert!(o.before.derives);
    assert_eq!(o.s.opens(BOB, "NEW ").await, NOTHING);
    assert_eq!(o.signed.rotations(o.s.above), 1, "{:?}", o.signed);
    at_rest(&o).await;
}

/// Finn, never in the team, is granted it by an event the checkpoint
/// leaves late: he reads above before the checkpoint and nothing written
/// there after its answer.
#[tokio::test]
async fn a_device_never_in_the_team_granted_by_a_late_event_opens_nothing_above() {
    let o = late_grant(Case {
        fresh: true,
        ..BASE
    })
    .await;
    assert!(o.before.reads, "Finn read above through the grant");
    assert_eq!(o.s.opens(FINN, "NEW ").await, NOTHING);
    assert_eq!(o.signed.rotations(o.s.above), 1, "{:?}", o.signed);
    at_rest(&o).await;
}

/// The space above grants a middle team, which grants the team: the
/// middle team answers the checkpoint with one key change, the space above
/// answers that one with one of its own, and nothing else is signed.
#[tokio::test]
async fn a_team_inside_a_team_changes_each_key_once() {
    let o = late_grant(Case {
        nested: true,
        ..BASE
    })
    .await;
    let mid = o.s.mid.unwrap();
    assert!(o.before.derives);
    assert_eq!(o.s.opens(BOB, "NEW ").await, NOTHING);
    assert_eq!(
        (
            o.signed.rotations(o.s.team),
            o.signed.rotations(mid),
            o.signed.rotations(o.s.above)
        ),
        (0, 1, 1),
        "{:?}",
        o.signed
    );
    assert_eq!(o.signed.total(), 2, "{:?}", o.signed);
    at_rest(&o).await;
}

/// A return "from now on" that the space above answered before the
/// checkpoint: Bob derives the state above before it, and not the state
/// written under after the answer.
#[tokio::test]
async fn a_return_from_now_on_answered_above_opens_nothing_after_the_answer() {
    from_now_on_left_late(false).await;
}

/// As above, with a second removal beside the checkpoint.
#[tokio::test]
async fn a_return_from_now_on_and_a_second_removal_open_nothing_after_the_answer() {
    from_now_on_left_late(true).await;
}

async fn from_now_on_left_late(second: bool) {
    let o = late_grant(Case {
        history: HistoryMode::FromNowOn,
        answer_return: true,
        second,
        ..BASE
    })
    .await;
    assert!(o.before.derives, "second removal: {second}");
    assert_eq!(
        o.s.opens(BOB, "NEW ").await,
        NOTHING,
        "second removal: {second}"
    );
    assert_eq!(o.signed.rotations(o.s.above), 1, "{:?}", o.signed);
    at_rest(&o).await;
}

/// Bob opens the key above after his return with no checkpoint, as a
/// member does, and the space above signs nothing for the return: the
/// rule changes nothing where the return counts.
#[tokio::test]
async fn a_return_that_counts_still_reads_above() {
    let o = late_grant(Case {
        checkpoint: false,
        ..BASE
    })
    .await;
    assert_eq!(class_of(o.s.at(ALICE), o.s.team, o.grant).await, "Valid");
    assert_eq!(o.signed.rotations(o.s.above), 0, "{:?}", o.signed);
    assert_eq!(
        o.s.opens(BOB, "NEW ").await,
        Opened {
            derives: true,
            reads: true
        }
    );
}

/// A return and a second removal, with no checkpoint: the space above
/// changes its key for the second removal as before, once.
#[tokio::test]
async fn a_second_removal_with_no_checkpoint_is_answered_as_before() {
    let o = late_grant(Case {
        checkpoint: false,
        second: true,
        ..BASE
    })
    .await;
    assert_eq!(o.signed.rotations(o.s.above), 1, "{:?}", o.signed);
    assert_eq!(o.s.opens(BOB, "NEW ").await, NOTHING);
}

/// The return counts, and Alice removes Bob again; the space above
/// answers, and a checkpoint of the space above that has seen neither
/// leaves that answer late. The space answers the removal again after its
/// checkpoint, as before, and Bob holds no key of what it then writes.
#[tokio::test]
async fn a_checkpoint_of_the_space_above_is_answered_as_before() {
    let s = scene(false).await;
    let rest = [ALICE, ADMIN1, ADMIN2, DORA];
    let all = [ALICE, ADMIN1, ADMIN2, DORA, BOB];
    s.remove(ADMIN1, BOB).await;
    s.exchange(&rest).await;
    s.upkeep(&rest, &rest, 3, 10).await;
    s.grant(ADMIN2, BOB, HistoryMode::WithHistory).await;
    s.exchange(&all).await;
    s.remove(ADMIN1, BOB).await;
    for _ in 0..3 {
        s.at(ADMIN1).maintain(s.above).await.unwrap();
        s.clock.advance(10);
    }
    s.at(ALICE).propose_checkpoint(s.above).await.unwrap();
    assert!(in_effect(s.at(ALICE), s.above).await.is_some());
    s.exchange(&rest).await;
    let signed = s.upkeep(&rest, &rest, 6, 10).await;
    assert!(signed.rotations(s.above) >= 1, "{signed:?}");
    assert_eq!(s.opens(BOB, "NEW ").await, NOTHING);
}

/// Admin 2 is dormant, so a checkpoint does not wait for its vote. Away
/// from the others, it adds Bob back; the team's checkpoint takes effect
/// without it and the space above answers, before the return reaches
/// anyone. The return then arrives, late, and is handed to Bob: it opens
/// what admin 2 writes above, unaware of the checkpoint, and nothing
/// written there after the answer; nothing more is owed.
#[tokio::test]
async fn a_late_grant_that_arrives_after_the_answer_opens_nothing_above() {
    let mut s = scene(false).await;
    let five = [ALICE, ADMIN1, ADMIN2, BOB, DORA];
    s.at(ALICE)
        .set_dormant(s.team, MemberRef::device(s.at(ADMIN2).device_id()), true)
        .await
        .unwrap();
    s.exchange(&five).await;
    s.remove(ADMIN1, BOB).await;
    let rest = [ALICE, ADMIN1, ADMIN2, DORA];
    s.exchange(&rest).await;
    let answered = s.upkeep(&rest, &rest, 3, 10).await;
    assert_eq!(answered.rotations(s.above), 1, "{answered:?}");
    let grant = s.grant(ADMIN2, BOB, HistoryMode::WithHistory).await;
    let awake = [ALICE, ADMIN1, DORA];
    s.team_checkpoint(&[ALICE, ADMIN1]).await;
    s.exchange(&awake).await;
    let signed = s.upkeep(&awake, &awake, 6, 10).await;
    s.hand(ADMIN2, BOB).await;
    assert!(s.opens_from(ADMIN2, BOB, "OLD ").await.derives);
    s.outside = Some(BOB);
    let all = [ALICE, ADMIN1, ADMIN2, DORA, BOB];
    s.exchange(&all).await;
    for i in [ALICE, ADMIN1, ADMIN2, DORA] {
        assert_eq!(class_of(s.at(i), s.team, grant).await, "Late", "device {i}");
    }
    let after = s.upkeep(&all, &all, 6, 10).await;
    assert_eq!(s.opens(BOB, "NEW ").await, NOTHING);
    assert_eq!(
        (signed.rotations(s.above), signed.deliveries(s.above)),
        (1, 0),
        "{signed:?}"
    );
    assert_eq!(after.total(), 0, "{after:?}");
}

/// The team's checkpoint with nothing late: the space above changes its
/// key once, and until then a device that knows of the checkpoint writes
/// nothing there. Devices that have not heard of it write as before.
#[tokio::test]
async fn a_line_written_after_the_team_checkpoint_waits_for_the_key_change() {
    let o = {
        let s = scene(false).await;
        let all = [ALICE, ADMIN1, ADMIN2, BOB, DORA];
        assert!(s.write(DORA, "EARLY ").await.is_ok());
        s.exchange(&all).await;
        s.team_checkpoint(&[ALICE, ADMIN1, ADMIN2]).await;
        let held = s.write(ALICE, "HELD ").await;
        assert!(held_back(&held), "{held:?}");
        assert!(
            s.write(DORA, "UNAWARE ").await.is_ok(),
            "Dora has not heard of the checkpoint"
        );
        s.exchange(&all).await;
        assert!(held_back(&s.write(DORA, "HELD ").await));
        let signed = s.upkeep(&all, &all, 3, 10).await;
        assert_eq!(
            (signed.rotations(s.above), signed.deliveries(s.above)),
            (1, 0),
            "{signed:?}"
        );
        for i in all {
            assert!(s.write(i, "AFTER ").await.is_ok(), "device {i}");
        }
        s.exchange(&all).await;
        for i in all {
            all_valid(s.at(i), s.above).await;
        }
        s
    };
    assert!(!text(o.at(ALICE), o.above, &o.doc).await.contains("HELD"));
}

/// The administrators go offline as the checkpoint takes effect: Dora,
/// who writes, is held, and her own upkeep changes the key after her rank
/// delay, at most `rotation_rank_cap` steps; then she writes.
#[tokio::test]
async fn the_key_changes_with_every_administrator_offline() {
    let s = scene(false).await;
    s.team_checkpoint(&[ALICE, ADMIN1, ADMIN2]).await;
    for from in [ALICE, ADMIN1, ADMIN2] {
        carry(s.at(from), s.at(DORA), s.team).await;
    }
    assert!(held_back(&s.write(DORA, "HELD ").await));
    let mut waited = 0;
    loop {
        let done = s.at(DORA).maintain(s.above).await.unwrap();
        if done.rotation.is_some() {
            break;
        }
        assert!(held_back(&s.write(DORA, "HELD ").await));
        assert!(waited <= 63 * 5, "Dora changed the key within her delay");
        s.clock.advance(5);
        waited += 5;
    }
    assert!(s.write(DORA, "AFTER ").await.is_ok());
    eprintln!("Dora alone changed the key after {waited} seconds");
}

/// Dora knows of the checkpoint and is opened again from her store before
/// any key change: she is still held, and changes the key herself.
#[tokio::test]
async fn a_restart_before_the_key_change_keeps_the_hold_and_ends_it() {
    let mut s = scene(false).await;
    s.team_checkpoint(&[ALICE, ADMIN1, ADMIN2]).await;
    carry(s.at(ALICE), s.at(DORA), s.team).await;
    assert!(held_back(&s.write(DORA, "HELD ").await));
    s.restart(DORA).await;
    assert!(held_back(&s.write(DORA, "HELD ").await));
    let mut rotated = false;
    for _ in 0..80 {
        if s.at(DORA)
            .maintain(s.above)
            .await
            .unwrap()
            .rotation
            .is_some()
        {
            rotated = true;
            break;
        }
        s.clock.advance(5);
    }
    assert!(rotated);
    assert!(s.write(DORA, "AFTER ").await.is_ok());
    s.exchange(&[ALICE, DORA]).await;
    all_valid(s.at(ALICE), s.above).await;
}

/// A newcomer to the team that forgot its past before the checkpoint,
/// alone online: it finds the checkpoint unanswered above, is held there,
/// and changes the key itself; Bob, whose return the checkpoint left late,
/// opens nothing written after.
#[tokio::test]
async fn a_device_that_forgot_the_team_past_answers_the_checkpoint() {
    let (mut s, _, grant, before) = until_checkpoint(BASE).await;
    assert!(before.derives);
    let gwen = device_on(77, &s.clock, CheckpointPolicy::MANUAL).await;
    s.at(ALICE)
        .grant_device(
            s.team,
            gwen.engine.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    s.devs.push(gwen);
    let gwen = s.devs.len() - 1;
    carry(s.at(ALICE), s.at(gwen), s.team).await;
    assert!(s.at(gwen).forget_before_checkpoint(s.team).await.unwrap() > 0);
    carry(s.at(ALICE), s.at(gwen), s.above).await;
    carry(s.at(ADMIN2), s.at(gwen), s.team).await;
    assert_eq!(class_of(s.at(gwen), s.team, grant).await, "Late");
    assert!(held_back(&s.write(gwen, "HELD ").await));
    let mut rotated = 0;
    for _ in 0..80 {
        let done = s.at(gwen).maintain(s.above).await.unwrap();
        rotated += usize::from(done.rotation.is_some());
        s.clock.advance(5);
    }
    assert_eq!(rotated, 1);
    assert!(s.write(gwen, "AFTER ").await.is_ok());
    s.hand(gwen, ALICE).await;
    assert_eq!(s.opens(BOB, "NEW ").await, NOTHING);
}

/// A second checkpoint of the team takes effect before the space above has
/// answered the first, which left Bob's return late: one key change above
/// answers both, and Bob opens nothing written after it. A third, with
/// nothing late, is answered by one more.
#[tokio::test]
async fn two_team_checkpoints_before_the_answer_change_the_key_once() {
    let (s, who, _, before) = until_checkpoint(BASE).await;
    assert!(before.derives);
    let rest = [ALICE, ADMIN1, ADMIN2, DORA];
    s.exchange(&rest).await;
    s.team_checkpoint(&[ALICE, ADMIN1, ADMIN2]).await;
    let all = [ALICE, ADMIN1, ADMIN2, DORA, who];
    s.exchange(&all).await;
    let signed = s.upkeep(&all, &all, 6, 10).await;
    assert_eq!(
        (signed.rotations(s.above), signed.deliveries(s.above)),
        (1, 0),
        "{signed:?}"
    );
    assert_eq!(s.opens(BOB, "NEW ").await, NOTHING);
    s.exchange(&rest).await;
    s.team_checkpoint(&[ALICE, ADMIN1, ADMIN2]).await;
    s.exchange(&all).await;
    let signed = s.upkeep(&all, &all, 6, 10).await;
    assert_eq!(
        (signed.rotations(s.above), signed.deliveries(s.above)),
        (1, 0),
        "{signed:?}"
    );
    assert_eq!(s.opens(BOB, "LATER ").await, NOTHING);
    assert_eq!(s.upkeep(&all, &all, 5, 60).await.total(), 0);
}

/// After the team's checkpoint and before its answer above, two
/// administrators each admit a device "from now on" beside the other: the
/// team's grant state holds two rotations, which no response can notice
/// until it is collapsed. The devices that know of the checkpoint write
/// nothing above meanwhile, and Bob, whose return the checkpoint left
/// late, opens nothing written after the answer.
#[tokio::test]
async fn a_team_state_of_two_rotations_after_the_checkpoint_holds_writing_above() {
    let (mut s, who, _, before) = until_checkpoint(BASE).await;
    assert!(before.derives);
    let rest = [ALICE, ADMIN1, ADMIN2, DORA];
    s.exchange(&rest).await;
    let gwen = device_on(77, &s.clock, NO_FORGETTING).await;
    let gwen_keys = gwen.engine.public_keys().clone();
    s.devs.push(gwen);
    for (by, keys) in [
        (ADMIN1, s.at(FINN).public_keys().clone()),
        (ADMIN2, gwen_keys),
    ] {
        s.at(by)
            .grant_device(
                s.team,
                keys,
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .unwrap();
    }
    s.exchange(&rest).await;
    assert_eq!(
        s.at(ALICE)
            .read(&s.team, |r| r.grant_current().map(|g| g.ids().len()))
            .await
            .unwrap(),
        Some(2)
    );
    for i in rest {
        assert!(held_back(&s.write(i, "BETWEEN ").await), "device {i}");
    }
    let all = [ALICE, ADMIN1, ADMIN2, DORA, who];
    let signed = s.upkeep(&all, &all, 12, 10).await;
    assert_eq!(signed.rotations(s.above), 1, "{signed:?}");
    for i in rest {
        assert!(s.write(i, "AFTER ").await.is_ok(), "device {i}");
    }
    assert_eq!(s.opens(BOB, "NEW ").await, NOTHING);
}

/// What one checkpoint of a team costs the spaces that grant it: for a
/// team of `devices` devices granted by `spaces` spaces, Alice, the only
/// administrator, checkpoints the team and then runs every granting
/// space's upkeep alone, a second apart, as the only candidate online.
/// Prints the key events signed, their bytes, and how long she waited to
/// write in each space.
#[tokio::test]
#[ignore = "measurement"]
async fn what_a_team_checkpoint_costs_the_spaces_that_grant_it() {
    for (devices, spaces) in [(2, 1), (16, 1), (64, 1), (4, 1), (4, 8), (4, 32)] {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let alice = device_on(10, &clock, NO_FORGETTING).await.engine;
        let team = alice.create_space().await.unwrap();
        for k in 1..devices {
            let other = device_on(10 + k as u8, &clock, NO_FORGETTING).await;
            alice
                .grant_device(
                    team,
                    other.engine.public_keys().clone(),
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
        }
        let doc = alice.new_document().unwrap();
        let mut above = Vec::new();
        for _ in 0..spaces {
            let space = alice.create_space().await.unwrap();
            alice.grant_space(space, team, Level::Write).await.unwrap();
            alice
                .edit_document(space, &doc, |d| {
                    d.get_text("body").insert(0, "x").unwrap();
                })
                .await
                .unwrap();
            above.push(space);
        }
        for &space in &above {
            for _ in 0..3 {
                alice.maintain(space).await.unwrap();
            }
        }
        alice.propose_checkpoint(team).await.unwrap();
        assert!(in_effect(&alice, team).await.is_some());
        let (mut signed, mut rotations, mut waits) = (Vec::new(), 0, Vec::new());
        for &space in &above {
            let (mut waited, mut answered) = (0, false);
            loop {
                let done = alice.maintain(space).await.unwrap();
                rotations += usize::from(done.rotation.is_some());
                answered |= done.rotation.is_some() || done.delivery.is_some();
                signed.extend(
                    done.rotation
                        .into_iter()
                        .chain(done.delivery)
                        .map(|id| (space, id)),
                );
                let written = alice
                    .edit_document(space, &doc, |d| {
                        d.get_text("body").insert(0, "y").unwrap();
                    })
                    .await;
                if written.is_err() {
                    assert!(held_back(&written), "{written:?}");
                    waited += 1;
                }
                if answered && written.is_ok() {
                    break;
                }
                clock.advance(1);
            }
            waits.push(waited);
            assert_eq!(
                alice.maintain(space).await.unwrap(),
                Default::default(),
                "nothing more is due"
            );
        }
        let events = signed.len();
        let mut bytes = 0;
        for (space, id) in signed {
            for event in alice.events(&space).await {
                if frasil_events::decode(&event).unwrap().id() == id {
                    bytes += event.len();
                }
            }
        }
        eprintln!(
            "COST team of {devices} devices, granted by {spaces} spaces: {events} key events answer the checkpoint ({rotations} rotate), {bytes} bytes in all, {} bytes per space; Alice waited {:?} s to write in each",
            bytes / spaces,
            waits
        );
    }
}
