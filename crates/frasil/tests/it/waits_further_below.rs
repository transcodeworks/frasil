//! A device that leaves a space further down a chain of counted grants
//! (keys.md, 3.4 Notices and space principals; 3.10 Cascades, "Before the
//! cascade"). Each space grants the one below it; a device is removed from
//! the lowest team. For upkeep, a space principal stands for the devices
//! its own principals over counted grants stand for, so every space above
//! sees that it lost the device: until the space below has rotated it
//! waits, and once it has, it owes its own response. Meanwhile a device
//! that can make the awaited rotation writes nothing there, and any other
//! device writes as before. The heal test counts the devices of a
//! principal's own roster only.
#![cfg(feature = "adapter-loro")]

use frasil::CheckpointPolicy;
use frasil::advanced::maintenance::Maintained;
use frasil::advanced::platform::ManualClock;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::sync::Arc;

/// `rotation_rank_cap × rotation_step`, in seconds: the latest a candidate
/// acts after its first sight of a trigger (keys.md, 3.11 The rank and the
/// delay).
const TURN: u64 = 63 * 2;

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
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &object).await.unwrap();
        }
    }
}

/// Runs `maintain` once a second until it signs or `limit` seconds pass.
async fn maintain_within(
    device: &Engine,
    clock: &ManualClock,
    space: EventId,
    limit: u64,
) -> Option<Maintained> {
    for _ in 0..=limit {
        let done = device.maintain(space).await.unwrap();
        if done != Maintained::default() {
            return Some(done);
        }
        clock.advance(1);
    }
    None
}

/// Every order of `n` space IDs: `order[i]` is the rank of space `i`'s ID.
fn orders(n: usize) -> Vec<Vec<usize>> {
    fn go(left: &[usize], done: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if left.is_empty() {
            out.push(done.clone());
        }
        for (i, x) in left.iter().enumerate() {
            let mut rest = left.to_vec();
            rest.remove(i);
            done.push(*x);
            go(&rest, done, out);
            done.pop();
        }
    }
    let mut out = Vec::new();
    go(&(0..n).collect::<Vec<_>>(), &mut Vec::new(), &mut out);
    out
}

/// What upkeep signed: by whom, in which space (from the lowest team up),
/// and whether it rotated.
type Signed = Vec<(&'static str, usize, bool)>;

/// The spaces upkeep rotated, in order.
fn rotated(signed: &Signed) -> Vec<usize> {
    signed
        .iter()
        .filter(|(_, _, rotates)| *rotates)
        .map(|(_, i, _)| *i)
        .collect()
}

/// What a chain adds beside Alice, Carol and the device that leaves.
#[derive(Default)]
struct Opts {
    /// Carol administers every space directly, instead of writing in the
    /// lowest team.
    carol_admin: bool,
    /// Dave writes in the top space directly, is in no team, and holds
    /// the logs of these spaces.
    dave: Option<Vec<usize>>,
    /// Erin is a second device member of the lowest team.
    erin: bool,
}

/// Alice administers every space. Carol writes in the lowest team and
/// reaches every space above through it. `gone` is a device member of the
/// lowest team, and leaves it.
struct Chain {
    clock: Arc<ManualClock>,
    alice: Engine,
    carol: Engine,
    gone: Engine,
    dave: Option<Engine>,
    dave_logs: Vec<usize>,
    erin: Option<Engine>,
    /// From the lowest team up.
    spaces: Vec<EventId>,
    docs: Vec<Opening>,
}

impl Chain {
    /// `order[i]` is the rank of space `i`'s ID among the spaces' IDs.
    async fn new(order: &[usize], opts: Opts) -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let alice = device(&clock).await;
        let carol = device(&clock).await;
        let gone = device(&clock).await;
        let mut made = Vec::new();
        for _ in order {
            made.push(alice.create_space().await.unwrap());
        }
        made.sort();
        let spaces: Vec<EventId> = order.iter().map(|rank| made[*rank]).collect();
        let team = spaces[0];
        let grant = async |space: EventId, to: &Engine, level: Level| {
            if level == Level::Administer {
                alice
                    .grant_administrator(
                        space,
                        to.public_keys().clone(),
                        10,
                        HistoryMode::WithHistory,
                        Via::Code,
                    )
                    .await
                    .unwrap();
            } else {
                alice
                    .grant_device(
                        space,
                        to.public_keys().clone(),
                        level,
                        HistoryMode::WithHistory,
                        Via::Code,
                    )
                    .await
                    .unwrap();
            }
        };
        if opts.carol_admin {
            for space in &spaces {
                grant(*space, &carol, Level::Administer).await;
            }
        } else {
            grant(team, &carol, Level::Write).await;
        }
        let erin = if opts.erin {
            let e = device(&clock).await;
            grant(team, &e, Level::Write).await;
            Some(e)
        } else {
            None
        };
        grant(team, &gone, Level::Write).await;
        for i in 1..spaces.len() {
            alice
                .grant_space(spaces[i], spaces[i - 1], Level::Write)
                .await
                .unwrap();
        }
        let dave = match &opts.dave {
            Some(_) => {
                let d = device(&clock).await;
                grant(*spaces.last().unwrap(), &d, Level::Write).await;
                Some(d)
            }
            None => None,
        };
        let mut docs = Vec::new();
        for space in &spaces {
            let doc = alice.new_document().unwrap();
            alice
                .edit_document(*space, &doc, |d| {
                    d.get_text("body").insert(0, "before. ").unwrap();
                })
                .await
                .unwrap();
            docs.push(doc);
        }
        let chain = Chain {
            clock,
            alice,
            carol,
            gone,
            dave,
            dave_logs: opts.dave.unwrap_or_default(),
            erin,
            spaces,
            docs,
        };
        for other in [&chain.carol, &chain.gone] {
            for space in &chain.spaces {
                other.follow(*space).await;
            }
        }
        if let Some(d) = &chain.dave {
            for i in &chain.dave_logs {
                d.follow(chain.spaces[*i]).await;
            }
        }
        if let Some(e) = &chain.erin {
            for space in &chain.spaces {
                e.follow(*space).await;
            }
        }
        // The device that leaves holds what Alice holds before it leaves.
        for _ in 0..2 {
            for space in &chain.spaces {
                carry(&chain.alice, &chain.gone, *space).await;
            }
            chain.exchange().await;
        }
        chain
    }

    /// The devices that keep the spaces up and write; the device that
    /// leaves and Erin are not among them.
    fn members(&self) -> Vec<(&'static str, &Engine)> {
        let mut out = vec![("alice", &self.alice), ("carol", &self.carol)];
        if let Some(d) = &self.dave {
            out.push(("dave", d));
        }
        out
    }

    fn by(&self, who: &str) -> &Engine {
        self.members()
            .into_iter()
            .find(|(n, _)| *n == who)
            .unwrap()
            .1
    }

    fn holds_log(&self, who: &str, i: usize) -> bool {
        who != "dave" || self.dave_logs.contains(&i)
    }

    /// Every member hands every other its events of every space both hold.
    async fn exchange(&self) {
        let members = self.members();
        for (a, from) in &members {
            for (b, to) in &members {
                if std::ptr::eq(*from, *to) {
                    continue;
                }
                for (i, space) in self.spaces.iter().enumerate() {
                    if self.holds_log(a, i) && self.holds_log(b, i) {
                        carry(from, to, *space).await;
                    }
                }
            }
        }
    }

    /// Alice removes the device that left from the lowest team; Carol
    /// learns of it.
    async fn remove(&self) {
        self.alice
            .remove(self.spaces[0], MemberRef::device(self.gone.device_id()))
            .await
            .unwrap();
        carry(&self.alice, &self.carol, self.spaces[0]).await;
    }

    /// Alice answers in space `i` within her turn, with a rotation, and
    /// every member learns of it.
    async fn answer(&self, i: usize) {
        let done = maintain_within(&self.alice, &self.clock, self.spaces[i], TURN).await;
        assert!(
            done.as_ref().is_some_and(|m| m.rotation.is_some()),
            "Alice answers in S{i}: {done:?}"
        );
        self.exchange().await;
    }

    /// Whether `who` may write `line` to space `i`; a refusal must be
    /// `RotationDue`.
    async fn write(&self, who: &str, i: usize, line: &str) -> bool {
        let wrote = self
            .by(who)
            .edit_document(self.spaces[i], &self.docs[i], |d| {
                d.get_text("body").insert(0, line).unwrap();
            })
            .await;
        match wrote {
            Ok(_) => true,
            Err(frasil::Error::RotationDue) => false,
            Err(e) => panic!("{who} writing to S{i}: {e}"),
        }
    }

    /// The rotations of space `i`'s current state at `who`.
    async fn current(&self, who: &Engine, i: usize) -> Vec<EventId> {
        who.read(&self.spaces[i], |r| {
            r.current().map(|s| s.ids().to_vec()).unwrap_or_default()
        })
        .await
        .unwrap()
    }

    /// Whether the device that left, handed every log Alice holds, holds
    /// the key of any of `rotations` of space `i`.
    async fn left_holds(&self, i: usize, rotations: &[EventId]) -> bool {
        for space in &self.spaces {
            carry(&self.alice, &self.gone, *space).await;
        }
        let mut holds = false;
        for id in rotations {
            holds |= self
                .gone
                .read(&self.spaces[i], |r| r.secrets_held(id))
                .await
                .unwrap_or(false);
        }
        holds
    }

    /// Whether the device that left holds the key of space `i`'s current
    /// state at Alice.
    async fn left_holds_current(&self, i: usize) -> bool {
        let current = self.current(&self.alice, i).await;
        assert!(!current.is_empty());
        self.left_holds(i, &current).await
    }

    /// The members named, or all, maintain every space they hold from the
    /// top down, then all exchange, two seconds a round, until `quiet`
    /// seconds pass with nothing signed or `limit` seconds pass. What was
    /// signed, and whether it went quiet.
    async fn upkeep(&self, by: &[&str], quiet: u64, limit: u64) -> (Signed, bool) {
        let mut signed = Vec::new();
        let (mut idle, mut spent) = (0, 0);
        while idle < quiet && spent < limit {
            let mut any = false;
            for (name, d) in self.members() {
                if !by.is_empty() && !by.contains(&name) {
                    continue;
                }
                for i in (0..self.spaces.len()).rev() {
                    if !self.holds_log(name, i) {
                        continue;
                    }
                    let done = d.maintain(self.spaces[i]).await.unwrap();
                    if done != Maintained::default() {
                        any = true;
                        signed.push((name, i, done.rotation.is_some()));
                    }
                }
                self.exchange().await;
            }
            self.clock.advance(2);
            spent += 2;
            idle = if any { 0 } else { idle + 2 };
        }
        (signed, idle >= quiet)
    }
}

/// A device removed from the lowest of three spaces: before the middle
/// space has answered, Carol, who can answer there, writes to neither space
/// above, and the top space owes nothing yet.
#[tokio::test]
async fn a_removal_two_levels_down_holds_before_the_middle_answers() {
    for order in orders(3) {
        let chain = Chain::new(&order, Opts::default()).await;
        chain.remove().await;
        assert!(!chain.write("carol", 1, "early. ").await, "{order:?}: S1");
        assert!(
            !chain.write("carol", 2, "early. ").await,
            "{order:?}: written to the top before the middle answered"
        );
        assert!(
            chain
                .carol
                .owed_responses(&chain.spaces[2])
                .await
                .is_empty(),
            "{order:?}: the top owes nothing before the middle answers"
        );
    }
}

/// Once the middle space has answered, the top owes its response for the
/// device that left the lowest team: Carol is held there until it rotates,
/// then writes, and the device that left holds no key of the top's state.
#[tokio::test]
async fn a_removal_two_levels_down_holds_until_the_top_rotates() {
    for order in orders(3) {
        let chain = Chain::new(&order, Opts::default()).await;
        chain.remove().await;
        chain.answer(1).await;
        assert!(chain.write("carol", 1, "middle. ").await, "{order:?}");
        assert_eq!(
            chain.carol.owed_responses(&chain.spaces[2]).await.len(),
            1,
            "{order:?}: the top owes its response"
        );
        assert!(
            !chain.write("carol", 2, "between. ").await,
            "{order:?}: written to the top before it rotated"
        );
        chain.answer(2).await;
        assert!(chain.write("carol", 2, "after. ").await, "{order:?}");
        assert!(!chain.left_holds_current(2).await, "{order:?}");
    }
}

/// Four spaces, every order of their IDs: each space above the lowest team
/// is held from the removal until it has rotated, each rotates once, from
/// the bottom up, and upkeep then signs nothing more.
#[tokio::test]
async fn three_levels_rotate_bottom_up_once_each() {
    for order in orders(4) {
        let chain = Chain::new(&order, Opts::default()).await;
        chain.remove().await;
        for stage in 1..=3 {
            for j in stage..=3 {
                assert!(
                    !chain.write("carol", j, "meanwhile. ").await,
                    "{order:?}: S{j} written with S{} answered",
                    stage - 1
                );
            }
            chain.answer(stage).await;
        }
        let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
        assert!(quiet && signed.is_empty(), "{order:?}: {signed:?}");
        for i in 1..=3 {
            assert!(chain.write("carol", i, "after. ").await, "{order:?}: S{i}");
            assert!(!chain.left_holds_current(i).await, "{order:?}: S{i}");
        }
    }
}

/// Carol writes to the top space whenever she may, from the removal until
/// upkeep settles. The device that left, handed every log, holds the key
/// of none of the states she wrote under.
#[tokio::test]
async fn the_left_device_opens_nothing_written_above() {
    for order in [[0, 1, 2], [2, 1, 0]] {
        let chain = Chain::new(&order, Opts::default()).await;
        chain.remove().await;
        let mut sealed_under = Vec::new();
        for stage in 1..=2 {
            let current = chain.current(&chain.carol, 2).await;
            if chain.write("carol", 2, "line. ").await {
                sealed_under.extend(current);
            }
            chain.answer(stage).await;
        }
        let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
        assert!(quiet, "{order:?}: {signed:?}");
        let current = chain.current(&chain.carol, 2).await;
        assert!(chain.write("carol", 2, "end. ").await, "{order:?}");
        sealed_under.extend(current);
        assert!(
            !chain.left_holds(2, &sealed_under).await,
            "{order:?}: the device that left holds a state written under"
        );
    }
}

/// Two removals beside each other leave the lowest team's grant state with
/// two rotations: the middle space awaits a collapse, and the top waits on
/// it. Carol, who can collapse the team, writes to neither space above
/// until each has rotated; then every space settles, and the devices that
/// left hold no key of the top's state.
#[tokio::test]
async fn a_collapse_awaited_below_holds_the_top() {
    for order in [[0, 1, 2], [2, 1, 0]] {
        let opts = Opts {
            carol_admin: true,
            erin: true,
            ..Opts::default()
        };
        let chain = Chain::new(&order, opts).await;
        let team = chain.spaces[0];
        let erin = chain.erin.as_ref().unwrap().device_id();
        chain
            .alice
            .remove(team, MemberRef::device(chain.gone.device_id()))
            .await
            .unwrap();
        chain
            .carol
            .remove(team, MemberRef::device(erin))
            .await
            .unwrap();
        chain.exchange().await;
        let several = chain
            .carol
            .read(&team, |r| r.grant_current().map(|g| g.ids().len()))
            .await
            .unwrap();
        assert_eq!(several, Some(2), "{order:?}");
        assert!(!chain.write("carol", 1, "early. ").await, "{order:?}: S1");
        assert!(
            !chain.write("carol", 2, "early. ").await,
            "{order:?}: written to the top while the collapse was awaited"
        );
        let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
        assert!(quiet, "{order:?}: {signed:?}");
        assert_eq!(rotated(&signed), vec![0, 1, 2], "{order:?}: {signed:?}");
        assert!(chain.write("carol", 2, "after. ").await, "{order:?}");
        assert!(!chain.left_holds_current(2).await, "{order:?}");
    }
}

/// A checkpoint of the lowest team that waits for Carol's vote, proposed
/// after the removal: Carol writes to neither space above until each has
/// rotated, then every space settles, and the device that left holds no
/// key of the top's state.
#[tokio::test]
async fn a_checkpoint_waiting_below_holds_the_top() {
    for order in [[0, 1, 2], [2, 1, 0]] {
        let opts = Opts {
            carol_admin: true,
            ..Opts::default()
        };
        let chain = Chain::new(&order, opts).await;
        chain.remove().await;
        let team = chain.spaces[0];
        chain.alice.propose_checkpoint(team).await.unwrap();
        chain.exchange().await;
        chain.exchange().await;
        let status = chain.carol.checkpoint_status(&team).await.unwrap();
        assert!(status.in_effect.is_none(), "{order:?}: it waits for a vote");
        assert!(!chain.write("carol", 1, "early. ").await, "{order:?}: S1");
        assert!(
            !chain.write("carol", 2, "early. ").await,
            "{order:?}: written to the top while the team's checkpoint waits"
        );
        let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
        assert!(quiet, "{order:?}: {signed:?}");
        assert!(chain.write("carol", 2, "after. ").await, "{order:?}");
        assert!(!chain.left_holds_current(2).await, "{order:?}");
    }
}

/// Dave writes in the top space directly, is in no team, and holds every
/// log. With the middle space answered, the device that left the lowest
/// team holds the top's state only through the middle space's earlier
/// principal: neither Dave's heal test nor Carol's fires for it, and Dave,
/// alone, signs nothing in the top space and writes there.
#[tokio::test]
async fn the_heal_test_counts_the_own_roster_only() {
    for order in orders(3) {
        let opts = Opts {
            dave: Some(vec![0, 1, 2]),
            ..Opts::default()
        };
        let chain = Chain::new(&order, opts).await;
        chain.remove().await;
        chain.answer(1).await;
        let top = chain.spaces[2];
        for who in ["dave", "carol"] {
            let fires = chain.by(who).read(&top, |r| r.heal_test()).await.unwrap();
            assert!(fires.is_empty(), "{order:?}: {who}'s heal test: {fires:?}");
        }
        let (signed, quiet) = chain.upkeep(&["dave"], TURN + 4, 900).await;
        assert!(signed.is_empty(), "{order:?}: {signed:?}");
        assert!(quiet, "{order:?}");
        assert!(chain.write("dave", 2, "dave. ").await, "{order:?}");
    }
}

/// Before anything above the lowest team has answered, the top of four
/// spaces waits on the space below it, which waits on the middle in turn:
/// Carol, who can answer at the bottom of that chain, writes to no space
/// above, while Dave, who writes in the top space directly and can answer
/// nowhere below it, writes there. Neither space above the middle owes a
/// response yet.
#[tokio::test]
async fn a_wait_two_levels_up_holds_only_who_can_end_it() {
    for order in [[0, 1, 2, 3], [3, 2, 1, 0]] {
        let opts = Opts {
            dave: Some(vec![0, 1, 2, 3]),
            ..Opts::default()
        };
        let chain = Chain::new(&order, opts).await;
        chain.remove().await;
        chain.exchange().await;
        for j in 1..=3 {
            assert!(
                !chain.write("carol", j, "early. ").await,
                "{order:?}: S{j} written before the middle answered"
            );
        }
        for j in [2, 3] {
            assert!(
                chain
                    .carol
                    .owed_responses(&chain.spaces[j])
                    .await
                    .is_empty(),
                "{order:?}: S{j} owes nothing yet"
            );
        }
        assert!(chain.write("dave", 3, "dave. ").await, "{order:?}");
        let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
        assert!(quiet, "{order:?}: {signed:?}");
        assert_eq!(&rotated(&signed)[..3], &[1, 2, 3], "{order:?}: {signed:?}");
        assert!(!chain.left_holds_current(3).await, "{order:?}");
    }
}

/// Dave writes in the top space directly and holds the logs of the top and
/// the middle space only, not the lowest team's: he cannot tell what the
/// team lost, and writes as before throughout, while Carol is held until
/// each space has rotated. Upkeep then settles.
#[tokio::test]
async fn a_device_holding_some_logs_of_the_chain_writes_meanwhile() {
    for order in [[0, 1, 2], [2, 1, 0]] {
        let opts = Opts {
            dave: Some(vec![1, 2]),
            ..Opts::default()
        };
        let chain = Chain::new(&order, opts).await;
        chain.remove().await;
        for stage in 1..=2 {
            assert!(
                !chain.write("carol", 2, "carol. ").await,
                "{order:?}: Carol wrote to the top at stage {stage}"
            );
            assert!(
                chain.write("dave", 2, "dave. ").await,
                "{order:?}: Dave was held at stage {stage}"
            );
            chain.answer(stage).await;
        }
        let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
        assert!(quiet, "{order:?}: {signed:?}");
        assert!(chain.write("carol", 2, "after. ").await, "{order:?}");
        assert!(!chain.left_holds_current(2).await, "{order:?}");
    }
}

/// Alice grants Erin in the middle space, then answers the removal there
/// and in the top space. Carol holds the top space's response and the
/// middle space's answer, but not Alice's grant before it, so she cannot
/// judge that answer, which the top's response names: no principal of the
/// middle space is in force in the top as she sees it. She owes nothing
/// there and signs nothing there, however long she keeps it up, and once
/// she holds the grant she writes there.
#[tokio::test]
async fn a_device_that_cannot_judge_the_middle_answer_signs_nothing_at_the_top() {
    for order in [[0, 1, 2], [2, 1, 0]] {
        let opts = Opts {
            erin: true,
            ..Opts::default()
        };
        let chain = Chain::new(&order, opts).await;
        let (middle, top) = (chain.spaces[1], chain.spaces[2]);
        chain.remove().await;
        chain
            .alice
            .grant_device(
                middle,
                chain.erin.as_ref().unwrap().public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        let grant = chain.alice.events(&middle).await;
        for i in [1, 2] {
            let done = maintain_within(&chain.alice, &chain.clock, chain.spaces[i], TURN).await;
            assert!(
                done.is_some_and(|m| m.rotation.is_some()),
                "{order:?}: S{i}"
            );
        }
        // Carol takes the middle space's events but Alice's grant, and the
        // top space's.
        let id = |signed: &Vec<u8>| frasil_events::decode(signed).unwrap().id();
        let held: Vec<EventId> = chain.carol.events(&middle).await.iter().map(id).collect();
        let missing: Vec<EventId> = grant.iter().map(id).filter(|e| !held.contains(e)).collect();
        assert_eq!(missing.len(), 1, "{order:?}");
        let rest: Vec<Vec<u8>> = chain
            .alice
            .events(&middle)
            .await
            .into_iter()
            .filter(|e| !missing.contains(&id(e)))
            .collect();
        chain.carol.ingest(middle, rest).await.unwrap();
        carry(&chain.alice, &chain.carol, top).await;
        assert!(
            chain.carol.owed_responses(&top).await.is_empty(),
            "{order:?}: Carol owes nothing at the top"
        );
        let mut signed = Vec::new();
        for _ in 0..(3 * TURN) {
            let done = chain.carol.maintain(top).await.unwrap();
            if done != Maintained::default() {
                signed.push(done);
            }
            chain.clock.advance(1);
        }
        assert!(signed.is_empty(), "{order:?}: {signed:?}");
        carry(&chain.alice, &chain.carol, middle).await;
        assert!(chain.write("carol", 2, "after. ").await, "{order:?}");
        assert!(!chain.left_holds_current(2).await, "{order:?}");
    }
}

/// A team, a project that grants it, and a top space that grants the
/// project. Device 0 administers all three; devices 1 and 2 administer the
/// team; 3, 4 and 5 write in it. Device 1 removes device 3, and device 5
/// answers every collapse of the team's grant state with a rotation beside
/// it, so the state never settles. The project awaits a collapse, and the
/// top waits on the project: the writers of the team that can collapse it
/// are held in the top at first, and once as many collapses as the delay
/// counts have crossed, write there all the same (keys.md, 3.12 Collapsing,
/// "Writing meanwhile").
#[tokio::test]
async fn a_collapse_that_keeps_crossing_below_holds_the_top_for_a_while_only() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let mut devices = Vec::new();
    for _ in 0..6 {
        devices.push(device(&clock).await);
    }
    let team = devices[0].create_space().await.unwrap();
    let project = devices[0].create_space().await.unwrap();
    let top = devices[0].create_space().await.unwrap();
    for (i, other) in devices.iter().enumerate().skip(1) {
        let keys = other.public_keys().clone();
        if i <= 2 {
            devices[0]
                .grant_administrator(team, keys, 10, HistoryMode::WithHistory, Via::Code)
                .await
                .unwrap();
        } else {
            devices[0]
                .grant_device(
                    team,
                    keys,
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
        }
    }
    devices[0]
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    devices[0]
        .grant_space(top, project, Level::Write)
        .await
        .unwrap();
    let doc = devices[0].new_document().unwrap();
    let spaces = [team, project, top];
    let all = [0, 1, 2, 3, 4, 5];
    let exchange = async |among: &[usize]| {
        for _ in 0..2 {
            for &from in among {
                for &to in among {
                    if from != to {
                        for space in spaces {
                            devices[to].follow(space).await;
                            carry(&devices[from], &devices[to], space).await;
                        }
                    }
                }
            }
        }
    };
    exchange(&all).await;
    let write = async |at: usize| {
        devices[at]
            .edit_document(top, &doc, |d| {
                d.get_text("body").insert(0, "w").unwrap();
            })
            .await
    };
    write(0).await.unwrap();
    exchange(&all).await;
    devices[1]
        .remove(team, MemberRef::device(devices[3].device_id()))
        .await
        .unwrap();
    let online = [0, 1, 2, 4];
    exchange(&online).await;
    let cross = async || {
        devices[5].heal(team).await.unwrap();
        let events = devices[5].events(&team).await;
        for to in online {
            devices[to].ingest(team, events.clone()).await.unwrap();
        }
    };
    cross().await;
    let (mut first_refused, mut last_refused) = (None, 0);
    for second in 0..400u64 {
        for at in online {
            if !(second + at as u64).is_multiple_of(5) {
                continue;
            }
            for space in spaces {
                let done = devices[at].maintain(space).await.unwrap();
                if done == Maintained::default() {
                    continue;
                }
                for to in online.into_iter().filter(|to| *to != at) {
                    carry(&devices[at], &devices[to], space).await;
                }
                if space == team && done.rotation.is_some() {
                    cross().await;
                }
            }
        }
        if second % 10 == 5 {
            for at in online {
                match write(at).await {
                    Ok(_) => {}
                    Err(frasil::Error::RotationDue) => {
                        first_refused.get_or_insert(second);
                        last_refused = second;
                    }
                    Err(e) => panic!("{at} writing to the top: {e}"),
                }
            }
        }
        clock.advance(1);
    }
    assert!(
        first_refused.is_some(),
        "a device that can collapse the team is held in the top"
    );
    assert!(
        last_refused < 200,
        "refused at second {last_refused} of 400"
    );
}

/// Four spaces, each granting the one below. Bob writes in the lowest team;
/// he leaves it, every space above answers, and the team takes him back, so
/// his key events in the space above the team are refused (roster.md, 3.11
/// Checks across logs, "Re-entries"). Two removals beside each other then
/// leave that space's grant state with two rotations. Bob can make no
/// collapse there that counts, so he is no candidate for it: on his own he
/// signs nothing, and writes to both spaces above it throughout (keys.md,
/// 3.12 Collapsing, "Writing meanwhile"). Once the administrators are back
/// every space rotates, and a device that was removed holds no key of the
/// top's state.
#[tokio::test]
async fn a_device_whose_collapse_would_be_refused_writes_meanwhile() {
    let opts = Opts {
        carol_admin: true,
        ..Opts::default()
    };
    let chain = Chain::new(&[0, 1, 2, 3], opts).await;
    let spaces = chain.spaces.clone();
    let bob = device(&chain.clock).await;
    let dora = device(&chain.clock).await;
    let fred = device(&chain.clock).await;
    let grant = async |space: EventId, to: &Engine| {
        chain
            .alice
            .grant_device(
                space,
                to.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    };
    // Every device of `to` takes what `from` holds of every space.
    let hand = async |from: &Engine, to: &[&Engine]| {
        for other in to {
            for space in &spaces {
                other.follow(*space).await;
                carry(from, other, *space).await;
            }
        }
    };
    grant(spaces[0], &bob).await;
    grant(spaces[1], &dora).await;
    grant(spaces[1], &fred).await;
    hand(&chain.alice, &[&chain.carol, &bob, &dora, &fred]).await;
    // Bob leaves the team, the spaces above answer, the team takes him back.
    chain
        .alice
        .remove(spaces[0], MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    chain.exchange().await;
    let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
    assert!(quiet, "{signed:?}");
    assert_eq!(rotated(&signed), vec![1, 2, 3], "{signed:?}");
    grant(spaces[0], &bob).await;
    chain.exchange().await;
    let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
    assert!(quiet && signed.is_empty(), "{signed:?}");
    hand(&chain.alice, &[&bob]).await;
    let write = async |i: usize, line: &str| {
        bob.edit_document(spaces[i], &chain.docs[i], |d| {
            d.get_text("body").insert(0, line).unwrap();
        })
        .await
    };
    for i in 1..=3 {
        write(i, "back. ").await.unwrap();
    }
    // Two removals in the space above the team, beside each other. Bob
    // holds both; the administrators are away.
    chain
        .alice
        .remove(spaces[1], MemberRef::device(dora.device_id()))
        .await
        .unwrap();
    chain
        .carol
        .remove(spaces[1], MemberRef::device(fred.device_id()))
        .await
        .unwrap();
    hand(&chain.alice, &[&bob]).await;
    hand(&chain.carol, &[&bob]).await;
    let several = bob
        .read(&spaces[1], |r| r.grant_current().map(|g| g.ids().len()))
        .await
        .unwrap();
    assert_eq!(several, Some(2));
    for second in 0..(3 * TURN) {
        for space in spaces.iter().rev() {
            let done = bob.maintain(*space).await.unwrap();
            assert_eq!(done, Maintained::default(), "at second {second}");
        }
        if second % TURN == 0 {
            for i in [2, 3] {
                assert!(
                    write(i, "meanwhile. ").await.is_ok(),
                    "Bob is held in S{i} at second {second}"
                );
            }
        }
        chain.clock.advance(1);
    }
    // The administrators return.
    hand(&bob, &[&chain.alice, &chain.carol]).await;
    chain.exchange().await;
    let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
    assert!(quiet, "{signed:?}");
    assert_eq!(&rotated(&signed)[..3], &[1, 2, 3], "{signed:?}");
    for space in &spaces {
        carry(&chain.alice, &dora, *space).await;
    }
    let current = chain.current(&chain.alice, 3).await;
    assert!(!current.is_empty());
    for id in &current {
        let holds = dora
            .read(&spaces[3], |r| r.secrets_held(id))
            .await
            .unwrap_or(false);
        assert!(!holds, "a removed device holds the top's state");
    }
}

/// The team's grant is removed from the middle space after a device left
/// the team, before the middle space answered or after. The middle space's
/// earlier principal, which the top's state is still sealed to, stood for
/// that device through the team, and still does with the team gone: the
/// top holds a device that can respond, rotates once, and the device that
/// left holds no key of the top's state (keys.md, 3.4 Notices and space
/// principals).
#[tokio::test]
async fn a_team_removed_from_the_middle_still_costs_the_top_its_device() {
    for answered in [false, true] {
        for order in [[0, 1, 2], [2, 1, 0]] {
            let opts = Opts {
                carol_admin: true,
                ..Opts::default()
            };
            let chain = Chain::new(&order, opts).await;
            chain.remove().await;
            chain.exchange().await;
            if answered {
                chain.answer(1).await;
                chain.exchange().await;
            }
            chain
                .alice
                .remove(chain.spaces[1], MemberRef::space(chain.spaces[0].0))
                .await
                .unwrap();
            chain.exchange().await;
            assert!(
                !chain.write("carol", 2, "held. ").await,
                "answered {answered} {order:?}: written to the top before it rotated"
            );
            let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
            assert!(quiet, "answered {answered} {order:?}: {signed:?}");
            assert_eq!(
                rotated(&signed),
                vec![2],
                "answered {answered} {order:?}: {signed:?}"
            );
            assert!(
                !chain.left_holds_current(2).await,
                "answered {answered} {order:?}: the device that left holds the top's state"
            );
            assert!(chain.write("carol", 2, "after. ").await);
        }
    }
}
