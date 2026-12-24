//! A space that waits on a space it grants (keys.md, 3.10 Cascades,
//! "Before the cascade"): a chain of spaces, each granting the one below,
//! and a person's phone revoked before the lowest team has answered. Until
//! the team rotates, the space above has not been answered: no device
//! heals it or delivers there, a device that could make the team's
//! rotation writes nothing to it, and any other device writes as before.
#![cfg(feature = "adapter-loro")]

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
    Engine::create(platform, &[7; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device")
        .0
}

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

/// What upkeep signed: by whom, in which space (from the lowest team up),
/// and whether it rotated.
type Signed = Vec<(&'static str, usize, bool)>;

/// Alice administers every space; Carol writes in the lowest team and
/// reaches every space above through it; Pat is a person the team grants,
/// whose phone `phone` is revoked. With `dave`, Dave writes in the top
/// space directly, is in no team, and holds every log.
struct Chain {
    clock: Arc<ManualClock>,
    alice: Engine,
    carol: Engine,
    pat: Engine,
    phone: Engine,
    dave: Option<Engine>,
    person: [u8; 32],
    /// From the lowest team up.
    spaces: Vec<EventId>,
    docs: Vec<Opening>,
}

impl Chain {
    /// `order[i]` is the rank of space `i`'s ID among the spaces' IDs.
    async fn new(order: &[usize], dave: bool) -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let alice = device(&clock).await;
        let carol = device(&clock).await;
        let phone = device(&clock).await;
        let pat = device(&clock).await;
        let mut made = Vec::new();
        for _ in order {
            made.push(alice.create_space().await.unwrap());
        }
        made.sort();
        let spaces: Vec<EventId> = order.iter().map(|rank| made[*rank]).collect();
        let team = spaces[0];
        alice
            .grant_device(
                team,
                carol.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        let person = pat.make_person(&[7; 32]).await.unwrap().person;
        let (keys, proof) = phone.list_keys(&person, &pat.device_id());
        pat.add_device(keys, proof).await.unwrap();
        phone
            .adopt_person(person, pat.list_events(&person).await, &[7; 32])
            .await
            .unwrap();
        alice
            .receive_list(pat.list_events(&person).await)
            .await
            .unwrap();
        alice
            .grant_person(
                team,
                person,
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        alice.publish_list(team, &person).await.unwrap();
        for i in 1..spaces.len() {
            alice
                .grant_space(spaces[i], spaces[i - 1], Level::Write)
                .await
                .unwrap();
        }
        let dave = if dave {
            let d = device(&clock).await;
            alice
                .grant_device(
                    *spaces.last().unwrap(),
                    d.public_keys().clone(),
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
            Some(d)
        } else {
            None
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
            pat,
            phone,
            dave,
            person,
            spaces,
            docs,
        };
        let mut others = vec![&chain.carol, &chain.phone, &chain.pat];
        if let Some(d) = &chain.dave {
            others.push(d);
        }
        for other in others {
            other
                .receive_list(chain.pat.list_events(&person).await)
                .await
                .unwrap();
            for space in &chain.spaces {
                other.follow(*space).await;
                carry(&chain.alice, other, *space).await;
            }
        }
        // Twice, so that a key one log hands out opens the next.
        chain.exchange().await;
        chain.exchange().await;
        chain
    }

    fn members(&self) -> Vec<(&'static str, &Engine)> {
        let mut out = vec![
            ("alice", &self.alice),
            ("carol", &self.carol),
            ("pat", &self.pat),
        ];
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

    /// Every member hands every other the person's list and its events of
    /// every space.
    async fn exchange(&self) {
        let members = self.members();
        for (_, from) in &members {
            for (_, to) in &members {
                if std::ptr::eq(*from, *to) {
                    continue;
                }
                to.receive_list(self.pat.list_events(&self.person).await)
                    .await
                    .unwrap();
                for space in &self.spaces {
                    carry(from, to, *space).await;
                }
            }
        }
    }

    /// Pat revokes the phone; Alice, Carol and Dave take the list. The
    /// lowest team has not answered.
    async fn revoke(&self) {
        self.pat
            .revoke_device(self.phone.device_id())
            .await
            .unwrap();
        let mut told = vec![&self.alice, &self.carol];
        if let Some(d) = &self.dave {
            told.push(d);
        }
        for d in told {
            d.receive_list(self.pat.list_events(&self.person).await)
                .await
                .unwrap();
        }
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

    /// Whether the phone, handed every log Alice holds, holds the key of
    /// any rotation of space `i`'s current state at Alice.
    async fn phone_holds_current(&self, i: usize) -> bool {
        let space = self.spaces[i];
        for s in &self.spaces {
            carry(&self.alice, &self.phone, *s).await;
        }
        let current: Vec<EventId> = self
            .alice
            .read(&space, |r| {
                r.current().map(|s| s.ids().to_vec()).unwrap_or_default()
            })
            .await
            .unwrap();
        assert!(!current.is_empty());
        let mut holds = false;
        for id in &current {
            holds |= self
                .phone
                .read(&space, |r| r.secrets_held(id))
                .await
                .unwrap_or(false);
        }
        holds
    }

    /// The members named, or all, maintain every space from the top down,
    /// then all exchange, two seconds a round, until `quiet` seconds pass
    /// with nothing signed or `limit` seconds pass. What was signed, and
    /// whether it went quiet.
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

/// The spaces upkeep rotated, in order.
fn rotated(signed: &Signed) -> Vec<usize> {
    signed
        .iter()
        .filter(|(_, _, rotates)| *rotates)
        .map(|(_, i, _)| *i)
        .collect()
}

/// A phone revoked before the team has answered: the project above holds
/// Carol back, since she could answer in the team, until the team and then
/// the project have rotated; the phone holds no key of the project's state
/// after that.
#[tokio::test]
async fn a_phone_revoked_before_the_team_answers_holds_the_space_above() {
    for order in [[0, 1], [1, 0]] {
        let chain = Chain::new(&order, false).await;
        assert!(chain.write("carol", 1, "start. ").await, "{order:?}");
        chain.revoke().await;
        assert!(
            chain
                .carol
                .owed_responses(&chain.spaces[1])
                .await
                .is_empty(),
            "{order:?}: the project owes nothing before the team answers"
        );
        assert!(
            !chain.write("carol", 1, "early. ").await,
            "{order:?}: written to the project before the team answered"
        );
        let team = maintain_within(&chain.alice, &chain.clock, chain.spaces[0], TURN).await;
        assert!(team.is_some_and(|m| m.rotation.is_some()), "{order:?}");
        chain.exchange().await;
        assert!(!chain.write("carol", 1, "between. ").await, "{order:?}");
        let project = maintain_within(&chain.alice, &chain.clock, chain.spaces[1], TURN).await;
        assert!(project.is_some_and(|m| m.rotation.is_some()), "{order:?}");
        chain.exchange().await;
        assert!(chain.write("carol", 1, "after. ").await, "{order:?}");
        assert!(!chain.phone_holds_current(1).await, "{order:?}");
    }
}

/// Free upkeep after a phone is revoked before the team has answered: each
/// space rotates once, from the bottom up. A space that waits on the space
/// it grants signs no heal meanwhile, which the response would repeat.
#[tokio::test]
async fn a_space_waiting_below_signs_no_heal() {
    let orders: [&[usize]; 8] = [
        &[0, 1],
        &[1, 0],
        &[0, 1, 2],
        &[0, 2, 1],
        &[1, 0, 2],
        &[1, 2, 0],
        &[2, 0, 1],
        &[2, 1, 0],
    ];
    for order in orders {
        let chain = Chain::new(order, false).await;
        chain.revoke().await;
        let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
        assert!(quiet, "{order:?}: {signed:?}");
        let bottom_up: Vec<usize> = (0..order.len()).collect();
        assert_eq!(rotated(&signed), bottom_up, "{order:?}: {signed:?}");
        assert!(signed.iter().all(|(_, _, r)| *r), "{order:?}: {signed:?}");
        for i in 1..order.len() {
            assert!(!chain.phone_holds_current(i).await, "{order:?}: S{i}");
        }
    }
}

/// Dave writes in the project directly and is in no team: he cannot make
/// the team's rotation, so he writes meanwhile, while Carol, who can, is
/// held. Upkeep then settles, and the phone holds no key of the project's
/// end state.
#[tokio::test]
async fn a_device_that_cannot_answer_below_writes_meanwhile() {
    for order in [[0, 1], [1, 0]] {
        let chain = Chain::new(&order, true).await;
        chain.revoke().await;
        chain.exchange().await;
        assert!(!chain.write("carol", 1, "carol. ").await, "{order:?}");
        assert!(chain.write("dave", 1, "dave. ").await, "{order:?}");
        let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
        assert!(quiet, "{order:?}: {signed:?}");
        assert_eq!(&rotated(&signed)[..2], &[0, 1], "{order:?}: {signed:?}");
        assert!(chain.write("carol", 1, "end. ").await, "{order:?}");
        assert!(!chain.phone_holds_current(1).await, "{order:?}");
    }
}

/// Dave alone keeps the spaces up: he can make no rotation below, so he
/// signs nothing, goes quiet, and his writing goes through. Once the
/// others keep them up, each space rotates once.
#[tokio::test]
async fn a_lone_device_goes_quiet_and_writes() {
    for order in [[0, 1], [1, 0]] {
        let chain = Chain::new(&order, true).await;
        chain.revoke().await;
        chain.exchange().await;
        let (signed, quiet) = chain.upkeep(&["dave"], TURN + 4, 900).await;
        assert!(signed.is_empty(), "{order:?}: {signed:?}");
        assert!(quiet, "{order:?}");
        assert!(chain.write("dave", 1, "alone. ").await, "{order:?}");
        let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
        assert!(quiet, "{order:?}: {signed:?}");
        assert_eq!(&rotated(&signed)[..2], &[0, 1], "{order:?}: {signed:?}");
        assert!(!chain.phone_holds_current(1).await, "{order:?}");
    }
}

/// Carol alone keeps the spaces up, the other devices away: she is held in
/// the project, answers in the team within her turn, then in the project
/// within her turn, and writes. The wait is never longer than a capable
/// device's own delay at each level.
#[tokio::test]
async fn a_capable_device_alone_ends_the_wait_within_its_turn() {
    for order in [[0, 1], [1, 0]] {
        let chain = Chain::new(&order, false).await;
        chain.revoke().await;
        assert!(!chain.write("carol", 1, "early. ").await, "{order:?}");
        assert_eq!(
            chain.carol.maintain(chain.spaces[1]).await.unwrap(),
            Maintained::default(),
            "{order:?}: the project is not healed while it waits"
        );
        let team = maintain_within(&chain.carol, &chain.clock, chain.spaces[0], TURN).await;
        assert!(team.is_some_and(|m| m.rotation.is_some()), "{order:?}");
        let project = maintain_within(&chain.carol, &chain.clock, chain.spaces[1], TURN).await;
        assert!(project.is_some_and(|m| m.rotation.is_some()), "{order:?}");
        assert!(chain.write("carol", 1, "after. ").await, "{order:?}");
        for space in &chain.spaces {
            carry(&chain.carol, &chain.alice, *space).await;
        }
        assert!(!chain.phone_holds_current(1).await, "{order:?}");
    }
}

/// Erin reads in the team and writes in the project directly: she finds
/// the wait and cannot end it. Alone, the team's writers away, she signs no
/// heal, and delivers the project's state to the laptop a person the
/// project grants has added, once.
#[tokio::test]
async fn a_device_that_cannot_end_the_wait_delivers_to_a_new_device() {
    for order in [[0, 1], [1, 0]] {
        let chain = Chain::new(&order, false).await;
        let (team, project) = (chain.spaces[0], chain.spaces[1]);
        let erin = device(&chain.clock).await;
        for (space, level) in [(team, Level::Read), (project, Level::Write)] {
            chain
                .alice
                .grant_device(
                    space,
                    erin.public_keys().clone(),
                    level,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
        }
        // Quinn reads in the project, so her own device delivers nothing.
        let quinn = device(&chain.clock).await;
        let reader = quinn.make_person(&[7; 32]).await.unwrap().person;
        chain
            .alice
            .receive_list(quinn.list_events(&reader).await)
            .await
            .unwrap();
        chain
            .alice
            .grant_person(
                project,
                reader,
                Level::Read,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        chain.alice.publish_list(project, &reader).await.unwrap();
        for d in [&erin, &quinn] {
            d.receive_list(chain.pat.list_events(&chain.person).await)
                .await
                .unwrap();
            for space in &chain.spaces {
                d.follow(*space).await;
                carry(&chain.alice, d, *space).await;
                carry(&chain.alice, d, *space).await;
            }
        }
        chain.revoke().await;
        erin.receive_list(chain.pat.list_events(&chain.person).await)
            .await
            .unwrap();
        let laptop = device(&chain.clock).await;
        let (keys, proof) = laptop.list_keys(&reader, &quinn.device_id());
        quinn.add_device(keys, proof).await.unwrap();
        laptop
            .adopt_person(reader, quinn.list_events(&reader).await, &[7; 32])
            .await
            .unwrap();
        erin.receive_list(quinn.list_events(&reader).await)
            .await
            .unwrap();
        laptop.follow(project).await;
        carry(&quinn, &laptop, project).await;
        let mut signed = Vec::new();
        for _ in 0..(3 * TURN) {
            let done = erin.maintain(project).await.unwrap();
            if done != Maintained::default() {
                signed.push(done);
            }
            chain.clock.advance(1);
        }
        assert_eq!(signed.len(), 1, "{order:?}: {signed:?}");
        assert!(
            signed[0].rotation.is_none() && signed[0].delivery.is_some(),
            "{order:?}: {signed:?}"
        );
        carry(&erin, &laptop, project).await;
        let current: Vec<EventId> = erin
            .read(&project, |r| {
                r.current().map(|s| s.ids().to_vec()).unwrap_or_default()
            })
            .await
            .unwrap();
        assert!(!current.is_empty());
        for id in &current {
            assert!(
                laptop.read(&project, |r| r.secrets_held(id)).await.unwrap(),
                "{order:?}: the laptop holds the project's state"
            );
        }
    }
}

/// Three spaces, each granting the one below. Bob writes in the lowest
/// team; he leaves it, the spaces above answer, and the team takes him
/// back, so his key events in the space above the team are refused
/// (roster.md, 3.11 Checks across logs, "Re-entries"). Two removals beside
/// each other then leave that space's grant state with two rotations. Bob
/// can make no collapse there that counts, so he is no candidate for it:
/// on his own he signs nothing, and writes to the space above it
/// throughout (keys.md, 3.12 Collapsing, "Writing meanwhile").
#[tokio::test]
async fn a_device_whose_collapse_would_be_refused_writes_meanwhile() {
    let chain = Chain::new(&[0, 1, 2], false).await;
    let spaces = chain.spaces.clone();
    let bob = device(&chain.clock).await;
    let dora = device(&chain.clock).await;
    let fred = device(&chain.clock).await;
    let erin = device(&chain.clock).await;
    let grant = async |space: EventId, to: &Engine, level: Level| {
        chain
            .alice
            .grant_device(
                space,
                to.public_keys().clone(),
                level,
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
    grant(spaces[0], &bob, Level::Write).await;
    grant(spaces[1], &dora, Level::Write).await;
    grant(spaces[1], &fred, Level::Write).await;
    for space in &spaces {
        chain
            .alice
            .grant_administrator(
                *space,
                erin.public_keys().clone(),
                10,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    hand(&chain.alice, &[&bob, &dora, &fred, &erin]).await;
    chain.exchange().await;
    // Bob leaves the team, the spaces above answer, the team takes him back.
    chain
        .alice
        .remove(spaces[0], MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    chain.exchange().await;
    let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
    assert!(quiet, "{signed:?}");
    grant(spaces[0], &bob, Level::Write).await;
    chain.exchange().await;
    let (signed, quiet) = chain.upkeep(&[], TURN + 4, 3_000).await;
    assert!(quiet && signed.is_empty(), "{signed:?}");
    hand(&chain.alice, &[&bob, &erin]).await;
    let write = async |i: usize, line: &str| {
        bob.edit_document(spaces[i], &chain.docs[i], |d| {
            d.get_text("body").insert(0, line).unwrap();
        })
        .await
    };
    for i in 1..=2 {
        write(i, "back. ").await.unwrap();
    }
    // Two removals in the space above the team, beside each other. Bob
    // holds both; the administrators are away.
    chain
        .alice
        .remove(spaces[1], MemberRef::device(dora.device_id()))
        .await
        .unwrap();
    erin.remove(spaces[1], MemberRef::device(fred.device_id()))
        .await
        .unwrap();
    hand(&chain.alice, &[&bob]).await;
    hand(&erin, &[&bob]).await;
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
            assert!(
                write(2, "meanwhile. ").await.is_ok(),
                "Bob is held in the top space at second {second}"
            );
        }
        chain.clock.advance(1);
    }
}
