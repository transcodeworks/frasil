//! A pending checkpoint whose skeleton cut an always-on peer the device
//! reaches does not hold yet (roster.md, 3.15.7, "Following" and
//! "Voting"). Its author, whose own events follow it, cites nothing
//! concurrent with it. An administrator, `frasil.dormant` or not, cites
//! neither it nor anything after it until the peer holds the cut, and then
//! votes. A member that does not administer follows it at once. No unit
//! written in that window is `MixedCut`, and every member reads it, whether
//! the checkpoint waits or takes effect. A device that builds on no event
//! of a checkpoint, for this reason or another, cites the latest events
//! before it in the place of a head after it.

use crate::CheckpointPolicy;
use crate::advanced::{AdapterRegistry, Engine, MemorySlot, MemoryStore, Platform};
use frasil_events::{EventId, kind};
use frasil_space::{Change, HistoryMode, Level, MemberRef, Via};
use frasil_store::{DeviceBoundSlot, Store};
use frasil_units::stream::Opening;
use std::sync::Arc;

/// The stable key of the always-on peer the tests stand in for.
const PEER: [u8; 32] = [9; 32];

/// The policy every device here runs its upkeep under, given again at
/// each open: it proposes and forgets by itself, so that the devices
/// forget under the checkpoints these scenes take into effect.
const POLICY: CheckpointPolicy = CheckpointPolicy::AUTOMATIC;

/// A device on a store that outlives it, so that it opens again.
struct Held {
    store: Arc<MemoryStore>,
    slot: Arc<MemorySlot>,
    sealed: Vec<u8>,
}

impl Held {
    fn platform(&self) -> Platform {
        Platform::new(
            Arc::clone(&self.store) as Arc<dyn Store>,
            Arc::clone(&self.slot) as Arc<dyn DeviceBoundSlot>,
        )
    }

    async fn open(&self, key: u8) -> Engine {
        let engine = Engine::open(
            self.platform(),
            &self.sealed,
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("opened again");
        engine.set_checkpoint_policy(POLICY);
        engine
    }
}

async fn device(key: u8) -> (Engine, Held) {
    let store = Arc::new(MemoryStore::new());
    let slot = Arc::new(MemorySlot::new());
    let mut held = Held {
        store,
        slot,
        sealed: Vec::new(),
    };
    let (engine, sealed) = Engine::create(
        held.platform(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device");
    engine.set_checkpoint_policy(POLICY);
    held.sealed = sealed.to_vec();
    (engine, held)
}

/// Hands `to` every event `from` holds in `space`, and the objects they
/// name that `to` misses, a checkpoint's record object among them.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    carry_but(from, to, space, &[]).await;
}

/// [`carry`], but for the events `skip` names.
async fn carry_but(from: &Engine, to: &Engine, space: EventId, skip: &[EventId]) {
    let events: Vec<Vec<u8>> = from
        .events(&space)
        .await
        .into_iter()
        .filter(|bytes| !skip.contains(&frasil_events::decode(bytes).unwrap().id()))
        .collect();
    to.ingest(space, events).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &stored).await.unwrap();
        }
    }
}

async fn edit(engine: &Engine, space: EventId, doc: &Opening, text: &str) {
    engine
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            let _ = body.insert(body.len_unicode(), text);
        })
        .await
        .unwrap();
}

async fn text(engine: &Engine, space: EventId, doc: &Opening) -> String {
    engine
        .document(&space, &doc.stream())
        .await
        .unwrap()
        .get_text("body")
        .to_string()
}

/// Judges `space` again at `engine`, as it does once a peer's message is
/// taken: what the peers it reaches hold counts from then on.
async fn settle(engine: &Engine, space: EventId) {
    let mut state = engine.lock().await;
    let reading = engine.read_timeline(&mut state).await.unwrap();
    engine
        .settle(&mut state, space, Vec::new(), reading)
        .await
        .unwrap();
}

/// The checkpoint `engine` holds in effect in `space`.
async fn in_effect(engine: &Engine, space: EventId) -> Option<EventId> {
    engine
        .checkpoint_status(&space)
        .await
        .unwrap()
        .in_effect
        .map(|id| EventId(*id.as_bytes()))
}

/// The name of the class of `id`'s verdict at `engine`, if void.
async fn class(engine: &Engine, space: EventId, id: EventId) -> Option<&'static str> {
    engine
        .read(&space, |r| {
            r.status(&id)
                .and_then(|s| s.class())
                .map(frasil_base::errors::Class::name)
        })
        .await
        .unwrap()
}

/// The units `engine` signed in `space` after `after` of its chain.
async fn units_after(engine: &Engine, space: EventId, after: u64) -> Vec<frasil_events::Event> {
    let me = engine.device_id();
    let mut units: Vec<frasil_events::Event> = engine
        .events(&space)
        .await
        .iter()
        .map(|bytes| frasil_events::decode(bytes).unwrap())
        .filter(|event| *event.author() == me && event.kind() == kind::UNIT && event.seq() > after)
        .collect();
    units.sort_by_key(frasil_events::Event::seq);
    units
}

/// `id`'s `seq`.
async fn seq_of(engine: &Engine, space: EventId, id: EventId) -> u64 {
    engine
        .read(&space, |r| r.event(id).map(frasil_events::Event::seq))
        .await
        .unwrap()
        .expect("held")
}

/// Whether `x` and `y` are concurrent at `engine`.
async fn concurrent(engine: &Engine, space: EventId, x: EventId, y: EventId) -> bool {
    engine
        .read(&space, |r| {
            let log = r.log().unwrap();
            !log.precedes(x, y) && !log.precedes(y, x) && x != y
        })
        .await
        .unwrap()
}

/// Whether `id` follows checkpoint `c` at `engine`: its cuts reach it.
async fn follows(engine: &Engine, space: EventId, id: EventId, c: EventId) -> bool {
    engine
        .read(&space, |r| r.log().unwrap().follows(id, c) == Ok(true))
        .await
        .unwrap()
}

/// What [`scene`] made.
struct Scene {
    space: EventId,
    doc: Opening,
    /// Alice's checkpoint.
    c: EventId,
    /// Bob's enrolment, concurrent with `c`.
    enrolment: EventId,
    /// Alice's grant of `administer` to Bob.
    grant: EventId,
}

/// Alice's space with Bob at `administer` and a document Alice wrote in,
/// both holding all of it, and each of `others` granted besides, holding
/// it too: at `administer` and enrolled before the checkpoint, its
/// enrolment handed to Alice, for `true`; at `write` for `false`. Bob then
/// enrols his pseudonym apart, and Alice proposes a checkpoint before she
/// holds the enrolment: its cut leaves the enrolment out, and the two are
/// concurrent. Neither is handed over. With `reached`, Alice reaches a
/// peer that holds nothing of the space.
async fn scene_with(
    alice: &Engine,
    bob: &Engine,
    reached: bool,
    others: &[(&Engine, bool)],
) -> Scene {
    let space = alice.create_space().await.unwrap();
    if reached {
        alice.peer_holds(space, PEER, &[]);
    }
    let grant = alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            100,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    for (other, administers) in others {
        let keys = other.public_keys().clone();
        if *administers {
            alice
                .grant_administrator(space, keys, 50, HistoryMode::WithHistory, Via::Code)
                .await
                .unwrap();
        } else {
            alice
                .grant_device(
                    space,
                    keys,
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
        }
    }
    let doc = alice.new_document().unwrap();
    edit(alice, space, &doc, "a").await;
    for (other, administers) in others {
        other.follow(space).await;
        carry(alice, other, space).await;
        if *administers {
            let _ = other.enrol(&space).await.unwrap();
            carry(other, alice, space).await;
        }
    }
    bob.follow(space).await;
    carry(alice, bob, space).await;
    // Bob enrols as he takes the grant, or now.
    let _ = bob.enrol(&space).await.unwrap();
    let pseudonyms = bob.pseudonym_ids(&space).await;
    let enrolment = bob
        .events(&space)
        .await
        .iter()
        .map(|bytes| frasil_events::decode(bytes).unwrap())
        .find(|event| pseudonyms.contains(event.author()) && event.kind() == kind::STORAGE)
        .expect("an enrolment")
        .id();
    let c = alice.propose_checkpoint(space).await.unwrap();
    Scene {
        space,
        doc,
        c,
        enrolment,
        grant,
    }
}

/// [`scene_with`] Alice and Bob alone: the space, the document, the
/// checkpoint and Bob's enrolment.
async fn scene(
    alice: &Engine,
    bob: &Engine,
    reached: bool,
) -> (EventId, Opening, EventId, EventId) {
    let made = scene_with(alice, bob, reached, &[]).await;
    (made.space, made.doc, made.c, made.enrolment)
}

/// The length of `engine`'s own chain in `space`: its last `seq`.
async fn chain_len(engine: &Engine, space: EventId) -> u64 {
    engine
        .read(&space, |r| {
            r.log().unwrap().chain(&engine.device_id()).len()
        })
        .await
        .unwrap() as u64
}

/// The skeleton cut `c` names, as `engine` holds it.
async fn cut_of(engine: &Engine, space: EventId, c: EventId) -> EventId {
    engine
        .read(&space, |r| {
            r.event(c).and_then(frasil_peers::skeleton::named_twin)
        })
        .await
        .unwrap()
        .expect("a twin")
}

/// The peer `engine` reaches holds `c`'s cut: `engine` votes for `c` from
/// then on.
async fn acknowledged(engine: &Engine, space: EventId, c: EventId) {
    let cut = cut_of(engine, space, c).await;
    engine.peer_holds(space, PEER, &[cut]);
    settle(engine, space).await;
}

/// The space events maximal among those `engine` may cite that reach no
/// checkpoint it builds on no event of: what units.md, 3.4 "What a writer
/// does", item 3, has a unit cite.
async fn maximal_space_events(engine: &Engine, space: EventId) -> Vec<EventId> {
    engine
        .read(&space, |r| {
            let log = r.log().unwrap();
            let avoided = r.checkpoint_facts().avoided();
            let citable = log.citable(|event| r.accepted(&event.id()));
            let clear: Vec<EventId> = log
                .frame_events()
                .filter(|e| e.kind() == kind::SPACE && citable.contains(&e.id()))
                .map(frasil_events::Event::id)
                .filter(|&id| crate::checkpoints::reaches_avoided(log, &avoided, &[id]).is_none())
                .collect();
            clear
                .iter()
                .copied()
                .filter(|&id| !clear.iter().any(|&o| o != id && log.precedes(id, o)))
                .collect()
        })
        .await
        .unwrap()
}

/// Whether `id` is among `unit`'s parents or in the past of one, at
/// `engine`.
async fn cited(engine: &Engine, space: EventId, unit: &frasil_events::Event, id: EventId) -> bool {
    let parents = unit.parents().to_vec();
    engine
        .read(&space, |r| {
            let log = r.log().unwrap();
            parents.iter().any(|&p| p == id || log.precedes(id, p))
        })
        .await
        .unwrap()
}

/// Bob votes for `c` and both hold everything: the checkpoint is in effect
/// at both.
async fn settle_on(alice: &Engine, bob: &Engine, space: EventId, c: EventId) {
    carry(alice, bob, space).await;
    bob.maintain_checkpoints(space).await.unwrap();
    carry(bob, alice, space).await;
    alice.maintain_checkpoints(space).await.unwrap();
    carry(alice, bob, space).await;
    assert_eq!(in_effect(alice, space).await, Some(c));
    assert_eq!(in_effect(bob, space).await, Some(c));
}

/// Checks units a device wrote after `c`: each follows it and cites
/// nothing concurrent with it but its `prev`.
async fn cite_nothing_concurrent(
    engine: &Engine,
    space: EventId,
    c: EventId,
    units: &[frasil_events::Event],
) {
    assert!(!units.is_empty());
    for unit in units {
        assert!(follows(engine, space, unit.id(), c).await);
        for &parent in unit.parents() {
            if Some(parent) == unit.prev() || parent == c {
                continue;
            }
            assert!(
                follows(engine, space, parent, c).await,
                "a unit after the checkpoint cites {parent:?}, which does not follow it"
            );
        }
    }
}

/// The author of a checkpoint whose cut its peer does not hold yet writes
/// after it, holding an enrolment concurrent with it: its units cite
/// nothing concurrent with the checkpoint, and every member reads them once
/// it takes effect.
#[tokio::test]
async fn the_author_of_an_unacknowledged_checkpoint_cites_nothing_concurrent_with_it() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (space, doc, c, enrolment) = scene(&alice, &bob, true).await;
    let seq = seq_of(&alice, space, c).await;
    carry(&bob, &alice, space).await;
    assert!(concurrent(&alice, space, c, enrolment).await);

    edit(&alice, space, &doc, "b").await;
    let units = units_after(&alice, space, seq).await;

    // While the checkpoint waits for Bob's vote, or if it never takes
    // effect, Bob reads the edit.
    carry(&alice, &bob, space).await;
    assert_eq!(in_effect(&bob, space).await, None);
    for unit in &units {
        assert_eq!(class(&bob, space, unit.id()).await, None);
    }
    assert_eq!(text(&bob, space, &doc).await, "ab");

    settle_on(&alice, &bob, space, c).await;
    for unit in &units {
        assert_eq!(class(&alice, space, unit.id()).await, None);
        assert_eq!(class(&bob, space, unit.id()).await, None);
    }
    cite_nothing_concurrent(&alice, space, c, &units).await;
    assert_eq!(text(&alice, space, &doc).await, "ab");
    assert_eq!(text(&bob, space, &doc).await, "ab");
}

/// As above, with Alice opened again after she proposed: the peer, reached
/// again, still does not hold the cut.
#[tokio::test]
async fn the_author_opened_again_before_its_cut_is_acknowledged_cites_nothing_concurrent() {
    let (alice, held) = device(1).await;
    let (bob, _) = device(2).await;
    let (space, doc, c, enrolment) = scene(&alice, &bob, true).await;
    let seq = seq_of(&alice, space, c).await;
    drop(alice);
    let alice = held.open(1).await;
    alice.peer_holds(space, PEER, &[]);
    carry(&bob, &alice, space).await;
    assert!(concurrent(&alice, space, c, enrolment).await);

    edit(&alice, space, &doc, "b").await;
    let units = units_after(&alice, space, seq).await;

    settle_on(&alice, &bob, space, c).await;
    for unit in &units {
        assert_eq!(class(&alice, space, unit.id()).await, None);
        assert_eq!(class(&bob, space, unit.id()).await, None);
    }
    cite_nothing_concurrent(&alice, space, c, &units).await;
    assert_eq!(text(&bob, space, &doc).await, "ab");
}

/// A device that reaches no peer follows its own checkpoint at once, as
/// in a space no peer hosts: its units cite nothing concurrent with it,
/// and it keeps writing.
#[tokio::test]
async fn the_author_that_reaches_no_peer_cites_nothing_concurrent() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (space, doc, c, enrolment) = scene(&alice, &bob, false).await;
    let seq = seq_of(&alice, space, c).await;
    carry(&bob, &alice, space).await;
    assert!(concurrent(&alice, space, c, enrolment).await);

    edit(&alice, space, &doc, "b").await;
    edit(&alice, space, &doc, "c").await;
    let units = units_after(&alice, space, seq).await;
    cite_nothing_concurrent(&alice, space, c, &units).await;

    settle_on(&alice, &bob, space, c).await;
    for unit in &units {
        assert_eq!(class(&bob, space, unit.id()).await, None);
    }
    assert_eq!(text(&bob, space, &doc).await, "abc");
}

/// An administrator of the checkpoint's electorate that holds it while its
/// peer does not hold the cut cites neither the checkpoint nor anything
/// after it, so that it votes for it by no event (peers.md, "The
/// administrator's duties"). In the place of the checkpoint it cites the
/// latest events before it, and every space event maximal among those
/// before it, its own grant among them (units.md, 3.4 "What a writer
/// does", item 3). Its unit, concurrent with the checkpoint, is valid while
/// the checkpoint waits; it turns late once the checkpoint takes effect,
/// and is sent again after it, so that a member that joins later reads it.
/// Nothing it wrote is `MixedCut`.
#[tokio::test]
async fn an_administrator_cites_no_checkpoint_whose_cut_its_peer_does_not_hold() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (dave, _) = device(4).await;
    let Scene {
        space,
        doc,
        c,
        enrolment,
        grant,
    } = scene_with(&alice, &bob, false, &[]).await;
    bob.peer_holds(space, PEER, &[]);
    carry(&alice, &bob, space).await;
    assert!(concurrent(&bob, space, c, enrolment).await);
    // Bob administers, and the checkpoint waits for his vote.
    let status = bob.checkpoint_status(&space).await.unwrap();
    assert!(status.pending.iter().any(|p| {
        p.waiting_for
            .iter()
            .any(|w| w.as_bytes() == bob.device_id().as_bytes())
    }));
    let before = chain_len(&bob, space).await;

    // A checkpoint he avoids holds no edit of his back, since his units
    // cite around it: he is told he writes, and he does.
    assert!(
        bob.read(&space, |r| r.checkpoint_facts().avoided().contains(&c))
            .await
            .unwrap()
    );
    let state = crate::write_state_tests::agrees(
        &bob,
        space,
        bob.edit_document(space, &doc, |d| {
            let body = d.get_text("body");
            let _ = body.insert(body.len_unicode(), "b");
        }),
    )
    .await;
    assert_eq!(state, crate::WriteState::Ready);
    let units = units_after(&bob, space, before).await;
    assert!(!units.is_empty());
    let required = maximal_space_events(&bob, space).await;
    assert!(required.contains(&grant), "{required:?}");
    for unit in &units {
        // It avoids the checkpoint: no vote.
        assert!(!follows(&bob, space, unit.id(), c).await);
        assert!(!unit.parents().contains(&c));
        // It cites the space events units.md asks for, its grant among
        // them, and what the checkpoint's past holds.
        for id in &required {
            assert!(unit.parents().contains(id), "{id:?} is not cited");
        }
        let past_of_c = alice
            .read(&space, |r| r.event(c).unwrap().parents().to_vec())
            .await
            .unwrap();
        for id in past_of_c {
            assert!(cited(&bob, space, unit, id).await);
        }
    }

    // While the checkpoint waits, or if it never takes effect, the edit is
    // valid and read at both.
    carry(&bob, &alice, space).await;
    assert_eq!(in_effect(&alice, space).await, None);
    for unit in &units {
        assert_eq!(class(&alice, space, unit.id()).await, None);
        assert_eq!(class(&bob, space, unit.id()).await, None);
    }
    assert_eq!(text(&alice, space, &doc).await, "ab");

    // The peer holds the cut: Bob votes, and the checkpoint takes effect.
    acknowledged(&bob, space, c).await;
    carry(&alice, &bob, space).await;
    bob.acknowledge_checkpoint(space).await.unwrap();
    carry(&bob, &alice, space).await;
    alice.maintain_checkpoints(space).await.unwrap();
    carry(&alice, &bob, space).await;
    assert_eq!(in_effect(&alice, space).await, Some(c));
    assert_eq!(in_effect(&bob, space).await, Some(c));
    for unit in &units {
        // Concurrent with the checkpoint, so no vote before the peer held
        // the cut: late, not `MixedCut`.
        assert_eq!(class(&alice, space, unit.id()).await, Some("Late"));
        assert_eq!(class(&bob, space, unit.id()).await, Some("Late"));
    }
    // Dave, granted after the checkpoint, holds the late unit and does not
    // read it.
    alice
        .grant_device(
            space,
            dave.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    dave.follow(space).await;
    carry(&alice, &dave, space).await;
    carry(&bob, &dave, space).await;
    assert_eq!(text(&dave, space, &doc).await, "a");

    // Bob's upkeep sends the late edit again after the checkpoint: a new
    // unit, after it and valid everywhere, that Dave reads.
    let last = units.last().unwrap().seq();
    bob.maintain_checkpoints(space).await.unwrap();
    let again = units_after(&bob, space, last).await;
    assert!(!again.is_empty());
    cite_nothing_concurrent(&bob, space, c, &again).await;
    carry(&bob, &alice, space).await;
    carry(&bob, &dave, space).await;
    for unit in &again {
        assert_eq!(class(&alice, space, unit.id()).await, None);
        assert_eq!(class(&bob, space, unit.id()).await, None);
        assert_eq!(class(&dave, space, unit.id()).await, None);
    }
    assert_eq!(text(&dave, space, &doc).await, "ab");
    assert_eq!(text(&alice, space, &doc).await, "ab");
}

/// A member at `write` is in no checkpoint's electorate: its events vote
/// for none, and it waits for no peer to follow one. Holding a checkpoint
/// whose cut its peer does not hold yet, and an enrolment concurrent with
/// it, it writes after the checkpoint at once and cites nothing concurrent
/// with it. Its unit is valid at every device while the checkpoint waits
/// and after it takes effect, and is never sent again.
#[tokio::test]
async fn a_writer_follows_an_unacknowledged_checkpoint_at_once() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (carol, _) = device(3).await;
    let Scene {
        space,
        doc,
        c,
        enrolment,
        ..
    } = scene_with(&alice, &bob, false, &[(&carol, false)]).await;
    carol.peer_holds(space, PEER, &[]);
    carry(&alice, &carol, space).await;
    carry(&bob, &carol, space).await;
    assert!(concurrent(&carol, space, c, enrolment).await);
    let before = chain_len(&carol, space).await;

    edit(&carol, space, &doc, "b").await;
    let units = units_after(&carol, space, before).await;
    cite_nothing_concurrent(&carol, space, c, &units).await;
    for unit in &units {
        assert!(!unit.parents().contains(&enrolment));
    }

    // While the checkpoint waits for Bob's vote, or if it never takes
    // effect, every device reads the edit.
    carry(&carol, &alice, space).await;
    carry(&carol, &bob, space).await;
    assert_eq!(in_effect(&alice, space).await, None);
    assert_eq!(in_effect(&bob, space).await, None);
    for engine in [&alice, &bob, &carol] {
        for unit in &units {
            assert_eq!(class(engine, space, unit.id()).await, None);
        }
        assert_eq!(text(engine, space, &doc).await, "ab");
    }

    // Bob votes and the checkpoint takes effect: the edit stays valid, and
    // Carol's upkeep sends nothing again.
    settle_on(&alice, &bob, space, c).await;
    carry(&alice, &carol, space).await;
    carry(&bob, &carol, space).await;
    let work = carol.maintain_checkpoints(space).await.unwrap();
    assert!(work.resubmitted.is_empty());
    assert_eq!(in_effect(&carol, space).await, Some(c));
    let after: Vec<EventId> = units_after(&carol, space, before)
        .await
        .iter()
        .map(frasil_events::Event::id)
        .collect();
    let written: Vec<EventId> = units.iter().map(frasil_events::Event::id).collect();
    assert_eq!(after, written);
    for engine in [&alice, &bob, &carol] {
        for unit in &units {
            assert_eq!(class(engine, space, unit.id()).await, None);
        }
        assert_eq!(text(engine, space, &doc).await, "ab");
    }
}

/// An administrator that avoids a checkpoint holds, after it, Alice's
/// unit in one document, as a stub, as a replica that collected it does,
/// and her next unit, in another document, placed on that stub. The walk
/// from that unit meets the stub, after the checkpoint too: it is no event
/// Bob cites, and his unit does not follow the checkpoint.
#[tokio::test]
async fn a_stub_after_an_avoided_checkpoint_is_not_cited() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (space, doc, c, _) = scene(&alice, &bob, false).await;
    bob.peer_holds(space, PEER, &[]);
    let seq = seq_of(&alice, space, c).await;
    edit(&alice, space, &doc, "b").await;
    let stubbed = units_after(&alice, space, seq).await.last().unwrap().id();
    let other = alice.new_document().unwrap();
    edit(&alice, space, &other, "x").await;
    let on_stub = units_after(&alice, space, seq).await.last().unwrap().id();
    let stub = alice
        .read(&space, |r| {
            let log = r.log().unwrap();
            let event = log.event(stubbed).unwrap();
            frasil_events::Stub {
                id: stubbed,
                author: *event.author(),
                seq: event.seq(),
                height: log.height(stubbed).unwrap(),
                kind: event.kind(),
                cuts: frasil_events::Cuts::of(event),
            }
        })
        .await
        .unwrap();
    assert!(!stub.cuts.is_empty());
    {
        let mut state = bob.lock().await;
        state.replicas.get_mut(&space).unwrap().add_stub(stub);
    }
    carry_but(&alice, &bob, space, &[stubbed]).await;
    settle(&bob, space).await;
    let (held_as_stub, on_stub_accepted, cites_the_stub) = bob
        .read(&space, |r| {
            let log = r.log().unwrap();
            (
                !log.contains(stubbed) && log.stub(stubbed).is_some(),
                r.accepted(&on_stub),
                r.event(on_stub).unwrap().parents().contains(&stubbed),
            )
        })
        .await
        .unwrap();
    assert!(held_as_stub);
    assert!(on_stub_accepted);
    assert!(cites_the_stub);
    // The check before a commit counts a stub parent by its cuts.
    let guarded = bob
        .read(&space, |r| {
            let avoided = r.checkpoint_facts().avoided();
            crate::checkpoints::reaches_avoided(r.log().unwrap(), &avoided, &[stubbed])
        })
        .await
        .unwrap();
    assert_eq!(guarded, Some(c));
    assert!(follows(&bob, space, on_stub, c).await);

    let mine = bob.new_document().unwrap();
    let before = chain_len(&bob, space).await;
    edit(&bob, space, &mine, "Bob").await;
    let units = units_after(&bob, space, before).await;
    assert!(!units.is_empty());
    for unit in &units {
        assert!(!follows(&bob, space, unit.id(), c).await);
        assert!(!unit.parents().contains(&stubbed), "the stub is cited");
        assert!(!unit.parents().contains(&on_stub));
    }
    carry(&bob, &alice, space).await;
    for unit in &units {
        assert_eq!(class(&alice, space, unit.id()).await, None);
        assert_eq!(class(&bob, space, unit.id()).await, None);
    }
}

/// An administrator that avoids a checkpoint holds another
/// administrator's skeleton vote after it. It grants `administer`: the
/// twin cites the skeleton events before the checkpoint, not the vote, so
/// that neither the twin nor the grant votes for the checkpoint, and the
/// grant is signed. It is valid while the checkpoint waits, and late, not
/// `MixedCut`, once it takes effect.
#[tokio::test]
async fn an_administrator_avoiding_a_checkpoint_grants_beside_a_skeleton_vote_after_it() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (carol, _) = device(3).await;
    let (dave, _) = device(4).await;
    let Scene { space, c, .. } = scene_with(&alice, &bob, false, &[(&carol, true)]).await;
    bob.peer_holds(space, PEER, &[]);
    // Carol reaches no peer: she votes for the checkpoint, and with her
    // pseudonym by an acknowledgement after it.
    carry(&alice, &carol, space).await;
    carol.acknowledge_checkpoint(space).await.unwrap();
    let carols = carol.pseudonym_ids(&space).await;
    carry(&alice, &bob, space).await;
    carry(&carol, &bob, space).await;
    let votes: Vec<EventId> = {
        let mut out = Vec::new();
        for bytes in carol.events(&space).await {
            let event = frasil_events::decode(&bytes).unwrap();
            if carols.contains(event.author())
                && event.kind() == kind::STORAGE
                && follows(&bob, space, event.id(), c).await
            {
                out.push(event.id());
            }
        }
        out
    };
    assert!(
        !votes.is_empty(),
        "Carol's pseudonym votes after the checkpoint"
    );
    let heads = bob
        .read(&space, crate::replica::Replica::skeleton_heads)
        .await
        .unwrap();
    for vote in &votes {
        assert!(!heads.contains(vote));
    }

    let r = bob
        .grant_administrator(
            space,
            dave.public_keys().clone(),
            10,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let twin = bob
        .read(&space, |r_| {
            r_.event(r).and_then(|e| {
                e.parents()
                    .iter()
                    .copied()
                    .find(|&p| r_.event(p).is_some_and(|x| x.kind() == kind::STORAGE))
            })
        })
        .await
        .unwrap()
        .expect("a twin among the grant's parents");
    for id in [r, twin] {
        assert!(!follows(&bob, space, id, c).await);
        for vote in &votes {
            let parents = bob
                .read(&space, |r_| r_.event(id).unwrap().parents().to_vec())
                .await
                .unwrap();
            assert!(!parents.contains(vote));
        }
    }

    // While the checkpoint waits, the grant is valid at every device.
    carry(&bob, &alice, space).await;
    carry(&bob, &carol, space).await;
    for engine in [&alice, &bob, &carol] {
        assert_eq!(in_effect(engine, space).await, None);
        assert_eq!(class(engine, space, r).await, None);
        assert_eq!(class(engine, space, twin).await, None);
    }

    // The peer holds the cut: Bob votes, and the checkpoint takes effect.
    acknowledged(&bob, space, c).await;
    bob.acknowledge_checkpoint(space).await.unwrap();
    for (from, to) in [
        (&bob, &alice),
        (&bob, &carol),
        (&alice, &carol),
        (&carol, &alice),
    ] {
        carry(from, to, space).await;
    }
    alice.maintain_checkpoints(space).await.unwrap();
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    for engine in [&alice, &bob, &carol] {
        assert_eq!(in_effect(engine, space).await, Some(c));
        assert_eq!(class(engine, space, r).await, Some("Late"));
        let status = engine.checkpoint_status(&space).await.unwrap();
        assert!(status.mixed.is_empty(), "{:?}", status.mixed);
    }
}

/// A checkpoint contested at Alice (roster.md, 3.15.7, "Contested
/// checkpoints"), with its author's unit after it: Alice cites, in the
/// place of that unit, the latest events before the checkpoint, so that
/// her unit keeps the checkpoint's past and does not follow it. Bob, who
/// follows the checkpoint, reads it.
#[tokio::test]
async fn a_head_after_a_contested_checkpoint_gives_way_to_the_events_before_it() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            100,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    bob.follow(space).await;
    carry(&alice, &bob, space).await;
    let _ = bob.enrol(&space).await.unwrap();
    alice
        .sign_roster(
            space,
            vec![Change::set_level(
                MemberRef::device(bob.device_id()),
                Level::Write,
            )],
        )
        .await
        .unwrap();
    let c = bob.propose_checkpoint(space).await.unwrap();
    let seq = seq_of(&bob, space, c).await;
    edit(&bob, space, &doc, "b").await;
    let bobs = units_after(&bob, space, seq).await;
    assert!(!bobs.is_empty());
    carry(&bob, &alice, space).await;
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert_eq!(
        status
            .withheld
            .iter()
            .map(|id| *id.as_bytes())
            .collect::<Vec<_>>(),
        vec![c.0]
    );

    let before = chain_len(&alice, space).await;
    edit(&alice, space, &doc, "c").await;
    let units = units_after(&alice, space, before).await;
    assert!(!units.is_empty());
    let past_of_c = bob
        .read(&space, |r| r.event(c).unwrap().parents().to_vec())
        .await
        .unwrap();
    for unit in &units {
        assert!(!follows(&alice, space, unit.id(), c).await);
        for bobs_unit in &bobs {
            assert!(!unit.parents().contains(&bobs_unit.id()));
        }
        for &id in &past_of_c {
            assert!(cited(&alice, space, unit, id).await, "{id:?} is not cited");
        }
    }
    carry(&alice, &bob, space).await;
    for unit in &units {
        assert_eq!(class(&bob, space, unit.id()).await, None);
        assert_eq!(class(&alice, space, unit.id()).await, None);
    }
}

/// A recovery member administers at the top rank, marked
/// `frasil.dormant`: the checkpoint waits for no vote of its, yet it is an
/// administrator (peers.md, "The administrator's duties"). Holding a
/// checkpoint whose cut its peer does not hold yet, it cites neither the
/// checkpoint nor anything after it, and its unit is valid while the
/// checkpoint waits. Once the peer holds the cut, it follows the
/// checkpoint.
#[tokio::test]
async fn a_dormant_administrator_cites_no_checkpoint_whose_cut_its_peer_does_not_hold() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (erin, _) = device(5).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            100,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice
        .grant_recovery_member(
            space,
            erin.public_keys().clone(),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    for other in [&bob, &erin] {
        other.follow(space).await;
        carry(&alice, other, space).await;
    }
    let c = alice.propose_checkpoint(space).await.unwrap();
    erin.peer_holds(space, PEER, &[]);
    carry(&alice, &erin, space).await;
    // Erin administers, and the checkpoint waits for Bob alone.
    let me = erin.device_id();
    let level = erin.read(&space, |r| r.level_of(&me)).await.unwrap();
    assert_eq!(level, Some(Level::Administer));
    let status = erin.checkpoint_status(&space).await.unwrap();
    let waiting: Vec<[u8; 32]> = status
        .pending
        .iter()
        .filter(|p| *p.id.as_bytes() == c.0)
        .flat_map(|p| p.waiting_for.iter().map(|w| *w.as_bytes()))
        .collect();
    assert_eq!(waiting, vec![*bob.device_id().as_bytes()]);

    let before = chain_len(&erin, space).await;
    edit(&erin, space, &doc, "e").await;
    let units = units_after(&erin, space, before).await;
    assert!(!units.is_empty());
    for unit in &units {
        assert!(!follows(&erin, space, unit.id(), c).await);
        assert!(!unit.parents().contains(&c));
    }
    // While the checkpoint waits, the edit is valid and read at both.
    carry(&erin, &alice, space).await;
    for unit in &units {
        assert_eq!(class(&alice, space, unit.id()).await, None);
        assert_eq!(class(&erin, space, unit.id()).await, None);
    }
    assert_eq!(text(&alice, space, &doc).await, "ae");

    // The peer holds the cut: Erin follows the checkpoint.
    acknowledged(&erin, space, c).await;
    let before = chain_len(&erin, space).await;
    edit(&erin, space, &doc, "f").await;
    let after = units_after(&erin, space, before).await;
    cite_nothing_concurrent(&erin, space, c, &after).await;
}

/// What [`lost`] made.
struct Lost {
    space: EventId,
    doc: Opening,
    /// Bob's checkpoint, contested at Alice: it loses.
    c: EventId,
}

/// Alice's space with Bob at `administer` and Carol at `administer`,
/// enrolled, each holding a document Alice wrote in. Alice demotes Bob to
/// `write`; Bob, not holding that, proposes `c`. Alice proposes another
/// checkpoint, concurrent with `c`; then she holds `c`, contested for her
/// (roster.md, 3.15.7, "Contested checkpoints"), and Carol's vote for hers,
/// cast without holding `c`. Hers takes effect at Alice, and `c` stays
/// withheld there with nothing pending.
async fn lost(alice: &Engine, bob: &Engine, carol: &Engine) -> Lost {
    let space = alice.create_space().await.unwrap();
    for (other, rank) in [(bob, 100), (carol, 50)] {
        alice
            .grant_administrator(
                space,
                other.public_keys().clone(),
                rank,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let doc = alice.new_document().unwrap();
    edit(alice, space, &doc, "a").await;
    for other in [bob, carol] {
        other.follow(space).await;
        carry(alice, other, space).await;
    }
    let _ = carol.enrol(&space).await.unwrap();
    carry(carol, alice, space).await;
    let _ = bob.enrol(&space).await.unwrap();
    alice
        .sign_roster(
            space,
            vec![Change::set_level(
                MemberRef::device(bob.device_id()),
                Level::Write,
            )],
        )
        .await
        .unwrap();
    let c = bob.propose_checkpoint(space).await.unwrap();
    let won = alice.propose_checkpoint(space).await.unwrap();
    carry(alice, carol, space).await;
    carol.maintain_checkpoints(space).await.unwrap();
    carry(bob, alice, space).await;
    carry(carol, alice, space).await;
    assert_eq!(in_effect(alice, space).await, Some(won));
    assert_eq!(in_effect(carol, space).await, Some(won));
    Lost { space, doc, c }
}

/// At Alice a contested checkpoint lost to one now in effect: she still
/// builds on no event of it, with nothing pending, so that her view is
/// extended by units alone. Carol's unit, appended so, is cited by the
/// next unit Alice writes.
#[tokio::test]
async fn units_appended_beside_a_checkpoint_that_lost_are_cited() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (carol, _) = device(3).await;
    let Lost { space, doc, c } = lost(&alice, &bob, &carol).await;
    let status = alice.checkpoint_status(&space).await.unwrap();
    assert!(status.pending.is_empty());
    assert_eq!(
        status
            .withheld
            .iter()
            .map(|id| *id.as_bytes())
            .collect::<Vec<_>>(),
        vec![c.0]
    );

    // Carol writes twice: Alice judges the first unit with the rest of her
    // view, and appends the second to what she judged.
    let mut newest = None;
    for part in ["x", "z"] {
        let before = chain_len(&carol, space).await;
        edit(&carol, space, &doc, part).await;
        let carols = units_after(&carol, space, before).await;
        let id = carols.last().unwrap().id();
        carry(&carol, &alice, space).await;
        assert!(alice.read(&space, |r| r.accepted(&id)).await.unwrap());
        newest = Some(id);
    }
    let newest = newest.unwrap();

    let before = chain_len(&alice, space).await;
    edit(&alice, space, &doc, "y").await;
    let units = units_after(&alice, space, before).await;
    assert!(!units.is_empty());
    for unit in &units {
        assert!(!follows(&alice, space, unit.id(), c).await);
        assert!(
            cited(&alice, space, unit, newest).await,
            "Carol's newest unit is not cited"
        );
    }
    carry(&alice, &carol, space).await;
    for unit in &units {
        assert_eq!(class(&alice, space, unit.id()).await, None);
        assert_eq!(class(&carol, space, unit.id()).await, None);
    }
    assert_eq!(text(&carol, space, &doc).await, "axzy");
}

/// Dave, at `write`, reaches a peer that holds nothing, and follows Bob's
/// checkpoint at once while it waits: he writes after it. Carol granted Bob
/// `administer` concurrently with Alice's checkpoint, which Carol votes
/// for: it takes effect instead, and Bob's grant and checkpoint are late.
/// Dave's units after Bob's checkpoint are late at every member, his upkeep
/// sends them again after the one in effect, and every member reads them.
#[tokio::test]
async fn a_writer_after_a_checkpoint_that_lost_writes_again_after_the_one_in_effect() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (carol, _) = device(3).await;
    let (dave, _) = device(4).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_administrator(
            space,
            carol.public_keys().clone(),
            50,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice
        .grant_device(
            space,
            dave.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    for other in [&carol, &dave] {
        other.follow(space).await;
        carry(&alice, other, space).await;
    }
    let _ = carol.enrol(&space).await.unwrap();
    carry(&carol, &alice, space).await;
    carol
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            10,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.follow(space).await;
    carry(&carol, &bob, space).await;
    let c = bob.propose_checkpoint(space).await.unwrap();
    dave.peer_holds(space, PEER, &[]);
    carry(&bob, &dave, space).await;
    let before = chain_len(&dave, space).await;
    edit(&dave, space, &doc, "b").await;
    let daves = units_after(&dave, space, before).await;
    assert!(!daves.is_empty());
    for unit in &daves {
        assert!(follows(&dave, space, unit.id(), c).await);
    }

    let won = alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &carol, space).await;
    carol.maintain_checkpoints(space).await.unwrap();
    let all = [&alice, &bob, &carol, &dave];
    for from in all {
        for to in all {
            if !std::ptr::eq(from, to) {
                carry(from, to, space).await;
            }
        }
    }
    // Bob's grant is late: he is no member after the checkpoint in effect.
    let members = [&alice, &carol, &dave];
    for engine in members {
        assert_eq!(in_effect(engine, space).await, Some(won));
        for unit in &daves {
            assert_eq!(class(engine, space, unit.id()).await, Some("Late"));
        }
    }

    let last = daves.last().unwrap().seq();
    let work = dave.maintain_checkpoints(space).await.unwrap();
    assert!(!work.resubmitted.is_empty());
    let again = units_after(&dave, space, last).await;
    assert!(!again.is_empty());
    cite_nothing_concurrent(&dave, space, won, &again).await;
    for to in [&alice, &carol] {
        carry(&dave, to, space).await;
    }
    for engine in members {
        for unit in &again {
            assert_eq!(class(engine, space, unit.id()).await, None);
        }
        assert_eq!(text(engine, space, &doc).await, "ab");
    }
}

/// Carol, at `write`, writes before she holds Alice's checkpoint, then
/// after it, her `prev` the first unit. Bob avoids the checkpoint, and
/// holds Carol's first unit as a stub, as a replica that collected it does.
/// The walk down from her second unit meets the stub, which reaches no
/// avoided checkpoint: it is still no event Bob cites. His unit cites the
/// space events units.md asks for and the checkpoint's past, and does not
/// follow the checkpoint.
#[tokio::test]
async fn a_stub_concurrent_with_an_avoided_checkpoint_is_not_cited() {
    let (alice, _) = device(1).await;
    let (bob, _) = device(2).await;
    let (carol, _) = device(3).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            100,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let grant = alice
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    for other in [&bob, &carol] {
        other.follow(space).await;
        carry(&alice, other, space).await;
    }
    let before = chain_len(&carol, space).await;
    edit(&carol, space, &doc, "x").await;
    let stubbed = units_after(&carol, space, before)
        .await
        .last()
        .unwrap()
        .id();
    let c = alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &carol, space).await;
    let before = chain_len(&carol, space).await;
    edit(&carol, space, &doc, "y").await;
    let on_stub = units_after(&carol, space, before)
        .await
        .last()
        .unwrap()
        .id();
    let stub = carol
        .read(&space, |r| {
            let log = r.log().unwrap();
            assert!(r.event(on_stub).unwrap().parents().contains(&stubbed));
            let event = log.event(stubbed).unwrap();
            frasil_events::Stub {
                id: stubbed,
                author: *event.author(),
                seq: event.seq(),
                height: log.height(stubbed).unwrap(),
                kind: event.kind(),
                cuts: frasil_events::Cuts::of(event),
            }
        })
        .await
        .unwrap();
    bob.peer_holds(space, PEER, &[]);
    {
        let mut state = bob.lock().await;
        state.replicas.get_mut(&space).unwrap().add_stub(stub);
    }
    carry_but(&carol, &bob, space, &[stubbed]).await;
    settle(&bob, space).await;
    let (held_as_stub, on_stub_accepted, avoided, reaches) = bob
        .read(&space, |r| {
            let log = r.log().unwrap();
            let avoided = r.checkpoint_facts().avoided();
            let reaches = crate::checkpoints::reaches_avoided(log, &avoided, &[stubbed]);
            (
                !log.contains(stubbed) && log.stub(stubbed).is_some(),
                r.accepted(&on_stub),
                avoided,
                reaches,
            )
        })
        .await
        .unwrap();
    assert!(held_as_stub);
    assert!(on_stub_accepted);
    assert!(avoided.contains(&c));
    assert_eq!(reaches, None);
    assert!(follows(&bob, space, on_stub, c).await);

    let mine = bob.new_document().unwrap();
    let before = chain_len(&bob, space).await;
    edit(&bob, space, &mine, "Bob").await;
    let units = units_after(&bob, space, before).await;
    assert!(!units.is_empty());
    let required = maximal_space_events(&bob, space).await;
    assert!(required.contains(&grant), "{required:?}");
    let past_of_c = alice
        .read(&space, |r| r.event(c).unwrap().parents().to_vec())
        .await
        .unwrap();
    for unit in &units {
        assert!(!follows(&bob, space, unit.id(), c).await);
        assert!(!unit.parents().contains(&stubbed), "the stub is cited");
        for id in &required {
            assert!(unit.parents().contains(id), "{id:?} is not cited");
        }
        for &id in &past_of_c {
            assert!(cited(&bob, space, unit, id).await, "{id:?} is not cited");
        }
    }
    carry(&carol, &alice, space).await;
    carry(&bob, &alice, space).await;
    for unit in &units {
        assert_eq!(class(&alice, space, unit.id()).await, None);
        assert_eq!(class(&bob, space, unit.id()).await, None);
    }
}
