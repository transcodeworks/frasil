//! units.md, 3.14 "Sync", step 5: toward a member, a side whose replica
//! holds every head the member last sent, placed or as a stub of a base in
//! use, acknowledges them as soon as it does, though nothing arrives for it
//! to store, and once per set of heads on a session. A head held some other
//! way calls for no `Ack` until it is placed. No `Ack` goes before both
//! sides have sent `Admit`, while the space is under a welcome's check, or
//! while the replica's base is not in use (units.md, 3.13 "Heads,
//! acknowledgements and durability"); one held back goes once it may.

use super::*;
use crate::sync::{Action, SyncSession};
use frasil_crypto::schemes::{Scheme, Signer};
use frasil_units::decisions::{BaseUse, HeldAs};
use frasil_units::messages::{Message, SyncMessage};

fn signer(n: u8) -> Signer {
    Signer::from_seeds(&[n; 32], &[n.wrapping_add(50); 32], None)
}

fn signed(
    signer: &Signer,
    kind: u8,
    log: Option<EventId>,
    seq: u64,
    prev: Option<EventId>,
    body: &[u8],
) -> Event {
    let envelope = frasil_events::Envelope {
        kind,
        log,
        ed: *signer.identity_key(),
        kc: *signer.kc(),
        seq,
        prev,
        parents: prev.into_iter().collect(),
        cuts: Vec::new(),
        body: body.to_vec(),
        scheme: if kind == kind::UNIT {
            Scheme::Ed25519
        } else {
            Scheme::Hybrid
        },
    };
    frasil_events::decode(&envelope.sign(signer)).unwrap()
}

/// A genesis and two units after it, each on the one before.
fn chain() -> (Event, Event, Event) {
    let founder = signer(1);
    let genesis = signed(&founder, kind::SPACE, None, 1, None, b"genesis");
    let first = signed(
        &founder,
        kind::UNIT,
        Some(genesis.id()),
        2,
        Some(genesis.id()),
        b"first",
    );
    let second = signed(
        &founder,
        kind::UNIT,
        Some(genesis.id()),
        3,
        Some(first.id()),
        b"second",
    );
    (genesis, first, second)
}

fn heads(space: EventId, heads: Vec<EventId>) -> SyncMessage {
    SyncMessage {
        space,
        message: Message::Heads {
            heads,
            vector: None,
            streams: Vec::new(),
        },
    }
}

/// The heads of every `Ack` among `actions`.
fn acks(actions: &[Action]) -> Vec<Vec<EventId>> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Send(SyncMessage {
                message: Message::Ack { heads },
                ..
            }) => Some(heads.clone()),
            _ => None,
        })
        .collect()
}

/// A stub of `event`, a unit at `height`.
fn stub_of(event: &Event, height: u64) -> UnitStub {
    UnitStub {
        id: event.id(),
        author: *event.author(),
        seq: event.seq(),
        height,
        kind: kind::UNIT,
        stream: Some([7; 16]),
        cuts: frasil_events::Cuts::NONE,
    }
}

#[test]
fn a_member_s_heads_this_side_placed_are_acknowledged_at_once_and_once() {
    let (genesis, first, second) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, first.clone(), second.clone()]);
    let mut session = SyncSession::new(space);

    let actions = session.receive(&replica, heads(space, vec![second.id()]));
    assert_eq!(acks(&actions), vec![vec![second.id()]]);

    // The member sends `Heads` again, as it does when it starts the sync
    // over on the attach after its notices lagged: nothing more.
    let again = session.receive(&replica, heads(space, vec![second.id()]));
    assert!(acks(&again).is_empty(), "{again:?}");
    // Nor for a head in the past of what was acknowledged.
    let older = session.receive(&replica, heads(space, vec![first.id()]));
    assert!(acks(&older).is_empty(), "{older:?}");
}

#[test]
fn heads_covered_by_an_ack_of_what_arrived_are_not_acknowledged_again() {
    let (genesis, first, second) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, first.clone(), second.clone()]);
    let mut session = SyncSession::new(space);
    assert_eq!(acks(&session.stored(&replica)), vec![vec![second.id()]]);
    let restated = session.receive(&replica, heads(space, vec![first.id()]));
    assert!(acks(&restated).is_empty(), "{restated:?}");
}

#[test]
fn no_ack_is_sent_to_a_peer() {
    let (genesis, first, _) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, first.clone()]);
    let mut session = SyncSession::new(space);
    session.set_acknowledges(false);
    let actions = session.receive(&replica, heads(space, vec![first.id()]));
    assert!(acks(&actions).is_empty(), "{actions:?}");
    assert!(acks(&session.stored(&replica)).is_empty());
    assert!(!session.acknowledgement_due());
    assert!(session.acknowledge_due(&replica).is_empty());
}

#[test]
fn a_head_held_pending_on_a_parent_is_not_acknowledged() {
    let (genesis, _, second) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, second.clone()]);
    assert_eq!(replica.held_as(second.id()), HeldAs::Pending);
    let mut session = SyncSession::new(space);
    let actions = session.receive(&replica, heads(space, vec![second.id()]));
    assert!(acks(&actions).is_empty(), "{actions:?}");
}

#[test]
fn a_head_waiting_for_the_genesis_is_not_acknowledged() {
    let (genesis, first, _) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![first.clone()]);
    assert_eq!(replica.held_as(first.id()), HeldAs::AwaitingGenesis);
    let mut session = SyncSession::new(space);
    let actions = session.receive(&replica, heads(space, vec![first.id()]));
    assert!(acks(&actions).is_empty(), "{actions:?}");
}

#[test]
fn a_head_waiting_for_the_system_stream_is_not_acknowledged() {
    let (genesis, first, second) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, first.clone()]);
    replica.undecided.push(second.clone());
    assert_eq!(replica.held_as(second.id()), HeldAs::AwaitingSystemStream);
    let mut session = SyncSession::new(space);
    let actions = session.receive(&replica, heads(space, vec![first.id(), second.id()]));
    assert!(acks(&actions).is_empty(), "{actions:?}");
}

#[test]
fn a_witnessed_head_is_not_acknowledged() {
    let (genesis, first, second) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, first.clone()]);
    replica
        .log
        .as_mut()
        .unwrap()
        .witness(second.clone())
        .unwrap();
    assert_eq!(replica.held_as(second.id()), HeldAs::Witnessed);
    let mut session = SyncSession::new(space);
    let actions = session.receive(&replica, heads(space, vec![second.id()]));
    assert!(acks(&actions).is_empty(), "{actions:?}");
}

#[test]
fn a_session_on_a_new_connection_acknowledges_again() {
    let (genesis, first, _) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, first.clone()]);
    let mut session = SyncSession::new(space);
    let actions = session.receive(&replica, heads(space, vec![first.id()]));
    assert_eq!(acks(&actions), vec![vec![first.id()]]);
    let mut next = SyncSession::new(space);
    let actions = next.receive(&replica, heads(space, vec![first.id()]));
    assert_eq!(acks(&actions), vec![vec![first.id()]]);
}

#[test]
fn no_ack_goes_for_no_heads() {
    let (genesis, _, _) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis]);
    let mut session = SyncSession::new(space);
    let actions = session.receive(&replica, heads(space, Vec::new()));
    assert!(acks(&actions).is_empty(), "{actions:?}");
}

/// Several heads, one of them still pending on a parent: no `Ack`, until
/// the device places it, from any route, and looks again.
#[test]
fn heads_one_of_which_is_not_placed_are_acknowledged_once_it_is() {
    let (genesis, first, second) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis.clone(), second.clone()]);
    let mut session = SyncSession::new(space);
    let actions = session.receive(&replica, heads(space, vec![genesis.id(), second.id()]));
    assert!(acks(&actions).is_empty(), "{actions:?}");
    assert!(session.acknowledgement_due());
    assert!(acks(&session.acknowledge_due(&replica)).is_empty());

    // Another route delivers the parent: the next look acknowledges both.
    replica.place(vec![first]);
    assert_eq!(replica.held_as(second.id()), HeldAs::Placed);
    let actions = session.acknowledge_due(&replica);
    assert_eq!(acks(&actions), vec![vec![genesis.id(), second.id()]]);
    assert!(!session.acknowledgement_due());
    assert!(session.acknowledge_due(&replica).is_empty());
}

/// A head placed against a stub of a unit the replica has yet to judge
/// (units.md, 3.9 "Placing against stubs"): no `Ack` until it judges it.
#[test]
fn a_head_placed_against_a_stub_not_yet_judged_is_acknowledged_once_judged() {
    let (genesis, first, second) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, second.clone()]);
    let placed = replica
        .log
        .as_mut()
        .unwrap()
        .add_provisional_stubs(second.id(), &[stub_of(&first, 1).event_stub()])
        .expect("placed against the stub");
    assert!(placed.contains(&second.id()), "{placed:?}");
    assert_eq!(replica.held_as(second.id()), HeldAs::Placed);
    let mut session = SyncSession::new(space);
    let actions = session.receive(&replica, heads(space, vec![second.id()]));
    assert!(acks(&actions).is_empty(), "{actions:?}");

    replica
        .log
        .as_mut()
        .unwrap()
        .accept_provisional(second.id());
    let actions = session.acknowledge_due(&replica);
    assert_eq!(acks(&actions), vec![vec![second.id()]]);
}

/// A replica admitted from now on holds what precedes its base as stubs:
/// a head that is a stub of its base is acknowledged once the base is in
/// use, and not before; nor is a placed head (units.md, 3.13, an
/// acknowledgement from a base).
#[test]
fn heads_at_the_base_are_acknowledged_once_the_base_is_in_use() {
    let (genesis, first, second) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.set_base(vec![first.id()], vec![stub_of(&first, 1)]);
    replica.place(vec![genesis.clone()]);
    assert_eq!(replica.held_as(first.id()), HeldAs::BaseStub);
    assert!(replica.holds(first.id()));
    // Its sender is not yet shown to reach the space.
    replica.set_snapshot_sender(Some(*genesis.author()));
    assert_eq!(replica.base_use(), BaseUse::NotInUse);

    let mut session = SyncSession::new(space);
    let actions = session.receive(&replica, heads(space, vec![first.id()]));
    assert!(acks(&actions).is_empty(), "{actions:?}");
    // Nor an `Ack` of what it stores.
    replica.place(vec![second.clone()]);
    assert!(acks(&session.stored(&replica)).is_empty());

    // In use: the `Ack` held back of what it stored, then of the base.
    replica.set_snapshot_sender(None);
    assert_eq!(replica.base_use(), BaseUse::InUse);
    let actions = session.acknowledge_due(&replica);
    assert!(replica.heads().contains(&second.id()));
    assert_eq!(
        acks(&actions),
        vec![replica.heads(), vec![first.id()]],
        "{actions:?}"
    );
    // Restated: nothing more.
    let again = session.receive(&replica, heads(space, vec![first.id()]));
    assert!(acks(&again).is_empty(), "{again:?}");
}

/// A stream entry of the snapshot whose object is not loaded yet does
/// not hold an `Ack` back: the base is in use once its snapshot is
/// confirmed (units.md, 3.13, an acknowledgement from a base).
#[test]
fn a_stream_entry_not_loaded_does_not_hold_an_ack_back() {
    let (genesis, first, _) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.set_base(vec![first.id()], vec![stub_of(&first, 1)]);
    replica.place(vec![genesis]);
    replica.keep_stream_entries(vec![StreamEntry {
        stream: [7; 16],
        opening: frasil_units::stream::Opening::with_salt("loro", [1; 16]),
        object: [9; 64],
        key: Vec::new(),
        covers: Vec::new(),
        excluded: Vec::new(),
        supersedes: Vec::new(),
    }]);
    assert_eq!(replica.pending_stream_objects().count(), 1);
    assert_eq!(replica.base_use(), BaseUse::InUse);
    let mut session = SyncSession::new(space);
    let actions = session.receive(&replica, heads(space, vec![first.id()]));
    assert_eq!(acks(&actions), vec![vec![first.id()]], "{actions:?}");
}

/// A member connection's session, made as the attach is proved, takes
/// what came before the roster check with no `Ack` going: `Heads` of
/// heads it holds, and `Events` it stores. Both go once both sides have
/// sent `Admit` (transport.md, 3.9).
#[cfg(feature = "iroh")]
#[test]
fn a_member_session_sends_no_ack_before_both_sides_admitted_each_other() {
    let (genesis, first, second) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, first.clone()]);
    let mut session = crate::member::member_sync(space);

    let actions = session.receive(&replica, heads(space, vec![first.id()]));
    assert!(acks(&actions).is_empty(), "{actions:?}");
    let actions = session.receive(
        &replica,
        SyncMessage {
            space,
            message: Message::Events {
                events: vec![second.signed()],
            },
        },
    );
    assert!(acks(&actions).is_empty(), "{actions:?}");
    replica.place(vec![second.clone()]);
    assert!(acks(&session.stored(&replica)).is_empty());
    assert!(session.acknowledgement_waits());

    session.set_admitted_each_other(true);
    let actions = session.acknowledge_due(&replica);
    assert_eq!(acks(&actions), vec![vec![second.id()]], "{actions:?}");
    assert!(!session.acknowledgement_due());
}

/// An `Ack` of what it stored, held back and then sent as more is
/// stored, is not sent a second time (units.md, 3.14 "Sync", step 5).
#[test]
fn an_ack_held_back_goes_once() {
    let (genesis, first, second) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, first.clone()]);
    let mut session = SyncSession::new(space);
    session.set_admitted_each_other(false);
    assert!(acks(&session.stored(&replica)).is_empty());
    assert!(session.acknowledgement_due());

    session.set_admitted_each_other(true);
    replica.place(vec![second.clone()]);
    assert_eq!(acks(&session.stored(&replica)), vec![vec![second.id()]]);
    assert!(!session.acknowledgement_due());
    assert!(acks(&session.acknowledge_due(&replica)).is_empty());
}

/// A connection's tick looks again for heads that wait on a gate or a
/// stub's judgement, which no placement shows; heads held pending wait
/// for the placement notices.
#[test]
fn the_tick_looks_again_only_for_what_no_placement_shows() {
    let (genesis, first, second) = chain();
    let space = genesis.id();

    // Pending on a parent: the notice of its placement looks again.
    let mut replica = Replica::new(space);
    replica.place(vec![genesis.clone(), second.clone()]);
    let mut session = SyncSession::new(space);
    assert!(acks(&session.receive(&replica, heads(space, vec![second.id()]))).is_empty());
    assert!(session.acknowledgement_due());
    assert!(!session.acknowledgement_waits());

    // Not both admitted: the tick looks again.
    let mut replica = Replica::new(space);
    replica.place(vec![genesis.clone(), first.clone()]);
    let mut session = SyncSession::new(space);
    session.set_admitted_each_other(false);
    assert!(acks(&session.receive(&replica, heads(space, vec![first.id()]))).is_empty());
    assert!(session.acknowledgement_waits());

    // Placed against a stub not yet judged: the tick looks again, and
    // the `Ack` goes once it is judged.
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, second.clone()]);
    replica
        .log
        .as_mut()
        .unwrap()
        .add_provisional_stubs(second.id(), &[stub_of(&first, 1).event_stub()])
        .expect("placed against the stub");
    let mut session = SyncSession::new(space);
    assert!(acks(&session.receive(&replica, heads(space, vec![second.id()]))).is_empty());
    assert!(session.acknowledgement_waits());
    assert!(acks(&session.acknowledge_due(&replica)).is_empty());
    replica
        .log
        .as_mut()
        .unwrap()
        .accept_provisional(second.id());
    assert_eq!(
        acks(&session.acknowledge_due(&replica)),
        vec![vec![second.id()]]
    );
    assert!(!session.acknowledgement_waits());
}

/// A member's `Ack` of heads in the past of those kept for it, as on a
/// new connection, leaves the newer ones kept; a peer's replaces them
/// (units.md, 3.13 "Heads, acknowledgements and durability").
#[test]
fn a_member_s_older_ack_leaves_its_newer_heads_kept() {
    use crate::outbox::{Acknowledger, Outbox};
    let (genesis, first, second) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, first.clone(), second.clone()]);
    let log = replica.log().unwrap();
    for (by, kept) in [
        (Acknowledger::Member([9; 32]), second.id()),
        (Acknowledger::Peer([9; 32]), first.id()),
    ] {
        let mut outbox = Outbox::default();
        outbox.acknowledge(log, by, &[second.id()], true);
        outbox.acknowledge(log, by, &[first.id()], true);
        assert_eq!(outbox.acknowledged(&by), Some(&[kept][..]), "{by:?}");
    }
}

/// Before both sides have sent `Admit` for the attach, no `Ack` goes, of
/// what this side holds or of what it stores; both go once they have
/// (transport.md, 3.9).
#[test]
fn no_ack_goes_before_both_sides_admitted_each_other() {
    let (genesis, first, second) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, first.clone()]);
    let mut session = SyncSession::new(space);
    session.set_admitted_each_other(false);
    let actions = session.receive(&replica, heads(space, vec![first.id()]));
    assert!(acks(&actions).is_empty(), "{actions:?}");
    replica.place(vec![second.clone()]);
    assert!(acks(&session.stored(&replica)).is_empty());
    assert!(acks(&session.acknowledge_due(&replica)).is_empty());

    session.set_admitted_each_other(true);
    let actions = session.acknowledge_due(&replica);
    // The `Ack` of what it stored covers the member's heads.
    assert_eq!(acks(&actions), vec![vec![second.id()]], "{actions:?}");
    assert!(!session.acknowledgement_due());
}

/// While the device follows the space only to check a welcome, no `Ack`
/// goes; it does once the check kept the space.
#[test]
fn no_ack_goes_under_a_welcome_s_check() {
    let (genesis, first, _) = chain();
    let space = genesis.id();
    let mut replica = Replica::new(space);
    replica.place(vec![genesis, first.clone()]);
    let mut session = SyncSession::new(space);
    session.set_under_check(true);
    let actions = session.receive(&replica, heads(space, vec![first.id()]));
    assert!(acks(&actions).is_empty(), "{actions:?}");
    assert!(acks(&session.stored(&replica)).is_empty());
    session.set_under_check(false);
    assert_eq!(
        acks(&session.acknowledge_due(&replica)),
        vec![vec![first.id()]]
    );
}

/// A store that counts its commits.
#[derive(Default)]
struct Counting {
    inner: frasil_store::MemoryStore,
    commits: std::sync::atomic::AtomicUsize,
}

impl frasil_store::Store for Counting {
    fn get<'a>(
        &'a self,
        address: &'a [u8],
    ) -> frasil_store::BoxFuture<'a, Result<Option<Vec<u8>>, frasil_store::StoreError>> {
        self.inner.get(address)
    }

    fn scan<'a>(
        &'a self,
        prefix: &'a [u8],
    ) -> frasil_store::BoxFuture<'a, Result<Vec<(Vec<u8>, Vec<u8>)>, frasil_store::StoreError>>
    {
        self.inner.scan(prefix)
    }

    fn commit<'a>(
        &'a self,
        commit: &'a frasil_store::Commit,
    ) -> frasil_store::BoxFuture<'a, Result<bool, frasil_store::StoreError>> {
        self.commits
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.commit(commit)
    }
}

/// An `Ack` that repeats what the device keeps of its sender, and makes
/// nothing durable, writes nothing (units.md, 3.13 "Heads,
/// acknowledgements and durability").
#[tokio::test]
async fn a_repeated_ack_commits_nothing() {
    use crate::outbox::Acknowledger;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    let store = Arc::new(Counting::default());
    let platform = crate::advanced::Platform::new(
        Arc::clone(&store) as Arc<dyn frasil_store::Store>,
        Arc::new(frasil_store::MemorySlot::new()) as Arc<dyn frasil_store::DeviceBoundSlot>,
    );
    let (alice, _) = crate::advanced::Engine::create(
        platform,
        &[3; 32],
        crate::advanced::AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    let space = alice.create_space().await.unwrap();
    assert!(!alice.outbox(&space).await.is_empty());
    let heads = alice.read(&space, Replica::heads).await.unwrap();
    let member = Acknowledger::Member([9; 32]);

    alice.acknowledge(space, member, &heads).await.unwrap();
    assert!(
        alice.outbox(&space).await.is_empty(),
        "durable by the member"
    );
    let written = store.commits.load(Ordering::SeqCst);
    for _ in 0..3 {
        alice.acknowledge(space, member, &heads).await.unwrap();
    }
    assert_eq!(store.commits.load(Ordering::SeqCst), written);
}

/// A member's head that the device holds pending when its `Heads` arrive,
/// and places later from another route, such as a connection still
/// delivering it: the session acknowledges it once the device looks again
/// after placing it, as a member connection does on each placement.
#[cfg(feature = "adapter-loro")]
#[tokio::test]
async fn a_head_placed_after_its_heads_arrived_is_acknowledged_then() {
    use crate::advanced::{AdapterRegistry, Engine, Platform};
    use crate::outbox::Acknowledger;
    let engine = |key: u8| async move {
        Engine::create(
            Platform::memory(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap()
        .0
    };
    let (alice, bob) = (engine(4).await, engine(5).await);
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            frasil_space::Level::Write,
            frasil_space::HistoryMode::WithHistory,
            frasil_space::Via::Code,
        )
        .await
        .unwrap();
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let doc = alice.new_document().unwrap();
    let mut held: BTreeSet<Vec<u8>> = alice.events(&space).await.into_iter().collect();
    let write = |text: &'static str| {
        let (alice, doc) = (&alice, &doc);
        async move {
            alice
                .edit_document(space, doc, |d| {
                    d.get_text("body").insert(0, text).unwrap();
                })
                .await
                .unwrap();
        }
    };
    write("first").await;
    let first: Vec<Vec<u8>> = alice
        .events(&space)
        .await
        .into_iter()
        .filter(|event| held.insert(event.clone()))
        .collect();
    write("second ").await;
    let second: Vec<Vec<u8>> = alice
        .events(&space)
        .await
        .into_iter()
        .filter(|event| held.insert(event.clone()))
        .collect();
    let theirs = alice.read(&space, Replica::heads).await.unwrap();

    // Bob holds Alice's newest write pending on the first when her heads
    // arrive.
    bob.ingest(space, second).await.unwrap();
    for id in &theirs {
        let held = bob.read(&space, |r| r.held_as(*id)).await.unwrap();
        assert_eq!(held, HeldAs::Pending);
    }
    let mut session = SyncSession::new(space);
    let by = Acknowledger::Member(alice.device_id().0);
    let sent = bob
        .sync_receive(&mut session, by, heads(space, theirs.clone()))
        .await
        .unwrap();
    let sent: Vec<Action> = sent.into_iter().map(Action::Send).collect();
    assert!(acks(&sent).is_empty(), "{sent:?}");
    assert!(session.acknowledgement_due());

    // Another route delivers the first: the next look acknowledges.
    bob.ingest(space, first).await.unwrap();
    let sent = bob.sync_acknowledge(&mut session).await.unwrap();
    let sent: Vec<Action> = sent.into_iter().map(Action::Send).collect();
    assert_eq!(acks(&sent), vec![theirs]);
}

/// A member admitted from now on, whose document's state object it has
/// not fetched, reopened: neither the snapshot's provisional state nor its
/// sender's check is kept at rest, so its base counts in use, and it
/// acknowledges a member's heads it holds (units.md, 3.13, an
/// acknowledgement from a base).
#[cfg(feature = "adapter-loro")]
#[tokio::test]
async fn a_member_admitted_from_now_on_acknowledges_after_a_restart() {
    use crate::advanced::{AdapterRegistry, Engine, Platform};
    use crate::outbox::Acknowledger;
    let platform = Platform::memory();
    let registry = AdapterRegistry::with_builtins();
    let (alice, _) = Engine::create(Platform::memory(), &[6; 32], registry.clone())
        .await
        .unwrap();
    let (bob, sealed) = Engine::create(platform.clone(), &[8; 32], registry.clone())
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    alice
        .edit_document(space, &doc, |d| {
            d.get_text("body").insert(0, "before the break").unwrap();
        })
        .await
        .unwrap();
    let admitting = alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            frasil_space::Level::Write,
            frasil_space::HistoryMode::FromNowOn,
            frasil_space::Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    // The document's state object does not come with the snapshot.
    bob.adopt_snapshot(space, &snapshot.signed, Vec::new())
        .await
        .unwrap();
    let frame: Vec<Vec<u8>> = alice
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| e.kind() != kind::UNIT))
        .collect();
    bob.ingest(space, frame).await.unwrap();
    drop(bob);

    let bob = Engine::open(platform, &sealed, &[8; 32], registry)
        .await
        .unwrap();
    let (base, fetching) = bob
        .read(&space, |r| {
            (r.base_use(), r.pending_stream_objects().count())
        })
        .await
        .unwrap();
    assert_eq!(base, BaseUse::InUse);
    assert_eq!(fetching, 1, "the document's state object is not held");
    let theirs = alice.read(&space, Replica::heads).await.unwrap();
    let mut session = SyncSession::new(space);
    let sent = bob
        .sync_receive(
            &mut session,
            Acknowledger::Member(alice.device_id().0),
            heads(space, theirs.clone()),
        )
        .await
        .unwrap();
    let sent: Vec<Action> = sent.into_iter().map(Action::Send).collect();
    assert_eq!(acks(&sent), vec![theirs]);
}
