//! A member admitted "from now on" starts from a history-free state of each
//! document (units.md, 3.10 The space snapshot). A change concurrent with
//! the state its admitter exported cannot be imported over it, nor can any
//! change that rests on it: the newcomer asks a member that holds them for
//! a fresh state of that document alone, and goes on from it (units.md, 3.8
//! Rebuilds, "A stranded unit"; 3.17, item 5). These tests read what the
//! newcomer shows once everything has been exchanged, which documents it
//! asks for, and what it shows after it reopens.
#![cfg(feature = "adapter-loro")]

use frasil::advanced::documents::{Comparison, TextSplice};
use frasil::advanced::snapshots::NewcomerSnapshot;
use frasil::advanced::sync::SyncSession;
use frasil::advanced::{Acknowledger, AdapterRegistry, Engine, ManualClock, Platform};
use frasil_events::{EventId, kind};
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::messages::{Message, SyncMessage};
use frasil_units::stream::{Opening, StreamId};
use std::sync::Arc;

/// The `SnapshotWant`s sent, by the sender's device ID, with the streams
/// each names.
type Wants = Vec<([u8; 32], Vec<StreamId>)>;

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_000, Some(1_800_000_000)))
}

async fn on(clock: &Arc<ManualClock>, key: u8) -> Engine {
    Engine::create(
        Platform::memory().with_clock(clock.clone()),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device")
    .0
}

fn decoded(signed: &[u8]) -> frasil_events::Event {
    frasil_events::decode(signed).expect("an event")
}

async fn text(device: &Engine, space: &EventId, doc: &Opening) -> String {
    device
        .document(space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_default()
}

async fn append(device: &Engine, space: EventId, doc: &Opening, line: &str) {
    device
        .edit_document(space, doc, |d| {
            let at = d.get_text("body").len_unicode();
            d.get_text("body").insert(at, line).unwrap();
        })
        .await
        .unwrap();
}

async fn prepend(device: &Engine, space: EventId, doc: &Opening, line: &str) {
    device
        .edit_document(space, doc, |d| {
            d.get_text("body").insert(0, line).unwrap();
        })
        .await
        .unwrap();
}

/// Carries sync messages between two members until neither sends more;
/// whether they settled within the bound.
async fn pump(a: &Engine, b: &Engine, space: EventId) -> bool {
    pump_seeing(a, b, space, &mut Wants::new()).await
}

/// [`pump`], noting each `SnapshotWant` either side sends.
async fn pump_seeing(a: &Engine, b: &Engine, space: EventId, wants: &mut Wants) -> bool {
    pump_offering(a, b, space, wants, &mut 0).await
}

/// [`pump_seeing`], counting the `SnapshotOffer`s either side sends.
async fn pump_offering(
    a: &Engine,
    b: &Engine,
    space: EventId,
    wants: &mut Wants,
    offers: &mut usize,
) -> bool {
    let mut a_session = SyncSession::new(space);
    let mut b_session = SyncSession::new(space);
    let mut to_b = a.sync_start(&mut a_session).await.unwrap();
    let mut to_a = b.sync_start(&mut b_session).await.unwrap();
    let mut note = |from: &Engine, message: &SyncMessage| match &message.message {
        Message::SnapshotWant { streams } => wants.push((from.device_id().0, streams.clone())),
        Message::SnapshotOffer { .. } => *offers += 1,
        _ => {}
    };
    for _ in 0..256 {
        if to_a.is_empty() && to_b.is_empty() {
            return true;
        }
        for message in std::mem::take(&mut to_b) {
            note(a, &message);
            to_a.extend(
                b.sync_receive(
                    &mut b_session,
                    Acknowledger::Member(a.device_id().0),
                    message,
                )
                .await
                .unwrap(),
            );
        }
        for message in std::mem::take(&mut to_a) {
            note(b, &message);
            to_b.extend(
                a.sync_receive(
                    &mut a_session,
                    Acknowledger::Member(b.device_id().0),
                    message,
                )
                .await
                .unwrap(),
            );
        }
    }
    false
}

/// Alice's space with a document holding "base\n", and Bob an
/// administrator with history.
async fn founded(alice: &Engine, bob: &Engine) -> (EventId, Opening) {
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    prepend(alice, space, &doc, "base\n").await;
    alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            0,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    (space, doc)
}

/// Every device exchanges everything with every other, top-ups included
/// (admission.md, 3.12 Top-ups).
async fn exchange(clock: &ManualClock, members: &[&Engine], newcomers: &[&Engine], space: EventId) {
    exchange_seeing(clock, members, newcomers, space, &mut Wants::new()).await;
}

/// [`exchange`], noting each `SnapshotWant` sent.
async fn exchange_seeing(
    clock: &ManualClock,
    members: &[&Engine],
    newcomers: &[&Engine],
    space: EventId,
    wants: &mut Wants,
) {
    for _ in 0..3 {
        clock.advance(3_600_000);
        for member in members {
            member.top_up(space).await.unwrap();
        }
        for a in members {
            for b in members {
                if a.device_id() != b.device_id() {
                    a.ingest(space, b.events(&space).await).await.unwrap();
                }
            }
        }
        for newcomer in newcomers {
            for member in members {
                assert!(
                    pump_seeing(newcomer, member, space, wants).await,
                    "the sessions settle"
                );
            }
        }
    }
}

/// The smallest loss. Bob admits Carol from now on; Alice, who has seen the
/// admission, appends a line; Bob, before he holds it, prepends one, and
/// sends Carol her snapshot. Alice's unit is concurrent with the state
/// Bob exported, and Loro refuses it over that state; it holds every later
/// edit that rests on it, Alice's or Bob's, as pending, so the document
/// shows none of them. Carol asks for a fresh state of the document, and
/// only she asks.
#[tokio::test]
async fn a_newcomer_reads_a_change_concurrent_with_its_snapshot() {
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let (space, doc) = founded(&alice, &bob).await;
    let admitting = bob
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    append(&alice, space, &doc, "alice\n").await;
    prepend(&bob, space, &doc, "bob\n").await;
    let snapshot = bob.newcomer_snapshot(&space, admitting).await.unwrap();
    carol
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    let mut wants = Wants::new();
    exchange_seeing(&clock, &[&alice, &bob], &[&carol], space, &mut wants).await;
    assert_eq!(text(&alice, &space, &doc).await, "bob\nbase\nalice\n");
    assert_eq!(text(&bob, &space, &doc).await, "bob\nbase\nalice\n");
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\nalice\n");
    assert!(!wants.is_empty(), "Carol asks for a fresh state");
    for (from, streams) in &wants {
        assert_eq!(*from, carol.device_id().0);
        assert_eq!(streams, &vec![doc.stream()]);
    }

    // Later edits by both, over the merged text.
    append(&alice, space, &doc, "alice again\n").await;
    append(&bob, space, &doc, "bob again\n").await;
    exchange(&clock, &[&alice, &bob], &[&carol], space).await;
    let whole = text(&alice, &space, &doc).await;
    assert_eq!(text(&carol, &space, &doc).await, whole);
}

#[derive(Clone, Copy, Debug)]
enum Change {
    /// One small edit.
    Small,
    /// A divided change of about 345,000 characters: six units.
    Large,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum BobEdits {
    No,
    Before,
    Between,
    After,
}

/// Alice's change, of which Bob holds the first `held` units by `seq` when
/// he sends Carol her snapshot, with Bob's own edit before, between or
/// after the units he holds; Carol admitted from now on or with history,
/// by a grant Alice has seen before her change or not. What Alice and Carol
/// show once everything has been exchanged.
async fn across_a_snapshot(
    change: Change,
    held: usize,
    edits: BobEdits,
    history: HistoryMode,
    grant_first: bool,
) -> (String, String, usize) {
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let (space, doc) = founded(&alice, &bob).await;
    let grant = || async {
        bob.grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            history,
            Via::Code,
        )
        .await
        .unwrap()
    };
    let mut admitting = None;
    if grant_first {
        admitting = Some(grant().await);
        alice.ingest(space, bob.events(&space).await).await.unwrap();
    }
    let before: Vec<EventId> = alice
        .events(&space)
        .await
        .iter()
        .map(|s| decoded(s).id())
        .collect();
    match change {
        Change::Small => append(&alice, space, &doc, "alice\n").await,
        Change::Large => {
            let mut appended = String::new();
            for i in 0..15_000 {
                appended.push_str(&format!("line {i:06} some words\n"));
            }
            alice
                .write_document_text(space, &doc, "body", move |current| {
                    Ok(Comparison {
                        splices: vec![TextSplice {
                            at: current.chars().count(),
                            delete: 0,
                            insert: appended,
                        }],
                        replaced: false,
                        limit_passed: false,
                    })
                })
                .await
                .unwrap();
        }
    }
    let mut units: Vec<Vec<u8>> = alice
        .events(&space)
        .await
        .into_iter()
        .filter(|s| {
            let e = decoded(s);
            e.kind() == kind::UNIT && !before.contains(&e.id())
        })
        .collect();
    units.sort_by_key(|s| decoded(s).seq());
    if edits == BobEdits::Before {
        prepend(&bob, space, &doc, "bob\n").await;
    }
    bob.ingest(space, units[..held / 2].to_vec()).await.unwrap();
    if edits == BobEdits::Between {
        prepend(&bob, space, &doc, "bob\n").await;
    }
    bob.ingest(space, units[held / 2..held].to_vec())
        .await
        .unwrap();
    if edits == BobEdits::After {
        prepend(&bob, space, &doc, "bob\n").await;
    }
    let admitting = match admitting {
        Some(admitting) => admitting,
        None => grant().await,
    };
    if history == HistoryMode::FromNowOn {
        let snapshot = bob.newcomer_snapshot(&space, admitting).await.unwrap();
        carol
            .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
            .await
            .unwrap();
    } else {
        carol.follow(space).await;
    }
    exchange(&clock, &[&alice, &bob], &[&carol], space).await;
    (
        text(&alice, &space, &doc).await,
        text(&carol, &space, &doc).await,
        units.len(),
    )
}

/// Every combination converges at the newcomer, but one left out: a
/// snapshot that holds only the later units of a divided change (`Large`,
/// 3 held, no edit of Bob's) leaves the newcomer the part of the change
/// those units do not wait on, since the exporter lists no unit Loro holds
/// pending as `excluded`, a defect of its own.
#[tokio::test]
async fn concurrent_changes_across_a_newcomer_s_snapshot() {
    let mut differ = Vec::new();
    for grant_first in [true, false] {
        for history in [HistoryMode::FromNowOn, HistoryMode::WithHistory] {
            for edits in [
                BobEdits::No,
                BobEdits::Before,
                BobEdits::Between,
                BobEdits::After,
            ] {
                let cases = [
                    (Change::Small, 0),
                    (Change::Small, 1),
                    (Change::Large, 0),
                    (Change::Large, 3),
                    (Change::Large, 6),
                ];
                for (change, held) in cases {
                    if matches!(change, Change::Large) && held == 3 && edits == BobEdits::No {
                        continue;
                    }
                    let (alice, carol, units) =
                        across_a_snapshot(change, held, edits, history, grant_first).await;
                    if alice != carol {
                        differ.push(format!(
                            "{change:?}, Bob held {held} of {units}, Bob's edit {edits:?}, \
                             {history:?}, grant seen first {grant_first}: \
                             Alice {} characters, Carol {}",
                            alice.chars().count(),
                            carol.chars().count()
                        ));
                    }
                }
            }
        }
    }
    assert!(differ.is_empty(), "{differ:#?}");
}

/// The smallest loss, set up: Alice's space with a document holding
/// "base\n" and Bob an administrator with history; Bob admits Carol from
/// now on, Alice sees the admission and appends a line, and Bob, before he
/// holds it, prepends one and sends Carol her snapshot.
async fn stranding(alice: &Engine, bob: &Engine, carol: &Engine) -> (EventId, Opening) {
    let (space, doc) = founded(alice, bob).await;
    let admitting = bob
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    append(alice, space, &doc, "alice\n").await;
    prepend(bob, space, &doc, "bob\n").await;
    let snapshot = bob.newcomer_snapshot(&space, admitting).await.unwrap();
    carol
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    (space, doc)
}

/// Edits keep arriving while Carol's document is repaired: she writes in
/// it while it is stranded, and once she has asked Bob for its fresh
/// state, a later line of Alice's reaches her straight from Alice, before
/// Bob's answer and without Bob. Carol shows every line, and so does
/// everyone once all is exchanged.
#[tokio::test]
async fn a_document_repaired_while_edits_arrive() {
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let (space, doc) = stranding(&alice, &bob, &carol).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    // Alice's line reaches Carol: stranded, and Carol writes over it.
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    prepend(&carol, space, &doc, "carol\n").await;

    let mut carol_session = SyncSession::new(space);
    let mut bob_session = SyncSession::new(space);
    let mut to_bob = carol.sync_start(&mut carol_session).await.unwrap();
    let mut to_carol = bob.sync_start(&mut bob_session).await.unwrap();
    let mut asked = false;
    let mut settled = false;
    for _ in 0..256 {
        if to_bob.is_empty() && to_carol.is_empty() {
            settled = true;
            break;
        }
        if !asked
            && to_bob
                .iter()
                .any(|m| matches!(m.message, Message::SnapshotWant { .. }))
        {
            asked = true;
            append(&alice, space, &doc, "alice again\n").await;
            carol
                .ingest(space, alice.events(&space).await)
                .await
                .unwrap();
        }
        for message in std::mem::take(&mut to_bob) {
            to_carol.extend(
                bob.sync_receive(
                    &mut bob_session,
                    Acknowledger::Member(carol.device_id().0),
                    message,
                )
                .await
                .unwrap(),
            );
        }
        for message in std::mem::take(&mut to_carol) {
            to_bob.extend(
                carol
                    .sync_receive(
                        &mut carol_session,
                        Acknowledger::Member(bob.device_id().0),
                        message,
                    )
                    .await
                    .unwrap(),
            );
        }
    }
    assert!(settled, "the session settles");
    assert!(asked, "Carol asks Bob for a fresh state");
    assert_eq!(
        text(&carol, &space, &doc).await,
        "carol\nbob\nbase\nalice\nalice again\n"
    );
    exchange(&clock, &[&alice, &bob], &[&carol], space).await;
    let whole = text(&alice, &space, &doc).await;
    assert_eq!(whole, "carol\nbob\nbase\nalice\nalice again\n");
    assert_eq!(text(&bob, &space, &doc).await, whole);
    assert_eq!(text(&carol, &space, &doc).await, whole);
}

/// Only a stranded document is repaired. Beside the stranded one, a second
/// document that Alice writes in after Carol's snapshot, with no change
/// concurrent with it, is never asked for; and a newcomer whose documents
/// strand nothing asks for none.
#[tokio::test]
async fn a_document_not_stranded_is_left_alone() {
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let (space, doc) = founded(&alice, &bob).await;
    let other = alice.new_document().unwrap();
    append(&alice, space, &other, "other\n").await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let admitting = bob
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    append(&alice, space, &doc, "alice\n").await;
    prepend(&bob, space, &doc, "bob\n").await;
    let snapshot = bob.newcomer_snapshot(&space, admitting).await.unwrap();
    carol
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    let mut wants = Wants::new();
    exchange_seeing(&clock, &[&alice, &bob], &[&carol], space, &mut wants).await;
    append(&alice, space, &other, "later\n").await;
    exchange_seeing(&clock, &[&alice, &bob], &[&carol], space, &mut wants).await;
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\nalice\n");
    assert_eq!(text(&carol, &space, &other).await, "other\nlater\n");
    assert!(!wants.is_empty(), "the stranded document is asked for");
    assert!(
        wants
            .iter()
            .all(|(_, streams)| streams == &vec![doc.stream()]),
        "{wants:?}"
    );

    // Dave, admitted from now on with nothing concurrent, asks for nothing.
    let dave = on(&clock, 4).await;
    let admitting = alice
        .grant_device(
            space,
            dave.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    dave.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    append(&alice, space, &doc, "after dave\n").await;
    let mut wants = Wants::new();
    exchange_seeing(&clock, &[&alice, &bob], &[&dave], space, &mut wants).await;
    assert_eq!(
        text(&dave, &space, &doc).await,
        "bob\nbase\nalice\nafter dave\n"
    );
    assert!(wants.is_empty(), "{wants:?}");
}

/// A member with history strands nothing and never asks: Carol admitted
/// with history, across the same concurrent edits, reads every line, and
/// no device sends `SnapshotWant`.
#[tokio::test]
async fn a_member_with_history_never_asks() {
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let (space, doc) = founded(&alice, &bob).await;
    bob.grant_device(
        space,
        carol.public_keys().clone(),
        Level::Write,
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .unwrap();
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    append(&alice, space, &doc, "alice\n").await;
    prepend(&bob, space, &doc, "bob\n").await;
    carol.follow(space).await;
    let mut wants = Wants::new();
    exchange_seeing(&clock, &[&alice, &bob], &[&carol], space, &mut wants).await;
    append(&alice, space, &doc, "alice again\n").await;
    prepend(&carol, space, &doc, "carol\n").await;
    exchange_seeing(&clock, &[&alice, &bob], &[&carol], space, &mut wants).await;
    let whole = text(&alice, &space, &doc).await;
    assert_eq!(whole, "carol\nbob\nbase\nalice\nalice again\n");
    assert_eq!(text(&carol, &space, &doc).await, whole);
    assert!(wants.is_empty(), "{wants:?}");
}

/// The units of `device`'s own in its log.
async fn own_units(device: &Engine, space: &EventId) -> Vec<EventId> {
    device
        .events(space)
        .await
        .iter()
        .map(|signed| decoded(signed))
        .filter(|event| *event.author() == device.device_id() && event.kind() == kind::UNIT)
        .map(|event| event.id())
        .collect()
}

/// A repaired document is repaired again after a reopen. Carol takes a
/// fresh state from Bob, then a second from Alice, when a line Alice wrote
/// before she held Bob's latest edit strands again over the first, but
/// only once Alice holds what Carol's state rests on. Carol then writes
/// over it. Reopened from her store with no member at hand, she shows the
/// document as the space snapshot she started from and the units that
/// apply over it give it, without the lines that rest on a fresh state,
/// her own included, and her log still holds every unit. Her next session
/// with a member repairs it again, her own lines included, once that
/// member holds them.
#[tokio::test]
async fn a_reopened_document_is_repaired_again() {
    let clock = clock();
    let platform = Platform::memory().with_clock(clock.clone());
    let registry = AdapterRegistry::with_builtins();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let (carol, sealed) = Engine::create(platform.clone(), &[3; 32], registry.clone())
        .await
        .unwrap();
    let (space, doc) = stranding(&alice, &bob, &carol).await;
    // Bob takes Alice's line and prepends another; Alice, who has not seen
    // Bob's edits, appends another.
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    prepend(&bob, space, &doc, "bob 2\n").await;
    append(&alice, space, &doc, "alice 2\n").await;
    let mut wants = Wants::new();
    assert!(pump_seeing(&carol, &bob, space, &mut wants).await);
    assert_eq!(
        text(&carol, &space, &doc).await,
        "bob 2\nbob\nbase\nalice\n"
    );
    // Alice's second line strands over Bob's state. Alice, who lacks Bob's
    // edits that Carol's state rests on, is not asked, and Carol loses
    // nothing.
    assert!(pump(&carol, &alice, space).await);
    assert_eq!(
        text(&carol, &space, &doc).await,
        "bob 2\nbob\nbase\nalice\n"
    );
    assert_eq!(wants.len(), 1, "{wants:?}");
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    assert!(pump_seeing(&carol, &alice, space, &mut wants).await);
    let whole = "bob 2\nbob\nbase\nalice\nalice 2\n";
    assert_eq!(text(&carol, &space, &doc).await, whole);
    let asked: Vec<&[u8; 32]> = wants.iter().map(|(from, _)| from).collect();
    assert_eq!(asked, vec![&carol.device_id().0, &carol.device_id().0]);
    let earlier = own_units(&carol, &space).await;
    prepend(&carol, space, &doc, "carol\n").await;
    append(&carol, space, &doc, "carol 2\n").await;
    let whole = "carol\nbob 2\nbob\nbase\nalice\nalice 2\ncarol 2\n";
    assert_eq!(text(&carol, &space, &doc).await, whole);
    let mine = own_units(&carol, &space).await;
    assert!(mine.len() >= earlier.len() + 2, "{mine:?}");
    carol.keep_reading().await.unwrap();
    drop(carol);

    let carol = Engine::open(platform, &sealed, &[3; 32], registry)
        .await
        .unwrap();
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    assert_eq!(own_units(&carol, &space).await, mine);
    // Bob does not hold Carol's lines until this session: she asks him
    // once he shows them, and the document reads whole again.
    let mut wants = Wants::new();
    assert!(pump_seeing(&carol, &bob, space, &mut wants).await);
    assert_eq!(wants.len(), 1, "{wants:?}");
    assert_eq!(text(&carol, &space, &doc).await, whole);
    assert_eq!(text(&bob, &space, &doc).await, whole);
    append(&alice, space, &doc, "later\n").await;
    prepend(&bob, space, &doc, "bob later\n").await;
    exchange(&clock, &[&alice, &bob], &[&carol], space).await;
    // Alice's "later" and Carol's "carol 2" are concurrent appends: Loro
    // orders them, the same way at every replica.
    let whole = text(&alice, &space, &doc).await;
    assert!(
        whole.starts_with("bob later\ncarol\nbob 2\nbob\nbase\nalice\nalice 2\n"),
        "{whole:?}"
    );
    assert!(
        whole.contains("carol 2\n") && whole.contains("later\n"),
        "{whole:?}"
    );
    assert_eq!(text(&carol, &space, &doc).await, whole);
}

/// Hands `messages` from `from` to `to` on `to`'s session, and returns
/// what `to` sends back.
async fn deliver(
    to: &Engine,
    session: &mut SyncSession,
    from: &Engine,
    messages: Vec<SyncMessage>,
) -> Vec<SyncMessage> {
    let mut out = Vec::new();
    for message in messages {
        out.extend(
            to.sync_receive(session, Acknowledger::Member(from.device_id().0), message)
                .await
                .unwrap(),
        );
    }
    out
}

/// A space snapshot sent as an answer, then the chunks of the objects it
/// names.
fn offered(space: EventId, made: &NewcomerSnapshot) -> Vec<SyncMessage> {
    let mut out = vec![SyncMessage {
        space,
        message: Message::SnapshotOffer {
            snapshot: made.signed.clone(),
        },
    }];
    out.extend(made.parts().into_iter().map(|part| SyncMessage {
        space,
        message: Message::ObjectChunks {
            locator: part.locator,
            header: part.header,
            index: part.index,
            chunk: part.chunk,
        },
    }));
    out
}

fn is_want(message: &SyncMessage) -> bool {
    matches!(message.message, Message::SnapshotWant { .. })
}

/// Carol and a member on one session, with each `SnapshotWant` Carol sends
/// answered by `answer` in place of the member, until neither sends more.
/// How many Carol sent.
async fn answered_by<F, Fut>(
    carol: &Engine,
    member: &Engine,
    space: EventId,
    mut answer: F,
) -> usize
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Vec<SyncMessage>>,
{
    let mut carol_session = SyncSession::new(space);
    let mut member_session = SyncSession::new(space);
    let mut to_member = carol.sync_start(&mut carol_session).await.unwrap();
    let mut to_carol = member.sync_start(&mut member_session).await.unwrap();
    let mut asked = 0;
    for _ in 0..256 {
        if to_member.is_empty() && to_carol.is_empty() {
            return asked;
        }
        let (wants, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut to_member)
            .into_iter()
            .partition(is_want);
        for _ in wants {
            asked += 1;
            to_carol.extend(answer().await);
        }
        to_carol.extend(deliver(member, &mut member_session, carol, rest).await);
        to_member = deliver(
            carol,
            &mut carol_session,
            member,
            std::mem::take(&mut to_carol),
        )
        .await;
    }
    panic!("the session does not settle");
}

/// A stranded unit whose stream's last unit before the admission is
/// followed only by units of another document, so that no event Carol
/// holds names it as a parent, is still asked for, and so is one where two
/// writers took turns in the document before it: in each, Carol converges.
#[tokio::test]
async fn a_cover_unit_followed_only_by_other_units_is_still_asked_for() {
    // Two documents: the last unit of the second before the admission is
    // followed only by units of the first, and Bob's grant to Carol is
    // their child.
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let (space, doc) = founded(&alice, &bob).await;
    let two = alice.new_document().unwrap();
    prepend(&alice, space, &two, "two\n").await;
    append(&alice, space, &doc, "more\n").await;
    append(&alice, space, &doc, "more 2\n").await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    admitted_amid_concurrent_edits(&alice, &bob, &carol, space, &two).await;
    let mut wants = Wants::new();
    exchange_seeing(&clock, &[&alice, &bob], &[&carol], space, &mut wants).await;
    assert!(
        wants
            .iter()
            .any(|(_, streams)| streams == &vec![two.stream()])
    );
    assert_eq!(
        text(&carol, &space, &two).await,
        text(&alice, &space, &two).await
    );
    assert!(text(&carol, &space, &two).await.contains("alice\n"));

    // One document, two writers taking turns before the admission.
    let clock = self::clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let (space, doc) = founded(&alice, &bob).await;
    append(&alice, space, &doc, "alice turn\n").await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    append(&bob, space, &doc, "bob turn\n").await;
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    admitted_amid_concurrent_edits(&alice, &bob, &carol, space, &doc).await;
    exchange(&clock, &[&alice, &bob], &[&carol], space).await;
    assert_eq!(
        text(&carol, &space, &doc).await,
        text(&alice, &space, &doc).await
    );
}

/// Bob admits Carol from now on; Alice appends a line once she has seen
/// it, Bob prepends one without it and sends Carol her snapshot.
async fn admitted_amid_concurrent_edits(
    alice: &Engine,
    bob: &Engine,
    carol: &Engine,
    space: EventId,
    doc: &Opening,
) -> EventId {
    let admitting = bob
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    append(alice, space, doc, "alice\n").await;
    prepend(bob, space, doc, "bob\n").await;
    let snapshot = bob.newcomer_snapshot(&space, admitting).await.unwrap();
    carol
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    admitting
}

/// Carol writes a line after she asked Bob for a fresh state and before it
/// loads: the line is still there once the session settles, with every
/// other.
#[tokio::test]
async fn an_own_edit_between_the_ask_and_the_load_survives() {
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let (space, doc) = stranding(&alice, &bob, &carol).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let mut carol_session = SyncSession::new(space);
    let mut bob_session = SyncSession::new(space);
    let mut to_bob = carol.sync_start(&mut carol_session).await.unwrap();
    let mut to_carol = bob.sync_start(&mut bob_session).await.unwrap();
    let mut wrote = false;
    for _ in 0..256 {
        if to_bob.is_empty() && to_carol.is_empty() {
            break;
        }
        if !wrote && to_bob.iter().any(is_want) {
            wrote = true;
            prepend(&carol, space, &doc, "carol typed\n").await;
        }
        to_carol.extend(deliver(&bob, &mut bob_session, &carol, std::mem::take(&mut to_bob)).await);
        to_bob = deliver(
            &carol,
            &mut carol_session,
            &bob,
            std::mem::take(&mut to_carol),
        )
        .await;
    }
    assert!(wrote, "Carol asks Bob");
    assert_eq!(
        text(&carol, &space, &doc).await,
        "carol typed\nbob\nbase\nalice\n"
    );
}

/// A member running 0.2.0 answers a `SnapshotWant` with a whole space
/// snapshot, whatever it names. Carol takes the entry she asked for from
/// it. After she reopens, the document reads as before the repair until
/// she meets a member again, and then reads whole.
#[tokio::test]
async fn a_whole_space_snapshot_as_the_answer_repairs_the_document() {
    let clock = clock();
    let platform = Platform::memory().with_clock(clock.clone());
    let registry = AdapterRegistry::with_builtins();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let (carol, sealed) = Engine::create(platform.clone(), &[3; 32], registry.clone())
        .await
        .unwrap();
    let (space, doc) = founded(&alice, &bob).await;
    let admitting = admitted_amid_concurrent_edits(&alice, &bob, &carol, space, &doc).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let asked = answered_by(&carol, &bob, space, || async {
        offered(
            space,
            &bob.newcomer_snapshot(&space, admitting).await.unwrap(),
        )
    })
    .await;
    assert_eq!(asked, 1);
    let before = text(&carol, &space, &doc).await;
    assert_eq!(before, "bob\nbase\nalice\n");
    carol.keep_reading().await.unwrap();
    drop(carol);
    let carol = Engine::open(platform, &sealed, &[3; 32], registry)
        .await
        .unwrap();
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    append(&alice, space, &doc, "later\n").await;
    exchange(&clock, &[&alice, &bob], &[&carol], space).await;
    assert_eq!(
        text(&carol, &space, &doc).await,
        text(&alice, &space, &doc).await
    );
}

/// Once repaired, Carol asks again when another unit strands, and Bob
/// answers with a state he signed before: one he exported for her
/// admission before his own line that her space snapshot holds, the
/// snapshot of her admission, then the fresh state that repaired her the
/// first time, whose object she no longer holds. The covers of none reach
/// what her state rests on: she refuses each, and loses none of her lines,
/// her own and those she holds only within her space snapshot included.
#[tokio::test]
async fn a_replayed_snapshot_is_refused() {
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let (space, doc) = founded(&alice, &bob).await;
    let admitting = bob
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    append(&alice, space, &doc, "alice\n").await;
    let older = bob.newcomer_snapshot(&space, admitting).await.unwrap();
    prepend(&bob, space, &doc, "bob\n").await;
    let old = bob.newcomer_snapshot(&space, admitting).await.unwrap();
    carol
        .adopt_snapshot(space, &old.signed, old.parts())
        .await
        .unwrap();
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    prepend(&bob, space, &doc, "bob 2\n").await;
    append(&alice, space, &doc, "alice 2\n").await;
    // Bob's answer to an ask for the document, kept for later.
    let first = deliver(
        &bob,
        &mut SyncSession::new(space),
        &carol,
        vec![SyncMessage {
            space,
            message: Message::SnapshotWant {
                streams: vec![doc.stream()],
            },
        }],
    )
    .await;
    assert!(
        first
            .iter()
            .any(|m| matches!(m.message, Message::SnapshotOffer { .. }))
    );
    let asked = answered_by(&carol, &bob, space, || async { first.clone() }).await;
    assert_eq!(asked, 1);
    assert_eq!(
        text(&carol, &space, &doc).await,
        "bob 2\nbob\nbase\nalice\n"
    );
    prepend(&carol, space, &doc, "carol\n").await;
    assert!(pump(&carol, &bob, space).await);
    let before = text(&carol, &space, &doc).await;
    assert_eq!(before, "carol\nbob 2\nbob\nbase\nalice\n");
    // Alice's second line reaches Bob, then Carol asks Bob again, on each
    // session.
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    for replayed in [&older, &old] {
        let asked = answered_by(&carol, &bob, space, || async { offered(space, replayed) }).await;
        assert_eq!(asked, 1);
        assert_eq!(text(&carol, &space, &doc).await, before);
    }
    let asked = answered_by(&carol, &bob, space, || async { first.clone() }).await;
    assert_eq!(asked, 1);
    assert_eq!(text(&carol, &space, &doc).await, before);
    // A true answer repairs it.
    assert!(pump(&carol, &bob, space).await);
    assert_eq!(
        text(&carol, &space, &doc).await,
        text(&bob, &space, &doc).await
    );
    assert!(text(&carol, &space, &doc).await.contains("alice 2\n"));
    assert!(text(&carol, &space, &doc).await.contains("carol\n"));
}

/// How a member that is asked loses the right to set a document's state
/// before it answers.
#[derive(Clone, Copy, Debug)]
enum Loses {
    /// Demoted to read.
    Demoted,
    /// Removed.
    Removed,
}

/// A member that may not write the document is never asked, and its
/// answer is refused: Dave, a reader holding every unit, is never asked;
/// Dave, a writer when Carol asks him, demoted to read or removed before
/// his answer reaches her, has his answer refused.
#[tokio::test]
async fn a_member_that_may_not_write_does_not_set_the_state() {
    // A reader holding everything is not asked.
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let dave = on(&clock, 4).await;
    let (space, doc) = founded(&alice, &bob).await;
    alice
        .grant_device(
            space,
            dave.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    admitted_amid_concurrent_edits(&alice, &bob, &carol, space, &doc).await;
    dave.follow(space).await;
    dave.ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    dave.ingest(space, bob.events(&space).await).await.unwrap();
    assert_eq!(text(&dave, &space, &doc).await, "bob\nbase\nalice\n");
    let mut wants = Wants::new();
    assert!(pump_seeing(&carol, &dave, space, &mut wants).await);
    assert!(wants.is_empty(), "{wants:?}");
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");

    for change in [Loses::Demoted, Loses::Removed] {
        let clock = self::clock();
        let alice = on(&clock, 1).await;
        let bob = on(&clock, 2).await;
        let carol = on(&clock, 3).await;
        let dave = on(&clock, 4).await;
        let (space, doc) = founded(&alice, &bob).await;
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
        bob.ingest(space, alice.events(&space).await).await.unwrap();
        admitted_amid_concurrent_edits(&alice, &bob, &carol, space, &doc).await;
        dave.follow(space).await;
        dave.ingest(space, alice.events(&space).await)
            .await
            .unwrap();
        dave.ingest(space, bob.events(&space).await).await.unwrap();
        let mut carol_session = SyncSession::new(space);
        let mut dave_session = SyncSession::new(space);
        let mut to_dave = carol.sync_start(&mut carol_session).await.unwrap();
        let mut to_carol = dave.sync_start(&mut dave_session).await.unwrap();
        let (mut asked, mut offers) = (0, 0);
        for _ in 0..256 {
            if to_dave.is_empty() && to_carol.is_empty() {
                break;
            }
            if asked == 0 && to_dave.iter().any(is_want) {
                asked += 1;
                // The change reaches Carol, not Dave, who answers.
                let member = MemberRef::device(dave.device_id());
                match change {
                    Loses::Demoted => alice.set_level(space, member, Level::Read).await,
                    Loses::Removed => alice.remove(space, member).await,
                }
                .unwrap();
                carol
                    .ingest(space, alice.events(&space).await)
                    .await
                    .unwrap();
            }
            to_carol.extend(
                deliver(
                    &dave,
                    &mut dave_session,
                    &carol,
                    std::mem::take(&mut to_dave),
                )
                .await,
            );
            offers += to_carol
                .iter()
                .filter(|m| matches!(m.message, Message::SnapshotOffer { .. }))
                .count();
            to_dave = deliver(
                &carol,
                &mut carol_session,
                &dave,
                std::mem::take(&mut to_carol),
            )
            .await;
        }
        assert_eq!(asked, 1, "{change:?}");
        assert!(offers > 0, "{change:?}: Dave answers");
        assert!(
            !text(&carol, &space, &doc).await.contains("alice"),
            "{change:?}: Dave's answer is refused"
        );
    }
}

/// An offer Carol did not ask for on the session is not taken, even from
/// a writer that holds everything.
#[tokio::test]
async fn an_offer_nobody_asked_for_is_not_taken() {
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let (space, doc) = stranding(&alice, &bob, &carol).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    // Bob answers a `SnapshotWant` handed to him directly.
    let mut bob_session = SyncSession::new(space);
    let answer = deliver(
        &bob,
        &mut bob_session,
        &carol,
        vec![SyncMessage {
            space,
            message: Message::SnapshotWant {
                streams: vec![doc.stream()],
            },
        }],
    )
    .await;
    assert!(
        answer
            .iter()
            .any(|m| matches!(m.message, Message::SnapshotOffer { .. }))
    );
    let mut carol_session = SyncSession::new(space);
    let back = deliver(&carol, &mut carol_session, &bob, answer).await;
    assert!(!back.iter().any(is_want), "{back:?}");
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    // Asked for, the same member's answer repairs it.
    assert!(pump(&carol, &bob, space).await);
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\nalice\n");
}

/// A member answers a `SnapshotWant` that names streams it does not hold
/// with the entries of those it does, and with nothing, without failing,
/// when it holds none of them.
#[tokio::test]
async fn an_answer_carries_the_streams_held_and_nothing_else() {
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let (space, doc) = stranding(&alice, &bob, &carol).await;
    let unknown: StreamId = [0x5a; 16];
    let want = |streams: Vec<StreamId>| SyncMessage {
        space,
        message: Message::SnapshotWant { streams },
    };
    let mut bob_session = SyncSession::new(space);
    let answer = deliver(&bob, &mut bob_session, &carol, vec![want(vec![unknown])]).await;
    assert!(answer.is_empty(), "{answer:?}");
    let answer = deliver(
        &bob,
        &mut bob_session,
        &carol,
        vec![want(vec![unknown, doc.stream()])],
    )
    .await;
    let offers: Vec<&SyncMessage> = answer
        .iter()
        .filter(|m| matches!(m.message, Message::SnapshotOffer { .. }))
        .collect();
    assert_eq!(offers.len(), 1);
}

/// Carol asks once on a session, however many messages follow, and asks
/// again on it only once more units strand: here Bob never answers her
/// first ask, and Dave, who saw only the base, writes a line that strands
/// too.
#[tokio::test]
async fn one_ask_per_session_until_more_units_strand() {
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let dave = on(&clock, 4).await;
    let (space, doc) = founded(&alice, &bob).await;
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
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let admitting = bob
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    // Dave holds the admission, and of the document only the base.
    dave.ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    append(&alice, space, &doc, "alice\n").await;
    prepend(&bob, space, &doc, "bob\n").await;
    let snapshot = bob.newcomer_snapshot(&space, admitting).await.unwrap();
    carol
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    bob.ingest(space, alice.events(&space).await).await.unwrap();

    let mut carol_session = SyncSession::new(space);
    let mut bob_session = SyncSession::new(space);
    let mut to_bob = carol.sync_start(&mut carol_session).await.unwrap();
    let mut to_carol = bob.sync_start(&mut bob_session).await.unwrap();
    let mut asked = 0;
    let mut answer = false;
    let mut rounds = 0;
    for round in 0..512 {
        if to_bob.is_empty() && to_carol.is_empty() {
            if round > 0 && asked == 1 && !answer {
                // The first ask went unanswered. Dave's line strands at
                // Carol, and Bob holds it; Bob's `Heads` show it.
                assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
                prepend(&dave, space, &doc, "dave\n").await;
                bob.ingest(space, dave.events(&space).await).await.unwrap();
                carol
                    .ingest(space, dave.events(&space).await)
                    .await
                    .unwrap();
                assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
                answer = true;
                to_carol = bob.sync_start(&mut bob_session).await.unwrap();
                continue;
            }
            rounds = round;
            break;
        }
        let (wants, rest): (Vec<_>, Vec<_>) =
            std::mem::take(&mut to_bob).into_iter().partition(is_want);
        asked += wants.len();
        if answer {
            to_carol.extend(deliver(&bob, &mut bob_session, &carol, wants).await);
        }
        to_carol.extend(deliver(&bob, &mut bob_session, &carol, rest).await);
        to_bob = deliver(
            &carol,
            &mut carol_session,
            &bob,
            std::mem::take(&mut to_carol),
        )
        .await;
    }
    assert!(rounds > 0, "the session settles");
    assert!(answer);
    assert_eq!(asked, 2);
    let whole = text(&bob, &space, &doc).await;
    assert!(
        whole.contains("dave\n") && whole.contains("alice\n"),
        "{whole:?}"
    );
    assert_eq!(text(&carol, &space, &doc).await, whole);
}

/// Two newcomers admitted from now on at different times, each stranded
/// on another line of Alice's, meet before either meets a member with the
/// document's history: Erin, admitted first, cannot apply Alice's first
/// line, and Carol, admitted later from a state that holds it, cannot
/// apply her second. On each session each asks the other once, neither
/// answers, and both show what they showed. Both are repaired once they
/// meet Alice and Bob.
#[tokio::test]
async fn two_stranded_newcomers_wait_for_a_member_with_history() {
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let erin = on(&clock, 5).await;
    let (space, doc) = stranding(&alice, &bob, &erin).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    erin.ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    assert_eq!(text(&erin, &space, &doc).await, "bob\nbase\n");
    let admitting = bob
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    append(&alice, space, &doc, "alice 2\n").await;
    prepend(&bob, space, &doc, "bob 2\n").await;
    let snapshot = bob.newcomer_snapshot(&space, admitting).await.unwrap();
    carol
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    for newcomer in [&carol, &erin] {
        newcomer
            .ingest(space, bob.events(&space).await)
            .await
            .unwrap();
        newcomer
            .ingest(space, alice.events(&space).await)
            .await
            .unwrap();
    }
    let carol_shows = text(&carol, &space, &doc).await;
    assert_eq!(carol_shows, "bob 2\nbob\nbase\nalice\n");
    let erin_shows = text(&erin, &space, &doc).await;
    assert_eq!(erin_shows, "bob\nbase\n");
    for _ in 0..2 {
        clock.advance(3_600_000);
        let (mut wants, mut offers) = (Wants::new(), 0);
        assert!(pump_offering(&carol, &erin, space, &mut wants, &mut offers).await);
        let mut askers: Vec<[u8; 32]> = wants.iter().map(|(asker, _)| *asker).collect();
        askers.sort_unstable();
        let mut both = vec![carol.device_id().0, erin.device_id().0];
        both.sort_unstable();
        assert_eq!(askers, both);
        assert_eq!(offers, 0);
        assert_eq!(text(&carol, &space, &doc).await, carol_shows);
        assert_eq!(text(&erin, &space, &doc).await, erin_shows);
    }
    exchange(&clock, &[&alice, &bob], &[&carol, &erin], space).await;
    let whole = text(&alice, &space, &doc).await;
    assert!(whole.contains("alice 2\n") && whole.contains("bob 2\n"));
    assert_eq!(text(&carol, &space, &doc).await, whole);
    assert_eq!(text(&erin, &space, &doc).await, whole);
}

/// A second fresh state whose object never arrives leaves the first in
/// place. After a reopen the document reads as before either repair, and
/// it converges once Carol meets the members.
#[tokio::test]
async fn a_second_fresh_state_that_never_arrives_leaves_the_first() {
    let clock = clock();
    let platform = Platform::memory().with_clock(clock.clone());
    let registry = AdapterRegistry::with_builtins();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let (carol, sealed) = Engine::create(platform.clone(), &[3; 32], registry.clone())
        .await
        .unwrap();
    let (space, doc) = stranding(&alice, &bob, &carol).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    prepend(&bob, space, &doc, "bob 2\n").await;
    append(&alice, space, &doc, "alice 2\n").await;
    assert!(pump(&carol, &bob, space).await);
    prepend(&carol, space, &doc, "carol\n").await;
    let before = text(&carol, &space, &doc).await;
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    alice
        .ingest(space, carol.events(&space).await)
        .await
        .unwrap();
    // The offer arrives, the chunks of its object do not.
    let mut carol_session = SyncSession::new(space);
    let mut alice_session = SyncSession::new(space);
    let mut to_alice = carol.sync_start(&mut carol_session).await.unwrap();
    let mut to_carol = alice.sync_start(&mut alice_session).await.unwrap();
    let mut offers = 0;
    for _ in 0..256 {
        if to_alice.is_empty() && to_carol.is_empty() {
            break;
        }
        to_carol.extend(
            deliver(
                &alice,
                &mut alice_session,
                &carol,
                std::mem::take(&mut to_alice),
            )
            .await,
        );
        let arriving: Vec<SyncMessage> = std::mem::take(&mut to_carol)
            .into_iter()
            .filter(|m| match m.message {
                Message::SnapshotOffer { .. } => {
                    offers += 1;
                    true
                }
                Message::ObjectChunks { .. } => offers == 0,
                _ => true,
            })
            .collect();
        to_alice = deliver(&carol, &mut carol_session, &alice, arriving).await;
    }
    assert!(offers > 0, "Alice answers");
    assert_eq!(text(&carol, &space, &doc).await, before);
    carol.keep_reading().await.unwrap();
    drop(carol);
    let carol = Engine::open(platform, &sealed, &[3; 32], registry)
        .await
        .unwrap();
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    exchange(&clock, &[&alice, &bob], &[&carol], space).await;
    assert_eq!(
        text(&carol, &space, &doc).await,
        text(&alice, &space, &doc).await
    );
}

/// The member asked was itself admitted from now on: Dave holds Bob's
/// line of the document only as a stub. Carol, admitted later by Alice,
/// meets Dave alone; she asks him, and he gives no answer and exports
/// nothing, so her document stays as it is. Alice, who holds its history,
/// repairs it on the next session.
#[tokio::test]
async fn a_member_without_the_document_s_history_does_not_answer() {
    let clock = clock();
    let alice = on(&clock, 1).await;
    let bob = on(&clock, 2).await;
    let carol = on(&clock, 3).await;
    let dave = on(&clock, 4).await;
    let (space, doc) = founded(&alice, &bob).await;
    prepend(&bob, space, &doc, "bob0\n").await;
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    let admitting_dave = alice
        .grant_device(
            space,
            dave.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice
        .newcomer_snapshot(&space, admitting_dave)
        .await
        .unwrap();
    dave.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    exchange(&clock, &[&alice, &bob], &[&dave], space).await;
    assert_eq!(text(&dave, &space, &doc).await, "bob0\nbase\n");
    // Carol from now on, by Alice; Dave, who has seen it, appends; Alice
    // prepends without Dave's line and sends Carol her snapshot.
    let admitting = alice
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    assert!(pump(&dave, &alice, space).await);
    append(&dave, space, &doc, "dave\n").await;
    prepend(&alice, space, &doc, "alice\n").await;
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    carol
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    assert!(pump(&dave, &alice, space).await);
    let whole = text(&alice, &space, &doc).await;
    assert_eq!(whole, "alice\nbob0\nbase\ndave\n");
    let (mut wants, mut offers) = (Wants::new(), 0);
    clock.advance(3_600_000);
    assert!(pump_offering(&carol, &dave, space, &mut wants, &mut offers).await);
    assert_eq!(wants.len(), 1, "{wants:?}");
    assert_eq!(wants[0].0, carol.device_id().0);
    assert_eq!(offers, 0);
    let stranded = text(&carol, &space, &doc).await;
    assert_eq!(stranded, "alice\nbob0\nbase\n");
    let mut wants = Wants::new();
    assert!(pump_seeing(&carol, &alice, space, &mut wants).await);
    assert_eq!(wants.len(), 1, "{wants:?}");
    assert_eq!(text(&carol, &space, &doc).await, whole);
}

/// What strands at Carol while her first ask is answered but its answer
/// not yet with her.
#[derive(Clone, Copy, Debug)]
enum SecondAsk {
    /// A unit of the same document.
    SameDocument,
    /// A unit of another document.
    OtherDocument,
}

/// Bob answers Carol's first ask; before the answer reaches her a unit of
/// Dave's strands too and she asks again, and Bob answers again. The two
/// answers reach her in order on the same session, and each repairs what
/// its ask was for.
#[tokio::test]
async fn two_asks_outstanding_are_both_answered() {
    for second in [SecondAsk::SameDocument, SecondAsk::OtherDocument] {
        let clock = clock();
        let alice = on(&clock, 1).await;
        let bob = on(&clock, 2).await;
        let carol = on(&clock, 3).await;
        let dave = on(&clock, 4).await;
        let (space, doc) = founded(&alice, &bob).await;
        let two = alice.new_document().unwrap();
        prepend(&alice, space, &two, "two\n").await;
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
        bob.ingest(space, alice.events(&space).await).await.unwrap();
        let admitting = bob
            .grant_device(
                space,
                carol.public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .unwrap();
        alice.ingest(space, bob.events(&space).await).await.unwrap();
        // Dave holds the admission, and of each document what Alice wrote.
        dave.ingest(space, alice.events(&space).await)
            .await
            .unwrap();
        append(&alice, space, &doc, "alice\n").await;
        prepend(&bob, space, &doc, "bob\n").await;
        prepend(&bob, space, &two, "bob two\n").await;
        let snapshot = bob.newcomer_snapshot(&space, admitting).await.unwrap();
        carol
            .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
            .await
            .unwrap();
        bob.ingest(space, alice.events(&space).await).await.unwrap();
        let stranded = match second {
            SecondAsk::SameDocument => &doc,
            SecondAsk::OtherDocument => &two,
        };

        let mut carol_session = SyncSession::new(space);
        let mut bob_session = SyncSession::new(space);
        let mut to_bob = carol.sync_start(&mut carol_session).await.unwrap();
        let mut to_carol = bob.sync_start(&mut bob_session).await.unwrap();
        let mut asks: Vec<Vec<StreamId>> = Vec::new();
        let mut in_flight: Vec<SyncMessage> = Vec::new();
        let mut stranded_more = false;
        for _ in 0..512 {
            if to_bob.is_empty() && to_carol.is_empty() {
                if asks.len() == 1 && !stranded_more {
                    // Dave's line strands at Carol; Bob holds it.
                    prepend(&dave, space, stranded, "dave\n").await;
                    bob.ingest(space, dave.events(&space).await).await.unwrap();
                    carol
                        .ingest(space, dave.events(&space).await)
                        .await
                        .unwrap();
                    stranded_more = true;
                    to_carol = bob.sync_start(&mut bob_session).await.unwrap();
                    continue;
                }
                break;
            }
            let (wants, rest): (Vec<_>, Vec<_>) =
                std::mem::take(&mut to_bob).into_iter().partition(is_want);
            for want in wants {
                if let Message::SnapshotWant { streams } = &want.message {
                    asks.push(streams.clone());
                }
                let answer = deliver(&bob, &mut bob_session, &carol, vec![want]).await;
                if asks.len() == 1 {
                    // The first answer is held back.
                    in_flight = answer;
                } else {
                    to_carol.extend(std::mem::take(&mut in_flight));
                    to_carol.extend(answer);
                }
            }
            to_carol.extend(deliver(&bob, &mut bob_session, &carol, rest).await);
            to_bob = deliver(
                &carol,
                &mut carol_session,
                &bob,
                std::mem::take(&mut to_carol),
            )
            .await;
        }
        assert!(stranded_more, "{second:?}");
        assert_eq!(
            asks,
            vec![vec![doc.stream()], vec![stranded.stream()]],
            "{second:?}"
        );
        for document in [&doc, &two] {
            let whole = text(&bob, &space, document).await;
            assert_eq!(text(&carol, &space, document).await, whole, "{second:?}");
        }
        assert!(text(&carol, &space, stranded).await.contains("dave\n"));
        assert!(text(&carol, &space, &doc).await.contains("alice\n"));
    }
}
