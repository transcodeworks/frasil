//! units.md, 3.8 Rebuilds, "A stranded unit": nothing of a fresh state
//! taken from a member is stored, while it arrives or after, and nothing a
//! member puts in its offer sets another stream, before or after the
//! device reopens.

use crate::advanced::sync::SyncSession;
use crate::advanced::{Acknowledger, AdapterRegistry, Engine, ManualClock, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::messages::{Message, SyncMessage};
use frasil_units::snapshot::{SpaceSnapshot, StreamEntry};
use frasil_units::stream::Opening;
use std::collections::BTreeSet;
use std::sync::Arc;

async fn on(clock: &Arc<ManualClock>, key: u8) -> Engine {
    Engine::create(
        Platform::memory().with_clock(clock.clone()),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap()
    .0
}

async fn text(device: &Engine, space: &EventId, doc: &Opening) -> String {
    device
        .document(space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_default()
}

async fn edit(device: &Engine, space: EventId, doc: &Opening, line: &str, first: bool) {
    device
        .edit_document(space, doc, |d| {
            let at = if first {
                0
            } else {
                d.get_text("body").len_unicode()
            };
            d.get_text("body").insert(at, line).unwrap();
        })
        .await
        .unwrap();
}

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

/// The IDs of every object the device holds chunks of in a space, but the
/// space snapshot it adopted, which it stores once it has sealed it.
async fn stored(device: &Engine, space: &EventId) -> BTreeSet<[u8; 32]> {
    device
        .read(space, |r| {
            let adopted = r.adopted_snapshot().map(crate::replica::object_id);
            r.stored_object_bytes()
                .into_iter()
                .map(|(id, _)| id)
                .filter(|id| Some(*id) != adopted)
                .collect()
        })
        .await
        .unwrap()
}

/// The stream entries of a signed space snapshot.
fn entries_of(signed: &[u8], space: &EventId) -> Vec<StreamEntry> {
    SpaceSnapshot::read(signed, space, &())
        .unwrap()
        .into_unverified()
        .streams
}

/// A writer's answer to each `SnapshotWant` on a session: its fresh states
/// of the streams named, or with `whole`, the whole snapshot of that
/// admission at its heads, as a member that answers every `SnapshotWant`
/// with one does; then changed by `forge` and signed again by it.
type Forge<'a> = &'a dyn Fn(&mut SpaceSnapshot);

/// One session between Carol and Bob until neither sends more, with Bob's
/// answers made as [`Forge`] says. The entries of every offer Carol was
/// sent, and how many times she asked.
async fn session(
    carol: &Engine,
    bob: &Engine,
    space: EventId,
    whole: Option<EventId>,
    forge: Forge<'_>,
) -> (Vec<StreamEntry>, usize) {
    let mut carol_session = SyncSession::new(space);
    let mut bob_session = SyncSession::new(space);
    let mut to_bob = carol.sync_start(&mut carol_session).await.unwrap();
    let mut to_carol = bob.sync_start(&mut bob_session).await.unwrap();
    let mut offered = Vec::new();
    let mut asked = 0;
    for _ in 0..256 {
        if to_bob.is_empty() && to_carol.is_empty() {
            return (offered, asked);
        }
        for message in std::mem::take(&mut to_bob) {
            if let Message::SnapshotWant { streams } = &message.message {
                asked += 1;
                let made = match whole {
                    Some(admitting) => bob.newcomer_snapshot(&space, admitting).await.unwrap(),
                    None => {
                        let named = streams.iter().copied().collect();
                        bob.fresh_states(&space, &named).await.unwrap().unwrap()
                    }
                };
                let mut snapshot = SpaceSnapshot::read(&made.signed, &space, &())
                    .unwrap()
                    .into_unverified();
                forge(&mut snapshot);
                let signed = snapshot.sign(bob.signer()).unwrap();
                offered.extend(entries_of(&signed, &space));
                to_carol.push(SyncMessage {
                    space,
                    message: Message::SnapshotOffer { snapshot: signed },
                });
                to_carol.extend(made.parts().into_iter().map(|part| SyncMessage {
                    space,
                    message: Message::ObjectChunks {
                        locator: part.locator,
                        header: part.header,
                        index: part.index,
                        chunk: part.chunk,
                    },
                }));
                continue;
            }
            to_carol.extend(deliver(bob, &mut bob_session, carol, vec![message]).await);
        }
        to_bob = deliver(
            carol,
            &mut carol_session,
            bob,
            std::mem::take(&mut to_carol),
        )
        .await;
    }
    panic!("the session does not settle");
}

fn honest(_: &mut SpaceSnapshot) {}

/// Bob, an administrator with history, admits Carol from now on; Alice,
/// who has seen the admission, appends a line to `doc`, and Bob prepends
/// one without it and sends Carol her snapshot, then takes Alice's line.
/// A second document, `other`, holds `filler` lines of text that does not
/// compress, so that its object is larger than a fresh state of `doc`.
struct Stranded {
    alice: Engine,
    bob: Engine,
    carol: Engine,
    sealed: Vec<u8>,
    space: EventId,
    doc: Opening,
    other: Opening,
    admitting: EventId,
    admission: Vec<u8>,
}

async fn stranded(clock: &Arc<ManualClock>, platform: &Platform, filler: usize) -> Stranded {
    let alice = on(clock, 1).await;
    let bob = on(clock, 2).await;
    let (carol, sealed) =
        Engine::create(platform.clone(), &[3; 32], AdapterRegistry::with_builtins())
            .await
            .unwrap();
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    edit(&alice, space, &doc, "base\n", true).await;
    let other = alice.new_document().unwrap();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let noise: String = (0..filler * 6)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b'!' + u8::try_from(x % 90).unwrap())
        })
        .collect();
    edit(&alice, space, &other, &format!("other\n{noise}"), true).await;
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
    edit(&alice, space, &doc, "alice\n", false).await;
    edit(&bob, space, &doc, "bob\n", true).await;
    let snapshot = bob.newcomer_snapshot(&space, admitting).await.unwrap();
    carol
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    Stranded {
        alice,
        bob,
        carol,
        sealed: sealed.to_vec(),
        space,
        doc,
        other,
        admitting,
        admission: snapshot.signed.clone(),
    }
}

async fn reopen(carol: Engine, platform: Platform, sealed: &[u8]) -> Engine {
    carol.keep_reading().await.unwrap();
    drop(carol);
    Engine::open(platform, sealed, &[3; 32], AdapterRegistry::with_builtins())
        .await
        .unwrap()
}

/// Carol is repaired from a whole space snapshot, then from a fresh state
/// of the document alone. After each, the store holds exactly the objects
/// it held before the first: no offer, and no entry's object. After a
/// reopen the document reads its earlier state, and Carol repairs it again
/// on her next session with Bob.
#[tokio::test]
async fn a_fresh_state_leaves_nothing_at_rest() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let platform = Platform::memory().with_clock(clock.clone());
    let Stranded {
        alice,
        bob,
        carol,
        sealed,
        space,
        doc,
        admitting,
        ..
    } = stranded(&clock, &platform, 0).await;
    edit(&bob, space, &doc, "bob 2\n", true).await;
    edit(&alice, space, &doc, "alice 2\n", false).await;
    let before = stored(&carol, &space).await;

    let (first, asked) = session(&carol, &bob, space, Some(admitting), &honest).await;
    assert_eq!(asked, 1);
    assert_eq!(
        text(&carol, &space, &doc).await,
        "bob 2\nbob\nbase\nalice\n"
    );
    assert!(!first.is_empty());
    assert_eq!(stored(&carol, &space).await, before);

    // Alice's second line strands; Bob, once he holds it, answers alone.
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let (second, asked) = session(&carol, &bob, space, None, &honest).await;
    assert_eq!(asked, 1);
    let whole = "bob 2\nbob\nbase\nalice\nalice 2\n";
    assert_eq!(text(&carol, &space, &doc).await, whole);
    // The whole snapshot's entry of a document not asked for is the
    // admission's own object, sealed from the same state.
    for entry in first
        .iter()
        .chain(&second)
        .filter(|e| e.stream == doc.stream())
    {
        let held = carol
            .read(&space, |r| r.object_stored(&entry.object))
            .await
            .unwrap();
        assert_eq!(held, None, "a fresh state's object is not kept");
    }
    assert_eq!(stored(&carol, &space).await, before);

    let carol = reopen(carol, platform, &sealed).await;
    assert_eq!(stored(&carol, &space).await, before);
    let earlier = text(&carol, &space, &doc).await;
    assert!(!earlier.contains("alice"), "{earlier:?}");
    let (_, asked) = session(&carol, &bob, space, None, &honest).await;
    assert_eq!(asked, 1);
    assert_eq!(text(&carol, &space, &doc).await, whole);
    assert_eq!(stored(&carol, &space).await, before);
}

/// What a forged offer leaves of the other document, and of what Carol
/// stores, through the session and after a reopen: `forge` is made from
/// the setup, and `repaired` says whether the document asked for is. With
/// `reopened_first`, Carol reopens before the session too, so that the
/// objects she stores are read back by their IDs.
async fn other_untouched(
    filler: usize,
    forge: impl FnOnce(&Stranded) -> Box<dyn Fn(&mut SpaceSnapshot)>,
    repaired: bool,
    reopened_first: bool,
) {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let platform = Platform::memory().with_clock(clock.clone());
    let setup = stranded(&clock, &platform, filler).await;
    let forge = forge(&setup);
    let Stranded {
        bob,
        carol,
        sealed,
        space,
        doc,
        other,
        ..
    } = setup;
    carol.ingest(space, bob.events(&space).await).await.unwrap();
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    let other_before = text(&carol, &space, &other).await;
    assert!(other_before.starts_with("other\n"));
    let before = stored(&carol, &space).await;
    let carol = if reopened_first {
        let carol = reopen(carol, platform.clone(), &sealed).await;
        assert_eq!(text(&carol, &space, &other).await, other_before);
        carol
    } else {
        carol
    };
    let (_, asked) = session(&carol, &bob, space, None, &*forge).await;
    assert_eq!(asked, 1);
    let expected = if repaired {
        "bob\nbase\nalice\n"
    } else {
        "bob\nbase\n"
    };
    assert_eq!(text(&carol, &space, &doc).await, expected);
    assert_eq!(text(&carol, &space, &other).await, other_before);
    assert_eq!(stored(&carol, &space).await, before);
    if !repaired {
        // A true answer on a later session takes the place of what the
        // forged one left.
        let (_, asked) = session(&carol, &bob, space, None, &honest).await;
        assert_eq!(asked, 1);
        assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\nalice\n");
        assert_eq!(text(&carol, &space, &other).await, other_before);
        assert_eq!(stored(&carol, &space).await, before);
    }

    let carol = reopen(carol, platform, &sealed).await;
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    assert_eq!(text(&carol, &space, &other).await, other_before);
    assert_eq!(stored(&carol, &space).await, before);
}

/// The entry of `other` in Carol's admission snapshot, its object's
/// locator changed in its hash half: the ID of an object she holds, under a
/// locator that is not its own.
fn held_elsewhere(setup: &Stranded) -> StreamEntry {
    let mut entry = entries_of(&setup.admission, &setup.space)
        .into_iter()
        .find(|entry| entry.stream == setup.other.stream())
        .unwrap();
    entry.object[63] ^= 1;
    entry
}

/// A writer's answer carries, beside the entry asked for, an entry of
/// another document whose object has the ID of an object Carol holds,
/// with no covers. The entry asked for repairs the document; the other
/// changes nothing, and nothing of it is stored, whether the other
/// document's object is smaller than the offer or larger.
#[tokio::test]
async fn an_entry_for_a_stream_not_asked_for_sets_nothing() {
    for filler in [0, 40_000] {
        other_untouched(
            filler,
            |setup| {
                let mut extra = held_elsewhere(setup);
                extra.covers.clear();
                Box::new(move |snapshot: &mut SpaceSnapshot| snapshot.streams.push(extra.clone()))
            },
            true,
            false,
        )
        .await;
    }
}

/// A writer's answer carries Carol's own base as its base. It repairs the
/// document asked for, and sets no other, before or after a reopen.
#[tokio::test]
async fn an_offer_at_the_askers_base_sets_no_other_stream() {
    other_untouched(
        0,
        |setup| {
            let base = SpaceSnapshot::read(&setup.admission, &setup.space, &())
                .unwrap()
                .into_unverified()
                .base;
            Box::new(move |snapshot: &mut SpaceSnapshot| snapshot.base.clone_from(&base))
        },
        true,
        false,
    )
    .await;
}

/// A writer's entry for the document asked for names, as its object, an
/// object Carol holds, under its own locator or another with its ID, and
/// the object never arrives on the session: the document is not repaired,
/// and neither that object nor the document it holds is touched, through a
/// reopen before the session or after it, nor once a true answer repairs
/// the document on a later session.
#[tokio::test]
async fn an_entry_naming_a_held_object_changes_nothing() {
    for (own_locator, reopened_first) in [(true, false), (false, false), (false, true)] {
        other_untouched(
            0,
            |setup| {
                let mut victim = held_elsewhere(setup).object;
                if own_locator {
                    victim[63] ^= 1;
                }
                Box::new(move |snapshot: &mut SpaceSnapshot| {
                    for entry in &mut snapshot.streams {
                        entry.object = victim;
                    }
                })
            },
            false,
            reopened_first,
        )
        .await;
    }
}

/// Text that does not compress, `chars` long.
fn noise(chars: usize) -> String {
    let mut x: u64 = 0x1234_5678_9abc_def1;
    (0..chars)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b'!' + u8::try_from(x % 90).unwrap())
        })
        .collect()
}

fn chunk_messages(space: EventId, parts: Vec<crate::snapshots::ObjectPart>) -> Vec<SyncMessage> {
    parts
        .into_iter()
        .map(|part| SyncMessage {
            space,
            message: Message::ObjectChunks {
                locator: part.locator,
                header: part.header,
                index: part.index,
                chunk: part.chunk,
            },
        })
        .collect()
}

/// Bob's entry for the document asked for names, as its object, a space
/// snapshot he signed with no stream entry, sealed under the current
/// state, and he sends its chunks; the entry's key reference is `key`, or
/// the true one. Carol never loads it and stores nothing of it, so after
/// two reopens she still starts from her own admission snapshot, and the
/// other document reads as before.
async fn a_crafted_object(key: Option<Vec<u8>>) {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let platform = Platform::memory().with_clock(clock.clone());
    let Stranded {
        bob,
        carol,
        sealed,
        space,
        doc,
        other,
        ..
    } = stranded(&clock, &platform, 2_000).await;
    carol.ingest(space, bob.events(&space).await).await.unwrap();
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    let other_before = text(&carol, &space, &other).await;
    let before = stored(&carol, &space).await;
    let adopted = carol
        .read(&space, |r| r.adopted_snapshot().copied())
        .await
        .unwrap();

    let mut carol_session = SyncSession::new(space);
    let mut bob_session = SyncSession::new(space);
    let mut to_bob = carol.sync_start(&mut carol_session).await.unwrap();
    let mut to_carol = bob.sync_start(&mut bob_session).await.unwrap();
    let mut asked = 0;
    for _ in 0..256 {
        if to_bob.is_empty() && to_carol.is_empty() {
            break;
        }
        for message in std::mem::take(&mut to_bob) {
            if let Message::SnapshotWant { streams } = &message.message {
                asked += 1;
                let named = streams.iter().copied().collect();
                let made = bob.fresh_states(&space, &named).await.unwrap().unwrap();
                let mut answer = SpaceSnapshot::read(&made.signed, &space, &())
                    .unwrap()
                    .into_unverified();
                let mut inner = answer.clone();
                inner.streams.clear();
                let inner = inner.sign(bob.signer()).unwrap();
                let object = {
                    let state = bob.lock().await;
                    let (reference, key) = bob.sealing(&state, &space).unwrap();
                    frasil_units::objects::seal_object(&space, &key, &reference, &inner).unwrap()
                };
                for entry in &mut answer.streams {
                    entry.object = object.locator;
                    if let Some(key) = &key {
                        entry.key.clone_from(key);
                    }
                }
                to_carol.push(SyncMessage {
                    space,
                    message: Message::SnapshotOffer {
                        snapshot: answer.sign(bob.signer()).unwrap(),
                    },
                });
                to_carol.extend(chunk_messages(
                    space,
                    crate::objects::parts_of(&object.locator, &object.bytes).unwrap(),
                ));
                continue;
            }
            to_carol.extend(deliver(&bob, &mut bob_session, &carol, vec![message]).await);
            assert_eq!(stored(&carol, &space).await, before);
        }
        for message in std::mem::take(&mut to_carol) {
            to_bob.extend(deliver(&carol, &mut carol_session, &bob, vec![message]).await);
            assert_eq!(stored(&carol, &space).await, before);
        }
    }
    assert_eq!(asked, 1);
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    assert_eq!(text(&carol, &space, &other).await, other_before);
    drop(carol_session);
    assert_eq!(stored(&carol, &space).await, before);
    let mut carol = carol;
    for _ in 0..2 {
        carol = reopen(carol, platform.clone(), &sealed).await;
        assert_eq!(stored(&carol, &space).await, before);
        assert_eq!(
            carol
                .read(&space, |r| r.adopted_snapshot().copied())
                .await
                .unwrap(),
            adopted
        );
        assert_eq!(text(&carol, &space, &other).await, other_before);
        assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    }
}

/// [`a_crafted_object`] under a key reference of a rotation Carol does not
/// hold, under one that does not decode, and under the true one.
#[tokio::test]
async fn a_crafted_object_is_never_stored() {
    let unknown = frasil_keys::RotationSet::single(EventId([0x5a; 32])).encode();
    for key in [Some(unknown), Some(vec![0xff, 0x00, 0x01]), None] {
        a_crafted_object(key).await;
    }
}

/// Bob's fresh state of the document takes two chunks, and only the first
/// reaches Carol before the session ends; with `reopened`, she reopens.
/// Nothing of it is stored at any point, and the next session with Bob,
/// whose state is the same, repairs the document with one ask.
async fn an_interrupted_transfer(reopened: bool) {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let platform = Platform::memory().with_clock(clock.clone());
    let Stranded {
        bob,
        carol,
        sealed,
        space,
        doc,
        ..
    } = stranded(&clock, &platform, 0).await;
    for _ in 0..8 {
        edit(&bob, space, &doc, &format!("{}\n", noise(200_000)), true).await;
    }
    carol.ingest(space, bob.events(&space).await).await.unwrap();
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    let before = stored(&carol, &space).await;
    let whole = text(&bob, &space, &doc).await;

    let mut chunks = 0;
    {
        let mut carol_session = SyncSession::new(space);
        let mut bob_session = SyncSession::new(space);
        let mut to_bob = carol.sync_start(&mut carol_session).await.unwrap();
        let mut to_carol = bob.sync_start(&mut bob_session).await.unwrap();
        for _ in 0..256 {
            if to_bob.is_empty() && to_carol.is_empty() {
                break;
            }
            to_carol
                .extend(deliver(&bob, &mut bob_session, &carol, std::mem::take(&mut to_bob)).await);
            let arriving: Vec<SyncMessage> = std::mem::take(&mut to_carol)
                .into_iter()
                .filter(|m| match m.message {
                    Message::ObjectChunks { .. } => {
                        chunks += 1;
                        chunks == 1
                    }
                    _ => true,
                })
                .collect();
            to_bob = deliver(&carol, &mut carol_session, &bob, arriving).await;
            assert_eq!(stored(&carol, &space).await, before);
        }
    }
    assert!(chunks >= 2, "the state takes two chunks");
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    assert_eq!(stored(&carol, &space).await, before);
    let carol = if reopened {
        let carol = reopen(carol, platform, &sealed).await;
        assert_eq!(stored(&carol, &space).await, before);
        carol
    } else {
        carol
    };
    let (_, asked) = session(&carol, &bob, space, None, &honest).await;
    assert_eq!(asked, 1);
    assert_eq!(text(&carol, &space, &doc).await, whole);
    assert_eq!(stored(&carol, &space).await, before);
}

#[tokio::test]
async fn an_interrupted_transfer_leaves_nothing_and_is_retried() {
    an_interrupted_transfer(false).await;
}

#[tokio::test]
async fn an_interrupted_transfer_leaves_nothing_through_a_reopen() {
    an_interrupted_transfer(true).await;
}

/// Carol already stores an object byte for byte the one Bob's honest
/// answer names. The answer is taken and repairs the document, and the
/// store is as it was.
#[tokio::test]
async fn an_answer_identical_to_a_held_object_is_taken() {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let platform = Platform::memory().with_clock(clock.clone());
    let Stranded {
        bob,
        carol,
        space,
        doc,
        ..
    } = stranded(&clock, &platform, 0).await;
    carol.ingest(space, bob.events(&space).await).await.unwrap();
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\n");
    let named = BTreeSet::from([doc.stream()]);
    let made = bob.fresh_states(&space, &named).await.unwrap().unwrap();
    {
        let mut state = carol.lock().await;
        let parts = made.parts();
        Engine::keep_parts_in(&mut state, space, &parts.iter().collect::<Vec<_>>())
            .await
            .unwrap();
    }
    let before = stored(&carol, &space).await;
    let object = entries_of(&made.signed, &space)[0].object;
    assert!(before.contains(&crate::replica::object_id(&object)));
    let (offered, asked) = session(&carol, &bob, space, None, &honest).await;
    assert_eq!(asked, 1);
    assert_eq!(offered[0].object, object);
    assert_eq!(text(&carol, &space, &doc).await, "bob\nbase\nalice\n");
    assert_eq!(stored(&carol, &space).await, before);
}
