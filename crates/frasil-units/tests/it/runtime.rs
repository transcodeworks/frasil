//! The replica side of the adapter interface (units.md, sections 3.6, 3.8
//! and 3.17), over the built-in adapters with real content: a snapshot's
//! cover counts as held, and every unit of the cover the state does not
//! include is handed back, so that a stream over a snapshot judges as a
//! rebuild from the units does. And units.md's reading of a unit for the
//! roster (section 3.2, steps 11 to 14).

use crate::common;

use common::*;
use frasil_adapter::{Adapter, Capabilities, Context, EventId, Outcome, Role, StreamUnit};
use frasil_adapter_loro::write::Writer;
use frasil_adapter_loro::{Content, Incarnation, Loro, LoroClass};
use frasil_adapter_records::{Changeset, Op, Records};
use frasil_base::ErrorClass;
use frasil_base::errors::Class;
use frasil_keys::RotationSet;
use frasil_keys::reference::{Lookup, RotationLog};
use frasil_space::{Keyring, UnitBodies, UnitBody};
use frasil_units::runtime::{Base, Stream, VerdictChange};
use frasil_units::unit::{KeyringKeys, UnitReader};
use loro::LoroDoc;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

const SPACE: [u8; 32] = [0x5a; 32];
const STREAM: [u8; 16] = [0x57; 16];

fn incarnation(author: u8, s: u64) -> Incarnation {
    Incarnation {
        space: SPACE,
        stream: STREAM,
        author: [author; 32],
        incarnation: s,
    }
}

/// A unit of `author` at `seq` and `height`, named `id`.
fn unit(id: u8, author: u8, seq: u64, height: u64, content: Vec<u8>, valid: bool) -> StreamUnit {
    StreamUnit {
        context: Context::new(
            SPACE,
            STREAM,
            [id; 32],
            [author; 32],
            seq,
            height,
            Role::Log,
        )
        .with_capabilities(Capabilities::none()),
        content,
        valid,
    }
}

fn edit(doc: &LoroDoc, author: u8, s: u64, text: &str) -> Vec<u8> {
    let mut writer = Writer::new(doc, incarnation(author, s)).unwrap();
    let length = doc.get_text("t").len_unicode();
    doc.get_text("t").insert(length, text).unwrap();
    writer.edit(doc).unwrap().unwrap().encode()
}

fn ids(units: &[&StreamUnit]) -> BTreeSet<EventId> {
    units.iter().map(|unit| unit.context.event_id).collect()
}

#[test]
fn a_refused_unit_of_the_cover_still_counts_over_the_snapshot() {
    // Alice's first edit, refused by the write rule, and a later edit of
    // hers that reuses its counters (adapter-loro.md, section 3.2, step 6).
    let first = unit(1, 1, 1, 1, edit(&LoroDoc::new(), 1, 1, "hello"), false);
    let again = unit(2, 1, 2, 3, edit(&LoroDoc::new(), 1, 1, "world"), true);
    let loro = Loro::new();

    // A full rebuild refuses the later edit.
    let mut full = Stream::new(Loro::new());
    full.receive(first.clone());
    full.receive(again.clone());
    assert_eq!(
        full.outcome(&again.context.event_id),
        Some(&Outcome::Refused(LoroClass::LoroOverlap))
    );

    // A snapshot whose cover is the first edit, which the compactor
    // refused: its state does not include it, so it is excluded.
    let compaction = loro.compact(&loro.rebuild(None, std::slice::from_ref(&first)).unwrap());
    assert!(!compaction.included.contains(&first.context.event_id));
    let base = Base {
        supersedes: Vec::new(),
        state: compaction.state,
        cover: ids(&[&first]),
        excluded: ids(&[&first]),
    };

    // The runtime hands the excluded unit back: the later edit is refused
    // over the snapshot as in the full rebuild.
    let mut over = Stream::new(Loro::new());
    over.receive(first.clone());
    over.receive(again.clone());
    over.use_snapshot(base.clone()).unwrap();
    assert_eq!(
        over.outcome(&again.context.event_id),
        Some(&Outcome::Refused(LoroClass::LoroOverlap))
    );
    assert_eq!(
        over.outcome(&first.context.event_id),
        Some(&Outcome::Counted)
    );

    // A replica that did not hand it back would apply the later edit.
    let mut state = loro.load(&base.state).unwrap();
    assert_eq!(loro.receive(&mut state, &again), Outcome::Applied);
}

#[test]
fn a_snapshots_cover_counts_as_held() {
    // Bob suggests; Alice accepts inside the cover, and dismisses after it.
    let loro = Loro::new();
    let main = LoroDoc::new();
    let first = unit(1, 1, 1, 1, edit(&main, 1, 1, "base"), true);
    let fork = main.fork();
    let mut bob = Writer::new(&fork, incarnation(2, 2)).unwrap();
    fork.get_text("t").insert(4, "?").unwrap();
    let suggestion = StreamUnit {
        content: bob.suggestion(&fork).unwrap().unwrap().encode(),
        ..unit(2, 2, 2, 2, Vec::new(), true)
    };
    let accept = unit(3, 1, 2, 3, Content::accept([[2; 32]]).encode(), true);
    let dismiss = unit(4, 1, 3, 4, Content::dismiss([[2; 32]]).encode(), true);
    let cover = [&first, &suggestion, &accept];
    let compaction = loro.compact(
        &loro
            .rebuild(None, &[first.clone(), suggestion.clone(), accept.clone()])
            .unwrap(),
    );
    assert_eq!(compaction.included, ids(&cover));
    let base = Base {
        supersedes: Vec::new(),
        state: compaction.state,
        cover: ids(&cover),
        excluded: BTreeSet::new(),
    };

    let mut over = Stream::new(Loro::new());
    over.use_snapshot(base.clone()).unwrap();
    for unit in [&first, &suggestion, &accept] {
        // Units the state includes are kept, never handed over again.
        assert_eq!(over.receive((*unit).clone()), None);
    }
    assert_eq!(over.receive(dismiss.clone()), Some(Outcome::Applied));
    assert!(loro.held(over.state()).is_empty());
    assert_eq!(over.state().doc().get_text("t").to_string(), "base?");

    // Without the cover marked as held, the dismiss would wait.
    let mut state = loro.load(&base.state).unwrap();
    assert_eq!(
        loro.receive(&mut state, &dismiss),
        Outcome::Waiting(LoroClass::TargetNotHeld)
    );
}

/// units.md, 3.8 Rebuilds, "A document behind its base", "When it drops a
/// state": a stream that stood on the state of a space snapshot's stream
/// entry builds on it again when the snapshot in use is dropped, never on
/// nothing; one that never stood on such a state rebuilds from its units.
#[test]
fn a_dropped_snapshot_falls_back_to_the_entry_state() {
    let loro = Loro::new();
    let main = LoroDoc::new();
    let first = unit(1, 1, 1, 1, edit(&main, 1, 1, "a"), true);
    let second = unit(2, 2, 1, 2, edit(&main, 2, 1, "b"), true);
    let text = |stream: &Stream<Loro>| stream.state().doc().get_text("t").to_string();
    let at_first = loro.rebuild(None, std::slice::from_ref(&first)).unwrap();
    let entry = Base {
        supersedes: Vec::new(),
        state: loro.export_history_free(&at_first).unwrap(),
        cover: ids(&[&first]),
        excluded: BTreeSet::new(),
    };

    // A newcomer's stream over its entry, then over a compaction made
    // over that export.
    let mut newcomer = Stream::new(Loro::new());
    newcomer.use_entry(entry.clone()).unwrap();
    newcomer.receive(second.clone());
    assert_eq!(text(&newcomer), "ab");
    let compaction = Base {
        supersedes: Vec::new(),
        state: loro.compact(newcomer.state()).state,
        cover: ids(&[&first, &second]),
        excluded: BTreeSet::new(),
    };
    newcomer.use_snapshot(compaction.clone()).unwrap();
    assert_eq!(newcomer.base(), Some(&compaction));
    assert_eq!(
        newcomer.set_valid(&second.context.event_id, false),
        VerdictChange::InsideSnapshot
    );
    newcomer.fall_back();
    assert_eq!(newcomer.base(), Some(&entry));
    assert_eq!(text(&newcomer), "a");
    assert_eq!(
        newcomer.outcome(&second.context.event_id),
        Some(&Outcome::Counted)
    );
    // Over the entry itself, a fall back builds on it again.
    newcomer.fall_back();
    assert_eq!(newcomer.base(), Some(&entry));
    // Dropping the snapshot drops the entry too.
    newcomer.drop_snapshot();
    newcomer.fall_back();
    assert!(newcomer.base().is_none());

    // A stream that holds the whole past rebuilds from its units.
    let mut whole = Stream::new(Loro::new());
    whole.receive(first.clone());
    whole.receive(second.clone());
    let both = loro
        .rebuild(None, &[first.clone(), second.clone()])
        .unwrap();
    whole
        .use_snapshot(Base {
            supersedes: Vec::new(),
            state: loro.compact(&both).state,
            cover: ids(&[&first, &second]),
            excluded: BTreeSet::new(),
        })
        .unwrap();
    assert_eq!(
        whole.set_valid(&second.context.event_id, false),
        VerdictChange::InsideSnapshot
    );
    whole.fall_back();
    assert!(whole.base().is_none());
    assert_eq!(text(&whole), "a");
}

/// units.md, 3.8 Rebuilds, "A document behind its base", "When it drops a
/// state": a stream takes one fresh state after another, each for an edit
/// written beside the one before. It keeps its entry's export and no
/// earlier fresh state: when a unit inside the last is refused, it falls
/// back to its entry, and is behind its base. While a compaction made over
/// the last fresh state is in use, it keeps that fresh state too, and
/// falls back to it when the compaction is dropped.
#[test]
fn a_stream_keeps_its_entry_and_its_last_fresh_state_only() {
    const ROUNDS: u8 = 6;
    let loro = Loro::new();
    let main = LoroDoc::new();
    let text = |stream: &Stream<Loro>| stream.state().doc().get_text("t").to_string();
    let whole = |units: &[StreamUnit]| -> Base {
        let state = loro.rebuild(None, units).unwrap();
        Base {
            supersedes: Vec::new(),
            state: loro.export_history_free(&state).unwrap(),
            cover: units.iter().map(|unit| unit.context.event_id).collect(),
            excluded: BTreeSet::new(),
        }
    };
    // Alice writes `a`; a fork of hers is where the first edit beside the
    // entry's cut is written; she then writes `b`, and the entry is cut.
    let mut units = vec![unit(1, 1, 1, 1, edit(&main, 1, 1, "a"), true)];
    let mut beside = main.fork();
    units.push(unit(2, 1, 2, 2, edit(&main, 1, 2, "b"), true));
    let entry = whole(&units);
    let mut stream = Stream::new(Loro::new());
    stream.use_entry(entry.clone()).unwrap();
    assert_eq!(text(&stream), "ab");

    // Each round: an edit written beside the state in use arrives, and a
    // fresh state cut after it and after one more edit of Alice's is
    // taken. The next edit beside it is written from before that edit.
    let mut next = 3;
    let mut last = None;
    for round in 1..=ROUNDS {
        let content = edit(&beside, 2, u64::from(round), "g");
        let gus = unit(next, 2, u64::from(round), u64::from(next), content, true);
        main.import(&beside.export(loro::ExportMode::all_updates()).unwrap())
            .unwrap();
        next += 1;
        stream.receive(gus.clone());
        assert!(stream.behind_base().contains(&gus.context.event_id));
        beside = main.fork();
        let alice = unit(
            next,
            1,
            u64::from(next),
            u64::from(next),
            edit(&main, 1, u64::from(next), "a"),
            true,
        );
        next += 1;
        units.push(gus);
        units.push(alice.clone());
        let fresh = whole(&units);
        assert!(stream.take_fresh_state(fresh.clone(), false));
        assert!(stream.behind_base().is_empty());
        last = Some((fresh, alice));
    }
    let (last, alice) = last.unwrap();
    assert_eq!(stream.base(), Some(&last));
    let read = text(&stream);

    // A compaction made over the last fresh state, of an edit after it.
    let after = unit(
        next,
        1,
        u64::from(next),
        u64::from(next),
        edit(&main, 1, u64::from(next), "z"),
        true,
    );
    assert_eq!(stream.receive(after.clone()), Some(Outcome::Applied));
    let mut cover = last.cover.clone();
    cover.insert(after.context.event_id);
    let compaction = Base {
        supersedes: Vec::new(),
        state: loro.compact(stream.state()).state,
        cover,
        excluded: BTreeSet::new(),
    };
    stream.use_snapshot(compaction).unwrap();
    assert_eq!(
        stream.set_valid(&after.context.event_id, false),
        VerdictChange::InsideSnapshot
    );
    stream.fall_back();
    assert_eq!(stream.base(), Some(&last));
    assert_eq!(text(&stream), read);

    // Alice's last edit, inside the last fresh state only, is refused: no
    // earlier fresh state was kept, so the stream falls back to its entry.
    assert_eq!(stream.receive(alice.clone()), None);
    assert_eq!(
        stream.set_valid(&alice.context.event_id, false),
        VerdictChange::InsideSnapshot
    );
    stream.fall_back();
    assert_eq!(stream.base(), Some(&entry));
    assert_eq!(text(&stream), "ab");
    assert!(!stream.behind_base().is_empty());
}

#[test]
fn verdict_changes_rebuild_the_stream() {
    let records = Records::new();
    let insert =
        |clock, row: &[u8]| Changeset::new(clock, vec![Op::insert_row("t", row.to_vec())]).encode();
    let a = unit(1, 1, 1, 1, insert(1, b"a"), true);
    let b = unit(2, 2, 1, 2, insert(2, b"b"), true);
    let mut stream = Stream::new(records);
    stream.receive(b.clone());
    assert_eq!(
        stream.outcome(&b.context.event_id).map(Outcome::is_applied),
        Some(false)
    );
    stream.receive(a.clone());
    assert!(stream.outcome(&b.context.event_id).unwrap().is_applied());

    // A removal learned late refuses a: rebuild once the batch is done.
    assert_eq!(
        stream.set_valid(&a.context.event_id, false),
        VerdictChange::Rebuild
    );
    assert_eq!(
        stream.set_valid(&a.context.event_id, false),
        VerdictChange::None
    );
    stream.rebuild().unwrap();
    assert_eq!(stream.outcome(&a.context.event_id), Some(&Outcome::Counted));
    // Its clock still counts, so b stays admitted.
    assert!(stream.outcome(&b.context.event_id).unwrap().is_applied());

    // Over a snapshot that includes b, refusing b is inside the snapshot.
    let compaction = Records::new().compact(stream.state());
    let mut over = Stream::new(Records::new());
    over.receive(a.clone());
    over.receive(b.clone());
    over.set_valid(&a.context.event_id, false);
    over.use_snapshot(Base {
        supersedes: Vec::new(),
        state: compaction.state,
        cover: ids(&[&a, &b]),
        excluded: ids(&[&a]),
    })
    .unwrap();
    assert_eq!(
        over.set_valid(&b.context.event_id, false),
        VerdictChange::InsideSnapshot
    );
    over.drop_snapshot();
    assert!(over.base().is_none());
    assert_eq!(over.outcome(&b.context.event_id), Some(&Outcome::Counted));
    // A state that does not load leaves the stream as it was.
    assert!(
        over.use_snapshot(Base {
            supersedes: Vec::new(),
            state: b"not a state".to_vec(),
            cover: BTreeSet::new(),
            excluded: BTreeSet::new(),
        })
        .is_err()
    );
    assert!(over.base().is_none());
}

/// A log in which every ID is a rotation, and none precedes another.
struct Rotations;

impl RotationLog for Rotations {
    fn lookup(&self, id: &frasil_events::EventId) -> Lookup {
        if id.0 == [0xee; 32] {
            Lookup::Missing
        } else {
            Lookup::Rotation
        }
    }

    fn precedes(&self, _: &frasil_events::EventId, _: &frasil_events::EventId) -> bool {
        false
    }
}

#[test]
fn the_roster_reads_units_through_the_keys_held() {
    let units = family("units");
    let plain = frasil_events::decode(&bytes(&units[0]["signed"])).unwrap();
    let resubmission = frasil_events::decode(&bytes(&units[5]["signed"])).unwrap();
    let (rotation_a, key_a) = rotation("A");
    let read = |keyring: &Keyring, event| {
        let keys = KeyringKeys {
            keyring,
            log: &Rotations,
        };
        UnitReader {
            keys: &keys,
            system: Some(system()),
        }
        .open(event)
    };

    let mut keyring = Keyring::default();
    assert_eq!(
        read(&keyring, &plain),
        UnitBody::Held(ErrorClass::Sealed.into())
    );
    keyring.rotations.insert(rotation_a, Zeroizing::new(key_a));
    assert_eq!(read(&keyring, &plain), UnitBody::Opened(Vec::new()));
    let UnitBody::Opened(refs) = read(&keyring, &resubmission) else {
        panic!("the re-submission opens");
    };
    assert_eq!(refs.len(), 1);

    // A wrong key derived from checked rotation keys: BadSeal, void.
    let mut wrong = Keyring::default();
    wrong.rotations.insert(rotation_a, Zeroizing::new([7; 32]));
    let UnitBody::Void(class) = read(&wrong, &plain) else {
        panic!("a bad seal voids the unit");
    };
    assert_eq!(class.name(), "BadSeal");
    // The same under a provisional key: held, Sealed.
    let mut provisional = Keyring::default();
    provisional
        .states
        .insert(RotationSet::single(rotation_a), Zeroizing::new([7; 32]));
    assert_eq!(
        read(&provisional, &plain),
        UnitBody::Held(ErrorClass::Sealed.into())
    );
}

#[test]
fn a_missing_rotation_holds_the_unit_pending() {
    use frasil_units::body::KeyReference;
    use frasil_units::unit::UnitKeys;
    let keyring = Keyring::default();
    let keys = KeyringKeys {
        keyring: &keyring,
        log: &Rotations,
    };
    let reference = KeyReference::Set(RotationSet::single(frasil_events::EventId([0xee; 32])));
    let class = keys.key(&space(), &reference).unwrap_err();
    assert_eq!(class.name(), "Pending");
}
