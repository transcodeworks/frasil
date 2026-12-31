//! roster.json's `checkpoints`, `record_forms` (roster.md, 2.8 The
//! checkpoint record, "The two forms" and "Slot entries"; 3.8, "A lowering
//! without a slot"; 3.15.2 A checkpoint's validity): in a space with an
//! administrator skeleton, how each checkpoint's record reads, the record
//! a replica derives from its past in that record's form, byte for byte,
//! its cut's standing entries as that replica gives them, each
//! checkpoint's verdict, the verdicts of the roster events a history names
//! and the chain in effect, at a replica that checks twins and kept
//! everything.

use crate::common;

use common::space::{Fixture, StandIn};
use common::{bytes, family, text};
use frasil_base::errors::Class;
use frasil_events::{EventId, Log, Stub};
use frasil_space::{
    CheckpointInputs, Checkpointed, Kept, KeyEventChecks, Limits, Options, OtherLogs, RecordForm,
    Status, Twins,
};
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};

fn show(status: &Status) -> String {
    match status {
        Status::Valid(_) => "valid".into(),
        Status::Void { class, .. } => class.name().to_owned(),
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether a history's records are those its authors derive: then every
/// record that reads is the one a replica derives, whatever the verdict;
/// else only a valid checkpoint's, and a `BadCheckpoint` one's is not.
#[derive(Clone, Copy, PartialEq)]
enum Records {
    Derived,
    Changed,
}

/// One history: each checkpoint's record read, derived from its past in
/// its own form naming the predecessor it names, and its standing entries,
/// against the vector; then the verdicts and the chain over every event.
fn replay(name: &str, case: &Json, records: Records) {
    let fixture = Fixture::new(text(case, "history_prefix"), &case["events"]);
    let others = OtherLogs::none();
    let options = Options {
        keys: &fixture.keys,
        limits: Limits::PROTOCOL,
        others: &others,
        units: &StandIn,
        twins: Twins::Skeleton,
        key_checks: KeyEventChecks::Context,
        notices: None,
    };
    let envelopes = BTreeMap::<EventId, frasil_events::Event>::new();
    let mut objects = BTreeMap::<EventId, Vec<u8>>::new();
    let checkpoints = case["checkpoints"].as_array().expect("checkpoints");
    for checkpoint in checkpoints {
        let label = format!("{name}: {}", text(checkpoint, "checkpoint"));
        let c = fixture.id(text(checkpoint, "checkpoint"));
        let want = bytes(checkpoint, "record");
        let verdict = text(checkpoint, "verdict");
        let read = frasil_space::Record::read(&want);
        let class = match &read {
            Ok(_) => "valid".to_owned(),
            Err(class) => class.name().to_owned(),
        };
        assert_eq!(class, text(checkpoint, "read"), "{label}: the reading");
        let Ok(read) = read else {
            objects.insert(c, want);
            continue;
        };
        let author = |id: EventId| *fixture.log.event(id).expect("held").author();
        let cut = fixture.id(text(checkpoint, "cut"));
        let form = RecordForm {
            uses: read.uses.clone(),
            claim: Some((author(c), author(cut))),
        };
        let judge = Checkpointed::new(
            CheckpointInputs {
                log: &fixture.log,
                options,
                objects: &objects,
                envelopes: &envelopes,
                slots: None,
            },
            None,
        );
        let past = fixture.log.past(c);
        let record = judge
            .record_naming_in(&past, read.previous, &form)
            .unwrap_or_else(|| panic!("{label}: the record of its past"));
        if records == Records::Derived || verdict == "valid" {
            assert_eq!(hex(&record.encode()), hex(&want), "{label}: the record");
        } else if verdict == "BadCheckpoint" {
            assert_ne!(record.encode(), want, "{label}: the record");
        }
        if let Some(rows) = checkpoint["standing"].as_array()
            && (records == Records::Derived || verdict == "valid")
        {
            let standing: BTreeSet<(String, u64, String, u64, u64)> = judge
                .standing_naming_in(&past, read.previous, &form)
                .unwrap_or_else(|| panic!("{label}: the standing entries"))
                .iter()
                .map(|entry| {
                    (
                        hex(&entry.slot.reference.commitment),
                        u64::from(entry.slot.reference.index),
                        fixture
                            .event_names
                            .get(&entry.slot.maker)
                            .cloned()
                            .unwrap_or_else(|| hex(&entry.slot.maker.0)),
                        entry.order,
                        entry.dormant,
                    )
                })
                .collect();
            let named: BTreeSet<(String, u64, String, u64, u64)> = rows
                .iter()
                .map(|row| {
                    (
                        row[0].as_str().unwrap().to_owned(),
                        row[1].as_u64().unwrap(),
                        row[2].as_str().unwrap().to_owned(),
                        row[3].as_u64().unwrap(),
                        row[4].as_u64().unwrap(),
                    )
                })
                .collect();
            assert_eq!(standing, named, "{label}: the standing entries");
        }
        objects.insert(c, want);
    }
    let judge = Checkpointed::new(
        CheckpointInputs {
            log: &fixture.log,
            options,
            objects: &objects,
            envelopes: &envelopes,
            slots: None,
        },
        None,
    );
    let all: BTreeSet<EventId> = fixture.log.canonical().into_iter().collect();
    for checkpoint in checkpoints {
        let c = fixture.id(text(checkpoint, "checkpoint"));
        assert_eq!(
            show(&judge.validity(c)),
            text(checkpoint, "verdict"),
            "{name}: the verdict of {}",
            text(checkpoint, "checkpoint")
        );
    }
    let judged = judge.judge(&all);
    if let Some(verdicts) = case["verdicts"].as_object() {
        for (what, want) in verdicts {
            let event = text(want, "event");
            assert_eq!(
                show(&judged.statuses[&fixture.id(event)]),
                text(want, "verdict"),
                "{name}: the verdict of {what}, {event}"
            );
        }
    }
    let chain: Vec<&str> = judged
        .chain
        .iter()
        .map(|c| fixture.event_names[c].as_str())
        .collect();
    let want: Vec<&str> = case["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap())
        .collect();
    assert_eq!(chain, want, "{name}: the chain");
}

/// The first form with a predecessor gives each administrator the `slot`
/// entry the predecessor's record gives it, unchanged, and its cut no
/// standing entry for a member it hears: an administrator admitted after
/// the predecessor has none, and the checkpoint is valid; one whose slot
/// was enrolled, or which was lowered and raised again, after the
/// predecessor keeps the predecessor's entry, which its cut does not carry
/// (`BadTwin`).
#[test]
fn the_first_form_gives_the_predecessors_slot_entries() {
    let case = &family("checkpoints")["record_forms"]["first_form"];
    for (name, scene) in case.as_object().expect("scenes") {
        replay(name, scene, Records::Derived);
    }
}

/// The second form with feature 4 reads the skeleton after the
/// predecessor's cut: an administrator admitted, enrolled, lowered and
/// raised again, or heard after the predecessor has the entry, or the
/// standing entry, that skeleton gives, and each checkpoint is valid; a
/// dormant administrator granted after the predecessor votes as a recovery
/// member there.
#[test]
fn the_second_form_reads_the_skeleton_after_the_predecessors_cut() {
    let case = &family("checkpoints")["record_forms"]["second_form"];
    for (name, scene) in case.as_object().expect("scenes") {
        replay(name, scene, Records::Derived);
    }
}

/// "An author with no slot": the author, which its predecessor's record
/// gives no entry, has the slot of the predecessor's cut that no entry
/// names, whose pseudonym signs its cut, at its rank; one signed by another
/// pseudonym, naming a slot an entry names, of another rank, or out after
/// the predecessor gives it none.
#[test]
fn an_author_with_no_slot_has_the_unnamed_slot_its_cut_is_signed_from() {
    let case = &family("checkpoints")["record_forms"]["author_with_no_slot"];
    for (name, history) in case.as_object().expect("cases") {
        replay(name, history, Records::Changed);
    }
}

/// "A lowering without a slot": in a world whose record uses feature 4, a
/// lowering of a device for which the world holds no slot needs no twin,
/// and naming one is `UnexpectedTwin`; in a first-form world it needs one.
#[test]
fn a_lowering_without_a_slot_needs_no_twin_in_the_second_form() {
    let case = &family("checkpoints")["record_forms"]["lowering_without_slot"];
    for (name, history) in case.as_object().expect("cases") {
        replay(name, history, Records::Derived);
    }
}

/// "The two forms": what each form refuses (`Malformed`, the checkpoint
/// `BadCheckpoint`), and a feature number whose use in a record this
/// implementation does not define holding the record (`ExtensionRequired`).
#[test]
fn a_record_in_either_form_refuses_what_the_forms_refuse() {
    let case = &family("checkpoints")["record_forms"]["refused"];
    for (name, history) in case.as_object().expect("cases") {
        replay(name, history, Records::Changed);
    }
}

/// A removal in the world of a second-form checkpoint that waits for the
/// removed administrator excuses it, and the device is granted again.
#[test]
fn a_removal_in_a_second_form_world_excuses_the_removed_slot() {
    let case = &family("checkpoints")["record_forms"]["removal"];
    for (name, history) in case.as_object().expect("cases") {
        replay(name, history, Records::Derived);
    }
}

/// The log of a replica that holds only `held` and the genesis: each other
/// parent stands as a stub, or, for a newcomer that starts from a
/// checkpoint (roster.md, 3.15.6), counts as dropped.
fn kept_log(full: &Log, held: &BTreeSet<EventId>, newcomer: bool) -> Log {
    let mut log = Log::new(full.genesis().clone()).unwrap();
    let mut order: Vec<(u64, EventId)> = held
        .iter()
        .map(|&id| (full.height(id).unwrap(), id))
        .collect();
    order.sort_unstable();
    for &(_, id) in &order {
        let event = full.event(id).unwrap();
        for &parent in event.parents() {
            if parent == full.id() || held.contains(&parent) || log.stub(parent).is_some() {
                continue;
            }
            let forgotten = full.event(parent).unwrap();
            if newcomer {
                log.mark_dropped_at(parent, full.height(parent).unwrap());
            } else {
                log.add_stub(Stub {
                    id: parent,
                    author: *forgotten.author(),
                    seq: forgotten.seq(),
                    height: full.height(parent).unwrap(),
                    kind: forgotten.kind(),
                    cuts: frasil_events::cuts::Cuts::of(forgotten),
                });
            }
        }
        log.place(event.clone()).unwrap();
    }
    log
}

/// A replica that forgot under a second-form checkpoint in effect, and a
/// newcomer that starts from it, holding the checkpoint, its cut, the roots
/// and enrolments its cut names and what follows it (roster.md, 3.15.6),
/// agree with one that kept everything on every event they hold and on the
/// chain from the checkpoint.
#[test]
fn replicas_that_forgot_or_joined_under_a_second_form_checkpoint_agree() {
    let histories = [
        ("second_form", "recovery"),
        ("lowering_without_slot", "second_form_no_twin"),
        ("lowering_without_slot", "second_form_twin"),
        ("removal", "second_form"),
    ];
    for (group, name) in histories {
        agree_from(group, name, None);
    }
}

/// "An author with no slot": a replica that forgot under the predecessor
/// of the checkpoint whose author takes its slot back, in effect, and a
/// newcomer that starts from that predecessor, agree with one that kept
/// everything on that checkpoint, valid, and on every event after the
/// predecessor, also where the predecessor's cut carries the slot with no
/// pseudonym and the skeleton after it enrols the one that signs the
/// checkpoint's cut.
#[test]
fn replicas_that_forgot_or_joined_under_the_predecessor_agree_on_an_author_with_no_slot() {
    for name in ["rightful", "enrolled_after_cut"] {
        agree_from("author_with_no_slot", name, Some("B checkpoints (3)"));
    }
}

/// The history `group`/`name` of `record_forms`, judged by a replica that
/// kept everything, then by one that forgot under the last checkpoint of
/// its chain, and by a newcomer that starts from it: they agree on the
/// chain from it, on each event after it they hold, and on the roster.
/// With `claimed`, a checkpoint after it whose author has no slot there,
/// each judges that checkpoint valid; without, the last checkpoint's
/// record uses feature 4.
fn agree_from(group: &str, name: &str, claimed: Option<&str>) {
    let family = &family("checkpoints")["record_forms"];
    let case = &family[group][name];
    let label = format!("{group}/{name}");
    let fixture = Fixture::new(text(case, "history_prefix"), &case["events"]);
    let others = OtherLogs::none();
    let options = Options {
        keys: &fixture.keys,
        limits: Limits::PROTOCOL,
        others: &others,
        units: &StandIn,
        twins: Twins::Skeleton,
        key_checks: KeyEventChecks::Context,
        notices: None,
    };
    let none = BTreeMap::<EventId, frasil_events::Event>::new();
    let objects: BTreeMap<EventId, Vec<u8>> = case["checkpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (fixture.id(text(c, "checkpoint")), bytes(c, "record")))
        .collect();
    let inputs = CheckpointInputs {
        log: &fixture.log,
        options,
        objects: &objects,
        envelopes: &none,
        slots: None,
    };
    let full = Checkpointed::new(inputs, None);
    let all: BTreeSet<EventId> = fixture.log.canonical().into_iter().collect();
    let judged = full.judge(&all);
    let kept = *judged.chain.last().expect("a checkpoint in effect");
    let record = full.record(kept).expect("its record");
    let claimed = claimed.map(|claimed| fixture.id(claimed));
    if let Some(claimed) = claimed {
        assert!(judged.statuses[&claimed].is_valid(), "{label}");
        assert!(fixture.log.past(claimed).contains(&kept), "{label}");
    } else {
        assert!(
            record.uses(frasil_space::checkpoint_record::FEATURE_SLOTS),
            "{label}"
        );
    }
    let cut = fixture.id(&format!(
        "{}: cut of {}",
        case["checkpoints"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| fixture.id(text(c, "checkpoint")) == kept)
            .map(|c| text(c, "cut").split(": ").next().unwrap().to_owned())
            .unwrap(),
        fixture.event_names[&kept]
    ));
    let mut holds: BTreeSet<EventId> = all
        .iter()
        .copied()
        .filter(|&id| id == kept || fixture.log.past(id).contains(&kept))
        .collect();
    holds.insert(cut);
    // The roots and enrolments its cut's slots name.
    let body =
        frasil_peers::body::StorageBody::read(fixture.log.event(cut).unwrap().unverified_body())
            .expect("the cut reads");
    let frasil_peers::body::StorageBody::Cut(body) = body else {
        panic!("{label}: not a cut")
    };
    holds.extend(body.slots.iter().filter_map(|slot| slot.pseudonym));
    let reached = full.reach(kept).unwrap_or_default();
    for newcomer in [false, true] {
        let log = kept_log(&fixture.log, &holds, newcomer);
        let envelopes: BTreeMap<EventId, frasil_events::Event> = holds
            .iter()
            .flat_map(|&id| fixture.log.event(id).unwrap().parents().to_vec())
            .chain(reached.iter().copied())
            .filter(|id| !holds.contains(id) && *id != fixture.log.id())
            .filter(|id| !newcomer || reached.contains(id))
            .map(|id| (id, fixture.log.event(id).unwrap().clone()))
            .collect();
        let replica = Checkpointed::new(
            CheckpointInputs {
                log: &log,
                envelopes: &envelopes,
                ..inputs
            },
            Some(Kept {
                checkpoint: kept,
                record: std::sync::Arc::clone(&record),
            }),
        );
        let mut held = holds.clone();
        held.insert(log.id());
        let theirs = replica.judge(&held);
        let who = if newcomer {
            "a newcomer"
        } else {
            "a replica that forgot"
        };
        assert_eq!(theirs.chain.first(), Some(&kept), "{label}: {who}'s chain");
        assert_eq!(
            &theirs.chain[..],
            &judged.chain[judged.chain.len() - theirs.chain.len()..],
            "{label}: {who}'s chain"
        );
        for id in holds.iter().filter(|&&id| id != kept && id != cut) {
            if !fixture.log.past(*id).contains(&kept) {
                continue;
            }
            assert_eq!(
                show(&theirs.statuses[id]),
                show(&judged.statuses[id]),
                "{label}: {who}, {}",
                fixture.event_names[id]
            );
        }
        assert_eq!(theirs.roster, judged.roster, "{label}: {who}'s roster");
        if let Some(claimed) = claimed {
            assert!(
                theirs.statuses[&claimed].is_valid(),
                "{label}: {who} judges the claimed checkpoint valid"
            );
        }
    }
}
