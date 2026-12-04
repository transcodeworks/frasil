//! admission.json's `leave_requests` family (admission.md, 2.13 The leave
//! request, 3.17 Leave requests): a guest's signed request, two
//! administering devices' decisions, ranks and delays, the refused
//! requests, and the removal; step 8, a request for a member raised to
//! administer, which only devices of a rank at least its own act on; and a
//! person's request, signed by a device on its list, by one off it, by a
//! revoked one and by a waiting one; and the `leave_done` family, the
//! acknowledgement and who answers. The
//! histories are admission.py's, rebuilt here byte for byte by its
//! builder's conventions (`common::history`).

use crate::common;

use common::history::History;
use common::*;
use frasil_admission::leave::{LeaveRequest, leave_trigger, on_leave};
use frasil_base::cbor::{self, Value};
use frasil_base::errors::Class;
use frasil_crypto::device::{DeviceId, KeyRing};
use frasil_crypto::labels::LEAVE_REQUEST;
use frasil_events::EventId;
use frasil_identity::DeviceList;
use frasil_space::leave::{LeaveClass, leave_candidates, roster_keys};
use frasil_space::{
    CapabilityMode, Change, HistoryMode, Keyring, Level, MemberRef, OtherLogs, Space, Standing, Via,
};
use frasil_testkit::hex;
use frasil_transport::mailbox::content;
use serde_json::{Map, Value as Json, json};
use std::collections::BTreeMap;

/// The rotation step, `rotation_step`'s default as the vectors take it.
const ROTATION_STEP: u64 = 2;

fn family(name: &str) -> Json {
    frasil_testkit::vectors::family("admission.json", name)
}

/// The vectors' names of members, by ID.
type Names = BTreeMap<[u8; 32], String>;

fn names(r: &History, devices: &[&str]) -> Names {
    devices
        .iter()
        .map(|d| (r.device(d).0, (*d).to_owned()))
        .collect()
}

/// admission.py's `summary`: each event's status but the genesis's, and
/// the roster, `out` for a member removed.
fn summary(r: &History, space: &Space<'_>, names: &Names) -> Json {
    let events: Map<String, Json> = r
        .events(space)
        .into_iter()
        .map(|(k, v)| (k, Json::from(v)))
        .collect();
    let mut roster = Map::new();
    for (member, standing) in space.roster().iter() {
        let name = names
            .get(&member.id)
            .cloned()
            .unwrap_or_else(|| hex::encode(member.id)[..12].to_owned());
        let entry = match standing {
            Standing::Out { .. } => json!("out"),
            Standing::In(s) => {
                let mut e = Map::new();
                e.insert("type".into(), json!(member.kind.name()));
                e.insert("level".into(), json!(s.level.name()));
                e.insert("history".into(), json!(s.history.name()));
                e.insert("via".into(), json!(s.via.name()));
                if let Some(session) = s.session {
                    e.insert("session".into(), json!(hex::encode(session)));
                }
                if let Some(label) = &s.label {
                    e.insert("label".into(), json!(label));
                }
                if !s.capabilities.is_empty() {
                    let mut caps: Vec<(String, &str)> = s
                        .capabilities
                        .iter()
                        .map(|c| (c.name.clone(), mode_name(c.mode)))
                        .collect();
                    caps.sort();
                    e.insert("capabilities".into(), json!(caps));
                }
                Json::Object(e)
            }
        };
        roster.insert(name, entry);
    }
    json!({"events": events, "roster": roster})
}

fn mode_name(mode: CapabilityMode) -> &'static str {
    match mode {
        CapabilityMode::Extends => "extends",
        CapabilityMode::Narrows => "narrows",
    }
}

fn resolve<'a>(r: &'a History, keys: &'a Keyring, others: &'a OtherLogs<'a>) -> Space<'a> {
    r.resolve(None, keys, others)
}

/// admission.py's start of `_leave_request_vectors`: H grants K
/// administer, and both sync.
fn h_and_k(prefix: &str) -> History {
    let mut r = History::new("H", prefix);
    let k = Change::grant_administrator(
        r.device_keys("K"),
        frasil_space::change::MAX_RANK,
        HistoryMode::WithHistory,
        Via::Code,
    );
    r.rotate("H", vec![k], "H grants K administer");
    r.sync(&["H", "K"]);
    r
}

/// The parameters the leave request and its acknowledgement add to
/// admission.json's.
#[test]
fn leave_request_parameters() {
    let p = family("parameters");
    assert_eq!(p["leave_request_content"], content::LEAVE_REQUEST);
    assert!(content::implemented(content::LEAVE_REQUEST));
    assert_eq!(text(&p["leave_request_label"]).as_bytes(), LEAVE_REQUEST);
    assert_eq!(p["leave_done_content"], content::LEAVE_DONE);
    assert!(content::implemented(content::LEAVE_DONE));
    assert_eq!(
        text(&p["leave_done_label"]).as_bytes(),
        frasil_crypto::labels::LEAVE_DONE
    );
}

#[test]
fn leave_requests() {
    let v = family("leave_requests");
    let mut r = h_and_k("guests/leave");
    // A guest at `write` of a session, as admission.py's `guest_grant`:
    // change key 7 is core, and the request needs nothing of ext-guests.md.
    let mut change = Change::grant_device(
        r.device_keys("G"),
        Level::Write,
        HistoryMode::FromNowOn,
        Via::Code,
    );
    change.session = Some(example16("guests/leave/session"));
    let gr = r.rotate_flags("H", vec![change], "H admits G", false, true);
    r.sync(&["H", "K", "G"]);
    let (h, k, g) = (r.device("H"), r.device("K"), r.device("G"));
    assert_eq!(
        text(&v["guest"]["ed25519_seed"]),
        hex::encode(History::seed("guests/leave", "G"))
    );
    let rid = example16("guests/leave/request");
    let request = |space: [u8; 32], member: DeviceId, grants: Vec<EventId>, device| LeaveRequest {
        space,
        member: MemberRef::device(member),
        grants,
        request: rid,
        device,
    };
    let space_id = r.id().0;
    let leave = request(space_id, g, vec![gr], g);
    let signed = leave.sign(&r.signer("G"));
    assert_eq!(hex::encode(leave.encode()), text(&v["record"]));
    assert_eq!(hex::encode(&signed), text(&v["signed"]));
    assert_eq!(hex::encode(leave_trigger(&signed)), text(&v["trigger"]));
    let read = LeaveRequest::read(&leave.encode()).unwrap();
    assert_eq!((read.space(), read.device()), (&leave.space, &leave.device));

    let keys = r.keyring();
    let others = OtherLogs::default();
    let decided = |signed: &[u8], me: &DeviceId| {
        let space = resolve(&r, &keys, &others);
        let mut ring = KeyRing::new();
        for device in [h, k, g] {
            ring.add_device(roster_keys(&space, &device).unwrap());
        }
        on_leave(signed, &space, me, &ring, |_, _| false, ROTATION_STEP)
    };
    let mut decisions = Map::new();
    for (name, me) in [("H", h), ("K", k)] {
        let d = decided(&signed, &me).unwrap().unwrap();
        decisions.insert(
            name.into(),
            json!({"outcome": "Remove", "rank": d.rank, "delay": d.delay}),
        );
    }
    assert_eq!(Json::Object(decisions), v["decisions"]);

    // Refused requests.
    let forged = request(space_id, g, vec![gr], k).sign(&r.signer("K"));
    let stale = request(
        space_id,
        g,
        vec![EventId(example("guests/leave/old-grant"))],
        g,
    )
    .sign(&r.signer("G"));
    let tampered = {
        let other = LeaveRequest {
            request: example16("guests/leave/other-request"),
            ..leave.clone()
        };
        let Ok(Value::Map(outer)) = cbor::decode(&signed) else {
            panic!("a signed request is a map");
        };
        let mut map = cbor::Map::new();
        map.insert(1, Value::from(other.encode()));
        map.insert(2, outer[&2].clone());
        Value::Map(map).encode()
    };
    let elsewhere = request(example("guests/leave/other"), g, vec![gr], g).sign(&r.signer("G"));
    let refusals = [
        ("signed by another device", forged),
        ("naming a grant no longer in force", stale),
        ("a changed request ID", tampered),
        ("for another space", elsewhere),
    ];
    let want = v["refusals"].as_array().unwrap();
    assert_eq!(want.len(), refusals.len());
    for ((name, signed), want) in refusals.iter().zip(want) {
        assert_eq!(want["name"], *name);
        let got = verdict(decided(signed, &h));
        assert_eq!(got, text(&want["outcome"]), "{name}");
    }

    // The first in rank removes G, which rotates the content key only.
    let removal = r.rotate(
        "K",
        vec![Change::remove(MemberRef::device(g))],
        "K removes G on its leave request",
    );
    assert_eq!(
        hex::encode(r.log.event(removal).unwrap().signed()),
        text(&v["removal"])
    );
    let keys = r.keyring();
    let space = resolve(&r, &keys, &others);
    assert_eq!(
        summary(&r, &space, &names(&r, &["H", "K", "G"])),
        v["after"]
    );
}

/// A decision as the vectors write it.
fn decision(got: Result<Option<frasil_admission::leave::LeaveDecision>, LeaveClass>) -> Json {
    match got {
        Ok(Some(d)) => json!({"outcome": "Remove", "rank": d.rank, "delay": d.delay}),
        Ok(None) => json!({"outcome": "None"}),
        Err(class) => json!({"outcome": class.name()}),
    }
}

/// Step 8: A asks to leave as a writer and is raised to administer at rank
/// 100 before the request is decided. H (the top rank) and K (100) act on
/// it, ranked among the two of them; L (50) refuses it, `HigherRank`.
#[test]
fn a_leave_request_for_an_administrator() {
    let v = &family("leave_requests")["step_8"];
    let prefix = "admission/leave/administrator";
    let mut r = History::new("H", prefix);
    for (name, rank) in [("K", 100), ("L", 50)] {
        let grant = Change::grant_administrator(
            r.device_keys(name),
            rank,
            HistoryMode::WithHistory,
            Via::Code,
        );
        r.rotate(
            "H",
            vec![grant],
            &format!("H grants {name} administer at {rank}"),
        );
    }
    let a_grant = Change::grant_device(
        r.device_keys("A"),
        Level::Write,
        HistoryMode::WithHistory,
        Via::Code,
    );
    let gr = r.rotate("H", vec![a_grant], "H grants A write");
    r.sync(&["H", "K", "L", "A"]);
    let (h, k, l, a) = (r.device("H"), r.device("K"), r.device("L"), r.device("A"));
    let leave = LeaveRequest {
        space: r.id().0,
        member: MemberRef::device(a),
        grants: vec![gr],
        request: example16(&format!("{prefix}/request")),
        device: a,
    };
    let signed = leave.sign(&r.signer("A"));
    assert_eq!(hex::encode(leave.encode()), text(&v["record"]));
    assert_eq!(hex::encode(&signed), text(&v["signed"]));
    r.rotate(
        "H",
        vec![Change::raise(MemberRef::device(a), 100)],
        "H raises A to administer at 100",
    );
    r.sync(&["H", "K", "L", "A"]);

    let keys = r.keyring();
    let others = OtherLogs::default();
    let space = resolve(&r, &keys, &others);
    let named = names(&r, &["H", "K", "L", "A"]);
    let candidates: Vec<String> = {
        let mut c: Vec<String> = leave_candidates(space.roster(), &MemberRef::device(a))
            .iter()
            .map(|d| named[d].clone())
            .collect();
        c.sort();
        c
    };
    assert_eq!(json!(candidates), v["candidates"]);
    let mut ring = KeyRing::new();
    for device in [h, k, l, a] {
        ring.add_device(roster_keys(&space, &device).unwrap());
    }
    let mut decisions = Map::new();
    for (name, me) in [("H", h), ("K", k), ("L", l)] {
        let got = on_leave(&signed, &space, &me, &ring, |_, _| false, ROTATION_STEP);
        decisions.insert(name.into(), decision(got));
    }
    assert_eq!(Json::Object(decisions), v["decisions"]);
    // The member itself is no candidate.
    assert_eq!(
        on_leave(&signed, &space, &a, &ring, |_, _| false, ROTATION_STEP),
        Ok(None)
    );

    // The first in rank removes A, alone in its event, a grant rotation.
    let first = if v["decisions"]["H"]["rank"] == 0 {
        "H"
    } else {
        "K"
    };
    let removal = r.rotate_with(
        first,
        vec![Change::remove(MemberRef::device(a))],
        &format!("{first} removes A on its leave request"),
        true,
    );
    assert_eq!(
        hex::encode(r.log.event(removal).unwrap().signed()),
        text(&v["removal"])
    );
    let keys = r.keyring();
    let space = resolve(&r, &keys, &others);
    assert_eq!(summary(&r, &space, &named), v["after"]);
}

/// A person's request: d1, on person P's list, signs one that H and K act
/// on; K, off the list, signs one that is `NotTheMember`, and so are those
/// d3, revoked, and d4, waiting, sign once P's list says so.
#[test]
fn a_leave_request_for_a_person() {
    let v = &family("leave_requests")["person"];
    let prefix = "admission/leave/person";
    let list_prefix = "admission/leave/person/list";
    let person: [u8; 32] = array(&v["person"]);
    let listed: Vec<[u8; 32]> = v["list"].as_array().unwrap().iter().map(array).collect();
    let mut r = h_and_k(prefix);
    for name in ["d1", "d2", "d3", "d4"] {
        r.share_seed(name, History::seed(list_prefix, name));
    }
    assert!(listed.contains(&r.device("d1").0) && listed.contains(&r.device("d2").0));
    let gr = r.rotate(
        "H",
        vec![Change::grant(
            MemberRef::person(person),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )],
        "H grants person P write",
    );
    r.sync(&["H", "K"]);
    let (h, k, d1) = (r.device("H"), r.device("K"), r.device("d1"));
    let request = |device: DeviceId| LeaveRequest {
        space: r.id().0,
        member: MemberRef::person(person),
        grants: vec![gr],
        request: example16(&format!("{prefix}/request")),
        device,
    };
    let leave = request(d1);
    let signed = leave.sign(&r.signer("d1"));
    assert_eq!(hex::encode(leave.encode()), text(&v["record"]));
    assert_eq!(hex::encode(&signed), text(&v["signed"]));
    assert_eq!(hex::encode(leave_trigger(&signed)), text(&v["trigger"]));

    let keys = r.keyring();
    let others = OtherLogs::default();
    let space = resolve(&r, &keys, &others);
    let mut ring = KeyRing::new();
    for device in [h, k] {
        ring.add_device(roster_keys(&space, &device).unwrap());
    }
    ring.add_device(r.device_keys("d1"));
    let vouches = |p: &[u8; 32], d: &[u8; 32]| *p == person && listed.contains(d);
    let mut decisions = Map::new();
    for (name, me) in [("H", h), ("K", k)] {
        let got = on_leave(&signed, &space, &me, &ring, vouches, ROTATION_STEP);
        decisions.insert(name.into(), decision(got));
    }
    assert_eq!(Json::Object(decisions), v["decisions"]);
    let unlisted = request(k).sign(&r.signer("K"));
    let got = decision(on_leave(
        &unlisted,
        &space,
        &h,
        &ring,
        vouches,
        ROTATION_STEP,
    ));
    let want = &v["refusals"][0];
    assert_eq!(want["name"], "signed by a device off the person's list");
    assert_eq!(got["outcome"], want["outcome"]);

    // Later, P's list revokes d3 and an agent adds d4, which waits. The
    // list's own rule, the one the engine runs, refuses both (step 6).
    let later = &v["later"];
    let events: Vec<Vec<u8>> = later["list_events"]
        .as_array()
        .unwrap()
        .iter()
        .map(bytes)
        .collect();
    let mut list = DeviceList::new(&events[0]).unwrap();
    assert!(
        list.insert_all(events[1..].iter().map(Vec::as_slice))
            .is_empty()
    );
    let merged = list.merge();
    let signs_for =
        |p: &[u8; 32], d: &[u8; 32]| *p == person && merged.signs_for_person(&DeviceId(*d));
    assert!(signs_for(&person, &d1.0));
    let (d3, d4) = (r.device("d3"), r.device("d4"));
    assert!(merged.member(&d3).is_some() && merged.active(&d3).is_none());
    assert!(merged.active(&d4).is_some() && merged.is_waiting(&d4));
    for (at, name, title) in [
        (0, "d3", "signed by a device revoked from the person's list"),
        (1, "d4", "signed by a waiting device of the person's list"),
    ] {
        let want = &later["refusals"][at];
        assert_eq!(want["name"], title);
        let signed = request(r.device(name)).sign(&r.signer(name));
        assert_eq!(hex::encode(&signed), text(&want["signed"]));
        ring.add_device(r.device_keys(name));
        let got = decision(on_leave(
            &signed,
            &space,
            &h,
            &ring,
            signs_for,
            ROTATION_STEP,
        ));
        assert_eq!(got["outcome"], want["outcome"]);
        assert_eq!(got["outcome"], "NotTheMember");
    }
}

/// admission.json's `leave_done` family (admission.md, 2.13, the leave
/// acknowledgement; 3.17, "The answer" and "An acknowledgement at the
/// leaver"): W, a writer, asks to leave; the first of H, K and L in rank
/// order removes it and answers; requests refused as `Stale`, `HigherRank`
/// and `NotTheMember` are answered by none; W's request handed over again
/// once it is out is answered by each administering device whose log
/// holds W's grant; and the leaver's checks of the acknowledgement.
#[test]
fn leave_done() {
    use frasil_admission::leave::{LeaveDone, answers_removed};
    use frasil_transport::mailbox::{item_info, open_item, seal_leave_done_item_with};
    let v = family("leave_done");
    let prefix = "admission/leave/done";
    let mut r = History::new("H", prefix);
    let mut grants = BTreeMap::new();
    for (name, level, rank) in [
        ("K", Level::Administer, 100),
        ("L", Level::Administer, 50),
        ("W", Level::Write, 0),
        ("A", Level::Administer, 100),
    ] {
        let change = if level == Level::Administer {
            Change::grant_administrator(
                r.device_keys(name),
                rank,
                HistoryMode::WithHistory,
                Via::Code,
            )
        } else {
            Change::grant_device(
                r.device_keys(name),
                level,
                HistoryMode::WithHistory,
                Via::Code,
            )
        };
        let label = if level == Level::Administer {
            format!("H grants {name} administer at {rank}")
        } else {
            format!("H grants {name} write")
        };
        grants.insert(name, r.rotate("H", vec![change], &label));
    }
    let all = ["H", "K", "L", "W", "A"];
    r.sync(&all);
    let named = names(&r, &all);
    let expected_names: Map<String, Json> = named
        .iter()
        .map(|(id, name)| (hex::encode(id), json!(name)))
        .collect();
    assert_eq!(Json::Object(expected_names), v["names"]);
    let ids: BTreeMap<&str, DeviceId> = all.iter().map(|n| (*n, r.device(n))).collect();
    let device = |name: &str| ids[name];
    let w = device("W");
    let rid = example16(&format!("{prefix}/request"));
    let request = |member: DeviceId, grants: Vec<EventId>, request, signer: &str| {
        let leave = LeaveRequest {
            space: r.id().0,
            member: MemberRef::device(member),
            grants,
            request,
            device: device(signer),
        };
        (leave.encode(), leave.sign(&r.signer(signer)))
    };
    let (record, signed) = request(w, vec![grants["W"]], rid, "W");
    assert_eq!(hex::encode(&record), text(&v["request"]["record"]));
    assert_eq!(hex::encode(&signed), text(&v["request"]["signed"]));

    let ring = |r: &History| {
        let keys = r.keyring();
        let others = OtherLogs::default();
        let space = resolve(r, &keys, &others);
        let mut ring = KeyRing::new();
        for name in all {
            if let Some(held) = roster_keys(&space, &r.device(name)) {
                ring.add_device(held);
            }
        }
        ring
    };
    // `leave_answers`: steps 1 to 4 pass, step 5 refuses, the member is
    // out by a removal, and each grant the request names is a valid roster
    // event that granted it (`granted_by`).
    let answers = |space: &Space<'_>, ring: &KeyRing, signed: &[u8], me: &DeviceId| {
        let out = on_leave(signed, space, me, ring, |_, _| false, ROTATION_STEP);
        let made = space.grants_made();
        matches!(&out, Err(class) if class.name() == "NoSuchMember")
            && LeaveRequest::verify(signed, ring).is_ok_and(|req| {
                answers_removed(
                    &req,
                    space.roster(),
                    |grant, member| made.contains(&(*grant, *member)),
                    |_, _| false,
                )
            })
    };
    let before = ring(&r);
    let keys = r.keyring();
    let others = OtherLogs::default();
    let space = resolve(&r, &keys, &others);
    let mut decisions = Map::new();
    for name in ["H", "K", "L"] {
        let got = on_leave(
            &signed,
            &space,
            &device(name),
            &before,
            |_, _| false,
            ROTATION_STEP,
        );
        decisions.insert(name.into(), decision(got));
    }
    assert_eq!(Json::Object(decisions), v["decisions"]);

    // Refused before the removal, and not answered.
    let (_, stale) = request(
        w,
        vec![EventId(example(&format!("{prefix}/old-grant")))],
        rid,
        "W",
    );
    let (_, higher) = request(
        device("A"),
        vec![grants["A"]],
        example16(&format!("{prefix}/administrator")),
        "A",
    );
    let (_, not_member) = request(w, vec![grants["W"]], rid, "K");
    let refused = [
        ("naming a grant no longer in force", stale, "H"),
        ("an administrator above this device's rank", higher, "L"),
        ("signed by a device that is not the member", not_member, "H"),
    ];
    let want = v["refused"].as_array().unwrap();
    assert_eq!(want.len(), refused.len());
    for ((name, signed, who), want) in refused.iter().zip(want) {
        assert_eq!(want["name"], *name);
        assert_eq!(text(&want["signed"]), hex::encode(signed));
        assert_eq!(want["device"], *who);
        let got = on_leave(
            signed,
            &space,
            &device(who),
            &before,
            |_, _| false,
            ROTATION_STEP,
        );
        assert_eq!(decision(got)["outcome"], want["outcome"], "{name}");
        let answered = answers(&space, &before, signed, &device(who));
        assert_eq!(json!(answered), want["answers"], "{name}");
        assert!(!answered);
    }

    // The first in rank removes W, and answers.
    let first = text(&v["removal"]["by"]).to_owned();
    assert_eq!(v["decisions"][&first]["rank"], 0);
    // W was granted with history, so its removal rotates the grant key
    // too (keys.md).
    let removal = r.rotate_with(
        &first,
        vec![Change::remove(MemberRef::device(w))],
        &format!("{first} removes W on its leave request"),
        true,
    );
    assert_eq!(
        hex::encode(r.log.event(removal).unwrap().signed()),
        text(&v["removal"]["event"])
    );
    r.sync(&all);
    let after_keys = r.keyring();
    let after = resolve(&r, &after_keys, &others);
    assert_eq!(summary(&r, &after, &named), v["after"]);

    // Handed over again once W is out: each answers.
    let held_after: std::collections::BTreeSet<EventId> = r.log.events().map(|e| e.id()).collect();
    let mut again = Map::new();
    for name in ["H", "K", "L"] {
        let got = on_leave(
            &signed,
            &after,
            &device(name),
            &before,
            |_, _| false,
            ROTATION_STEP,
        );
        let answered = answers(&after, &before, &signed, &device(name));
        again.insert(
            name.into(),
            json!({"outcome": decision(got)["outcome"], "answers": answered}),
        );
    }
    assert_eq!(Json::Object(again), v["asked_again"]);
    // A device never in the roster asks for itself under the space ID, and
    // H holds its keys; W asks under A's grant, a roster event that granted
    // another member. No one answers.
    let stranger = Device::named("leave-done-stranger");
    assert_eq!(
        text(&v["stranger"]["ed25519_seed"]),
        hex::encode(example("admission/leave-done-stranger/ed25519"))
    );
    let mut with_stranger = before.clone();
    with_stranger.add_device(stranger.device_keys());
    let never = LeaveRequest {
        space: r.id().0,
        member: MemberRef::device(stranger.device_id()),
        grants: vec![r.id()],
        request: example16(&format!("{prefix}/never")),
        device: stranger.device_id(),
    }
    .sign(&stranger.signer);
    let under_a = LeaveRequest {
        space: r.id().0,
        member: MemberRef::device(w),
        grants: vec![grants["A"]],
        request: example16(&format!("{prefix}/under-a")),
        device: w,
    }
    .sign(&r.signer("W"));
    // The space ID granted the founder, and nothing to anyone else.
    assert!(
        after
            .grants_made()
            .iter()
            .filter(|(id, _)| *id == r.id())
            .all(|(_, member)| *member == MemberRef::device(device("H")))
    );
    let unanswered = v["unanswered"].as_array().unwrap();
    assert_eq!(unanswered.len(), 2);
    for (want, (signed, ring)) in unanswered
        .iter()
        .zip([(&never, &with_stranger), (&under_a, &before)])
    {
        let name = text(&want["name"]);
        assert_eq!(text(&want["signed"]), hex::encode(signed), "{name}");
        let got = on_leave(
            signed,
            &after,
            &device("H"),
            ring,
            |_, _| false,
            ROTATION_STEP,
        );
        assert_eq!(decision(got)["outcome"], want["outcome"], "{name}");
        let answered = answers(&after, ring, signed, &device("H"));
        assert_eq!(json!(answered), want["answers"], "{name}");
        assert!(!answered, "{name}");
    }

    // Another device signs a request for W, out already: it could not have
    // asked for W (step 6), and no one answers.
    let another = &v["asked_for_another"];
    let second = text(&another["signer"]).to_owned();
    assert_ne!(second, first);
    let for_w = LeaveRequest {
        space: r.id().0,
        member: MemberRef::device(w),
        grants: vec![grants["W"]],
        request: example16(&format!("{prefix}/for-w")),
        device: device(&second),
    }
    .sign(&r.signer(&second));
    assert_eq!(hex::encode(&for_w), text(&another["signed"]));
    let mut answered = Map::new();
    for name in ["H", "K", "L"] {
        let got = on_leave(
            &for_w,
            &after,
            &device(name),
            &before,
            |_, _| false,
            ROTATION_STEP,
        );
        let answers = answers(&after, &before, &for_w, &device(name));
        answered.insert(
            name.into(),
            json!({"outcome": decision(got)["outcome"], "answers": answers}),
        );
    }
    assert_eq!(Json::Object(answered), another["answers"]);

    // The acknowledgement, sealed to W as a device mailbox item.
    let ack = &v["acknowledgement"];
    assert_eq!(text(&ack["signer"]), first);
    let done = LeaveDone {
        space: r.id().0,
        request: rid,
        device: device(&first),
    };
    assert_eq!(hex::encode(done.encode()), text(&ack["record"]));
    let signed_done = done.sign(&r.signer(&first));
    assert_eq!(hex::encode(&signed_done), text(&ack["signed"]));
    assert_eq!(text(&ack["leaver_device_id"]), hex::encode(w.0));
    assert_eq!(hex::encode(item_info(&w)), text(&ack["info"]));
    let eseed_done = eseed(&format!("{prefix}/seal"));
    assert_eq!(text(&ack["eseed"]), hex::encode(eseed_done));
    let item = seal_leave_done_item_with(&signed_done, &r.device_keys("W"), &eseed_done).unwrap();
    assert_eq!(hex::encode(&item), text(&ack["item"]));
    let xwing_seed: [u8; 32] = hex::decode(text(&ack["leaver_xwing_seed"]))
        .unwrap()
        .try_into()
        .unwrap();
    let opened = open_item(&item, &w, &xwing_seed, content::implemented).unwrap();
    assert_eq!(opened.content, content::LEAVE_DONE);
    assert_eq!(opened.body, signed_done);

    // The leaver's checks: `kept` names the administering devices the
    // request was sealed to.
    let admins: Vec<DeviceId> = {
        let mut a: Vec<DeviceId> = ["H", "K", "L", "A"].iter().map(|n| device(n)).collect();
        a.sort();
        a
    };
    assert_eq!(
        v["kept"]["devices"],
        json!(admins.iter().map(|d| hex::encode(d.0)).collect::<Vec<_>>())
    );
    assert_eq!(text(&v["kept"]["request"]), hex::encode(rid));
    assert_eq!(v["kept"]["member"], json!([0, hex::encode(w.0)]));

    // H lowers K, which removed W, and L, which did not, to write.
    let lowerings: Vec<EventId> = ["K", "L"]
        .into_iter()
        .map(|name| {
            r.rotate(
                "H",
                vec![Change::set_level(
                    MemberRef::device(device(name)),
                    Level::Write,
                )],
                &format!("H lowers {name} to write"),
            )
        })
        .collect();
    r.sync(&all);
    let lowered_events: Vec<String> = lowerings
        .iter()
        .map(|id| hex::encode(r.log.event(*id).unwrap().signed()))
        .collect();
    assert_eq!(json!(lowered_events), v["lowered"]);
    let lowered_keys = r.keyring();
    let lowered = resolve(&r, &lowered_keys, &others);
    let after = r.resolve(Some(&held_after), &after_keys, &others);
    for name in ["K", "L"] {
        assert_eq!(
            lowered.roster().level(&MemberRef::device(device(name))),
            Some(Level::Write)
        );
    }
    // Step 5: at administer in the leaver's roster, or the author of a
    // removal that holds W out there.
    let entitled = |space: &Space<'_>, done: &LeaveDone| {
        let roster = space.roster();
        roster.level(&MemberRef::device(done.device)) == Some(Level::Administer)
            || matches!(
                roster.standing(&MemberRef::device(w)),
                Some(Standing::Out { removed_by }) if removed_by.iter().any(|id| {
                    r.log.event(*id).is_some_and(|event| *event.author() == done.device)
                })
            )
    };
    let space_id = r.id().0;
    let kept_by = |devices: Vec<DeviceId>, acted: bool| {
        move |s: &[u8; 32], q: &[u8; 16], d: &DeviceId| {
            *s == space_id && *q == rid && !acted && devices.contains(d)
        }
    };
    let checks = v["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 11);
    for check in checks {
        let name = text(&check["name"]);
        let signed: Vec<u8> = hex::decode(text(&check["signed"])).unwrap();
        let mut devices = admins.clone();
        if name == "from a device the leaver sealed to but holds no keys of" {
            devices.push(LeaveDone::read(&signed).unwrap().device);
        }
        let acted = name == "the same, once the request is acted on";
        let view = match text(&check["roster"]) {
            "after" => &after,
            "lowered" => &lowered,
            other => panic!("{other}"),
        };
        let got = LeaveDone::verify(&signed, kept_by(devices, acted), &before, |done| {
            entitled(view, done)
        });
        let outcome = match got {
            Ok(_) => "acted on",
            Err(class) => class.name(),
        };
        assert_eq!(outcome, text(&check["outcome"]), "{name}");
    }
}
