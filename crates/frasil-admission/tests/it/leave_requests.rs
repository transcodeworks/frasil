//! admission.json's `leave_requests` family (admission.md, 2.13 The leave
//! request, 3.17 Leave requests): a guest's signed request, two
//! administering devices' decisions, ranks and delays, the refused
//! requests, and the removal. The history is admission.py's, rebuilt here
//! byte for byte by its builder's conventions (`common::history`).

use crate::common;

use common::history::History;
use common::*;
use frasil_admission::leave::{LeaveRequest, leave_trigger, on_leave};
use frasil_base::cbor::{self, Value};
use frasil_crypto::device::{DeviceId, KeyRing};
use frasil_crypto::labels::LEAVE_REQUEST;
use frasil_events::EventId;
use frasil_space::leave::roster_keys;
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

/// The parameters the leave request adds to admission.json's.
#[test]
fn leave_request_parameters() {
    let p = family("parameters");
    assert_eq!(p["leave_request_content"], content::LEAVE_REQUEST);
    assert!(content::implemented(content::LEAVE_REQUEST));
    assert_eq!(text(&p["leave_request_label"]).as_bytes(), LEAVE_REQUEST);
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
        on_leave(
            signed,
            &space,
            me,
            &[h, k],
            &ring,
            |_, _| false,
            ROTATION_STEP,
        )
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
    let k_grants: Vec<EventId> = {
        let space = resolve(&r, &keys, &others);
        let state = space.roster().state(&MemberRef::device(k)).unwrap();
        state.grants.iter().copied().collect()
    };
    let administers = request(space_id, k, k_grants, k).sign(&r.signer("K"));
    let refusals = [
        ("signed by another device", forged),
        ("naming a grant no longer in force", stale),
        ("a changed request ID", tampered),
        ("for another space", elsewhere),
        ("a device member at administer", administers),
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
