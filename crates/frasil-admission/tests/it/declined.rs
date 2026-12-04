//! admission.json's `declined_done` family (admission.md, 3.10, "A declined
//! welcome"; 3.17, "At a decliner"): W, in through its device member and
//! its person, declines a held space; a request for each member, sealed to
//! H and K; and the decliner's checks of acknowledgements against the
//! devices and keys its `declined` record keeps, with no roster.

use crate::common;

use common::history::History;
use common::*;
use frasil_admission::leave::{LeaveDone, LeaveRequest};
use frasil_base::errors::Class;
use frasil_crypto::device::{
    DeviceId, DeviceKeys, HybridKeys, IdentityKey, KeySource, KeysCommitment,
};
use frasil_events::EventId;
use frasil_space::MemberRef;
use frasil_testkit::hex;
use frasil_transport::mailbox::{content, open_item, seal_leave_item_with};
use serde_json::Value as Json;
use std::collections::BTreeMap;

fn family(name: &str) -> Json {
    frasil_testkit::vectors::family("admission.json", name)
}

fn bytes(value: &Json) -> Vec<u8> {
    hex::decode(text(value)).unwrap()
}

/// The devices a `declined` record lists, each with the keys it keeps for
/// it: step 3's keys, found by the listed ID and checked against it.
#[derive(Clone)]
struct Listed(Vec<(DeviceId, DeviceKeys)>);

impl KeySource for Listed {
    fn hybrid_keys(&self, _: &KeysCommitment) -> Option<HybridKeys> {
        None
    }

    fn device_keys(&self, id: &DeviceId) -> Option<DeviceKeys> {
        self.0.iter().find(|(d, _)| d == id).map(|(_, k)| k.clone())
    }
}

/// A decline as the decliner keeps it: the devices its requests were
/// sealed to with their keys, each request's member and whether it keeps
/// items, and the outcome once settled.
#[derive(Clone)]
struct Decline {
    space: [u8; 32],
    devices: Listed,
    requests: BTreeMap<[u8; 16], bool>,
    settled: Option<&'static str>,
}

impl Decline {
    /// admission.py's `on_decline_done`: steps 1 to 5 with the record
    /// standing for the `leave` records and the roster.
    fn take(&mut self, signed: &[u8]) -> &'static str {
        let space = self.space;
        let pending = self.settled.is_none();
        let requests = self.requests.clone();
        let listed: Vec<DeviceId> = self.devices.0.iter().map(|(d, _)| *d).collect();
        let kept = |s: &[u8; 32], q: &[u8; 16], d: &DeviceId| {
            *s == space && pending && requests.get(q) == Some(&true) && listed.contains(d)
        };
        match LeaveDone::verify(signed, kept, &self.devices, |_| true) {
            Ok(done) => {
                self.requests.insert(done.request, false);
                if self.requests.values().all(|items| !items) {
                    self.settled = Some("confirmed");
                }
                "acknowledged"
            }
            Err(class) => class.name(),
        }
    }

    fn state(&self) -> &'static str {
        self.settled.unwrap_or("pending")
    }
}

#[test]
fn declined_done() {
    let v = family("declined_done");
    let prefix = "admission/declined";
    let r = History::new("H", prefix);
    let device = |name: &str| r.device(name);
    let names: BTreeMap<String, Json> = ["H", "K", "W"]
        .iter()
        .map(|n| (hex::encode(device(n).0), Json::from(*n)))
        .collect();
    assert_eq!(Json::Object(names.into_iter().collect()), v["names"]);
    let space: [u8; 32] = array(&v["space"]);
    assert_eq!(space, r.id().0);
    let w = device("W");
    assert_eq!(
        text(&v["decliner_ed25519_seed"]),
        hex::encode(History::seed(prefix, "W"))
    );

    // The requests: ordinary leave requests, one for each member, signed
    // by W.
    let person = example(&format!("{prefix}/person"));
    let mut rids = BTreeMap::new();
    for (key, member) in [
        ("device", MemberRef::device(w)),
        ("person", MemberRef::person(person)),
    ] {
        let want = &v["requests"][key];
        let rid = example16(&format!("{prefix}/request/{key}"));
        assert_eq!(text(&want["id"]), hex::encode(rid));
        assert_eq!(
            want["member"],
            serde_json::json!([member.kind as u64, hex::encode(member.id)])
        );
        let grants: Vec<EventId> = want["grants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| EventId(array(g)))
            .collect();
        let request = LeaveRequest {
            space,
            member,
            grants,
            request: rid,
            device: w,
        };
        assert_eq!(hex::encode(request.encode()), text(&want["record"]));
        let signed = request.sign(&r.signer("W"));
        assert_eq!(hex::encode(&signed), text(&want["signed"]));
        // Each sealed to H and K, which open it.
        for admin in ["H", "K"] {
            let item = &v["items"][format!("{key}/{admin}")];
            let seed = eseed(&format!("{prefix}/seal/{key}/{admin}"));
            assert_eq!(text(&item["eseed"]), hex::encode(seed));
            let sealed = seal_leave_item_with(&signed, &r.device_keys(admin), &seed).unwrap();
            assert_eq!(hex::encode(&sealed), text(&item["item"]));
            let xwing = *frasil_crypto::fixtures::fixture_xwing_seed(&History::seed(prefix, admin));
            let opened = open_item(&sealed, &device(admin), &xwing, content::implemented).unwrap();
            assert_eq!(opened.content, content::LEAVE_REQUEST);
            assert_eq!(opened.body, signed);
        }
        rids.insert(key, rid);
    }

    // The devices the record lists, with their keys.
    let listed: Vec<DeviceKeys> = v["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| DeviceKeys {
            ed: IdentityKey(array(&d["ed25519"])),
            keys: HybridKeys::new(&bytes(&d["mldsa65"]), Some(&bytes(&d["xwing"]))).unwrap(),
        })
        .collect();
    let mut admins = vec![device("H"), device("K")];
    admins.sort();
    for (keys, (want, id)) in listed
        .iter()
        .zip(v["devices"].as_array().unwrap().iter().zip(&admins))
    {
        assert_eq!(text(&want["device"]), hex::encode(id.0));
        assert!(keys.check(id).is_ok());
        assert_eq!(
            *keys,
            r.device_keys(if *id == device("H") { "H" } else { "K" })
        );
    }
    let fresh = Decline {
        space,
        devices: Listed(admins.iter().copied().zip(listed.iter().cloned()).collect()),
        requests: rids.values().map(|rid| (*rid, true)).collect(),
        settled: None,
    };

    // The acknowledgements H and K sign.
    for key in ["device", "person"] {
        for admin in ["H", "K"] {
            let done = LeaveDone {
                space,
                request: rids[key],
                device: device(admin),
            };
            assert_eq!(
                hex::encode(done.sign(&r.signer(admin))),
                text(&v["acknowledgements"][format!("{key}/{admin}")])
            );
        }
    }
    let stranger = Device::named("declined-stranger");
    assert_eq!(
        text(&v["stranger"]["device"]),
        hex::encode(stranger.device_id().0)
    );

    // The checks, in order: the first five against one decline, the rest
    // each against its own.
    let checks = v["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 11);
    let mut one = fresh.clone();
    let mut settled = fresh.clone();
    settled.settled = Some("unconfirmed");
    settled
        .requests
        .values_mut()
        .for_each(|items| *items = false);
    let mut swapped = fresh.clone();
    // K listed with H's keys: they hash to H's ID, not K's.
    let h_keys = r.device_keys("H");
    for (id, keys) in &mut swapped.devices.0 {
        if *id == device("K") {
            *keys = h_keys.clone();
        }
    }
    for (i, check) in checks.iter().enumerate() {
        let name = text(&check["name"]);
        let signed = bytes(&check["signed"]);
        let decline = match i {
            0..=4 => &mut one,
            8 => &mut settled,
            9 => &mut swapped,
            _ => &mut fresh.clone(),
        };
        let outcome = decline.take(&signed);
        assert_eq!(outcome, text(&check["outcome"]), "{name}");
        assert_eq!(decline.state(), text(&check["after"]), "{name}");
    }
    assert_eq!(
        text(&v["at_a_leaver_with_the_lowered_roster"]),
        "NotAnAdministrator"
    );
}
