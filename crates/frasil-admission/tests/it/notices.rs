//! admission.json's `decline_notice` family (admission.md, 2.13, the
//! decline notice; 3.10, "The person's other devices"): d1, a device of the
//! person P, declines a space held under P's grants and signs a notice; d2
//! checks it and others, step by step, against P's list as it holds it;
//! then what a taken notice does to the space, by d2's state of it, and
//! how a welcome for a space on the forgotten list reads its entry.

use crate::common;

use common::history::History;
use common::*;
use frasil_admission::notice::{
    DeclineNotice, Listed, MAX_NOTICE_GRANTS, NOTICE_ID_BYTES, NOTICE_LIFETIME, NOTICE_SKEW,
    NoticeEffect, NoticeOutcome, NoticeStanding, notice_effect, on_notice,
};
use frasil_base::errors::Class;
use frasil_crypto::device::DeviceId;
use frasil_crypto::fixtures::FixtureKeys;
use frasil_crypto::labels::WELCOME_DECLINED;
use frasil_events::EventId;
use frasil_identity::{DeviceList, MergedList};
use frasil_units::types::WELCOME_DECLINED as UNIT_TYPE;
use serde_json::{Value as Json, json};

const LIST_PREFIX: &str = "admission/notice/list";

fn merged(events: &Json) -> MergedList {
    let events: Vec<Vec<u8>> = events.as_array().unwrap().iter().map(bytes).collect();
    let mut list = DeviceList::new(&events[0]).unwrap();
    assert!(
        list.insert_all(events[1..].iter().map(Vec::as_slice))
            .is_empty()
    );
    list.merge()
}

fn id(value: &Json) -> EventId {
    EventId(array(value))
}

#[test]
fn decline_notice() {
    let v = family("decline_notice");
    assert_eq!(text(&v["label"]).as_bytes(), WELCOME_DECLINED);
    assert_eq!(text(&v["unit_type"]), UNIT_TYPE);
    assert_eq!(v["lifetime"], NOTICE_LIFETIME);
    assert_eq!(v["skew"], NOTICE_SKEW);
    assert_eq!(MAX_NOTICE_GRANTS, 64);

    let person: [u8; 32] = array(&v["person"]);
    let signer = FixtureKeys::from_identity_seed(&History::seed(LIST_PREFIX, "d1")).signer();
    let d1 = *signer.device_id();
    let devices = |name: &str| DeviceId(array(&v["devices"][name]));
    assert_eq!(d1, devices("d1"));

    let notice = DeclineNotice {
        space: array(&v["space"]),
        grants: ids(&v["grants"]),
        senior: id(&v["senior"]),
        notice: array::<NOTICE_ID_BYTES>(&v["id"]),
        person,
        device: d1,
        expires_at: v["expires_at"].as_u64().unwrap(),
    };
    assert_eq!(h(notice.encode()), text(&v["record"]));
    let signed = notice.sign(&signer);
    assert_eq!(h(&signed), text(&v["signed"]));
    assert_eq!(DeclineNotice::read(&signed).unwrap(), notice);

    let lists = [
        ("first", merged(&v["list_events"])),
        ("later", merged(&v["later_list_events"])),
    ];
    for check in v["checks"].as_array().unwrap() {
        let list = &lists
            .iter()
            .find(|(name, _)| *name == text(&check["list"]))
            .unwrap()
            .1;
        let taken: Vec<[u8; NOTICE_ID_BYTES]> = check["taken"]
            .as_array()
            .unwrap()
            .iter()
            .map(array)
            .collect();
        let got = on_notice(
            &bytes(&check["signed"]),
            &devices(text(&check["at"])),
            &person,
            list,
            check["now"].as_u64(),
            |id| taken.contains(id),
        );
        let outcome = match &got {
            Ok(NoticeOutcome::Taken(taken)) => {
                assert_eq!(*taken, notice);
                "taken"
            }
            Ok(NoticeOutcome::Skipped) => "skipped",
            Err(class) => class.name(),
        };
        assert_eq!(outcome, text(&check["outcome"]), "{}", check["name"]);
    }

    let listed = |e: &Json| Listed {
        grants: ids(&e["grants"]),
        welcomed: ids(&e["welcomed"]),
        noticed: e["noticed"].as_bool().unwrap(),
    };
    for case in v["effects"].as_array().unwrap() {
        let s = &case["standing"];
        let standing = match text(&s["kind"]) {
            "kept" => NoticeStanding::Kept,
            "held" => NoticeStanding::Held {
                device: s["device"].as_bool().unwrap(),
                person: ids(&s["person"]),
            },
            "other" => NoticeStanding::Other {
                holds: s["holds"].as_bool().unwrap(),
                expected: s["expected"].as_bool().unwrap(),
                entry: (!s["entry"].is_null()).then(|| listed(&s["entry"])),
            },
            other => panic!("unknown standing {other}"),
        };
        let taken = DeclineNotice {
            grants: ids(&case["grants"]),
            senior: id(&case["senior"]),
            ..notice.clone()
        };
        let effect = match notice_effect(&taken, &standing) {
            NoticeEffect::Nothing => json!({"effect": "nothing"}),
            NoticeEffect::Forget => json!({"effect": "forget"}),
            NoticeEffect::List(grant) => json!({"effect": "list", "grants": [h(grant.0)]}),
        };
        assert_eq!(effect, case["effect"], "{}", case["name"]);
    }

    let grant = |value: &Json| (!value.is_null()).then(|| id(value));
    for case in v["listed"].as_array().unwrap() {
        let entry = listed(&case["entry"]);
        assert_eq!(
            entry.fails_early(&id(&case["event"])),
            case["early"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
        assert_eq!(
            entry.rests(grant(&case["device"]), grant(&case["person"])),
            case["rests"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
}

/// A notice with no grant, with 65, or whose senior grant is not among
/// them is `Malformed`, as are a signature of the wrong length and an
/// unknown key.
#[test]
fn a_notice_out_of_bounds_is_malformed() {
    let v = family("decline_notice");
    let signer = FixtureKeys::from_identity_seed(&History::seed(LIST_PREFIX, "d1")).signer();
    let base = DeclineNotice {
        space: array(&v["space"]),
        grants: ids(&v["grants"]),
        senior: id(&v["senior"]),
        notice: array::<NOTICE_ID_BYTES>(&v["id"]),
        person: array(&v["person"]),
        device: *signer.device_id(),
        expires_at: v["expires_at"].as_u64().unwrap(),
    };
    let many: Vec<EventId> = (0..=MAX_NOTICE_GRANTS)
        .map(|i| EventId(example(&format!("admission/notice/many/{i}"))))
        .collect();
    let at_bound = DeclineNotice {
        grants: many[..MAX_NOTICE_GRANTS].to_vec(),
        senior: many[0],
        ..base.clone()
    };
    assert!(DeclineNotice::read(&at_bound.sign(&signer)).is_ok());
    for bad in [
        DeclineNotice {
            grants: many.clone(),
            senior: many[0],
            ..base.clone()
        },
        DeclineNotice {
            grants: Vec::new(),
            ..base.clone()
        },
        DeclineNotice {
            senior: EventId([7; 32]),
            ..base.clone()
        },
    ] {
        assert_eq!(
            DeclineNotice::read(&bad.sign(&signer)).map(|_| ()),
            Err(frasil_base::ErrorClass::Malformed.into())
        );
    }
    let mut signed = base.sign(&signer);
    signed.pop();
    assert!(DeclineNotice::read(&signed).is_err());
}
