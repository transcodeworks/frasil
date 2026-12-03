//! admission.json's `readmission` family (admission.md, 3.2 The approver,
//! "A device in the roster already", steps 1 to 4): each case's state and
//! offer give its verdict.

use crate::common;

use common::*;
use frasil_admission::JoinerType;
use frasil_admission::Offer;
use frasil_admission::readmission::{Readmission, readmission};
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::state::{MemberState, Seniority};
use frasil_space::{Capability, CapabilityMode, Change, HistoryMode, Level, MemberRef, Via};
use serde_json::Value as Json;

fn code(value: &Json) -> u64 {
    value.as_u64().expect("a code")
}

fn event(value: &Json) -> EventId {
    EventId(array(value))
}

/// The member state a case names; only the fields the decision reads carry
/// the case's values.
fn state(value: &Json) -> Option<MemberState> {
    if value.is_null() {
        return None;
    }
    let grants = value["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(event)
        .collect();
    Some(MemberState {
        level: Level::from_code(code(&value["level"])).unwrap(),
        capabilities: value["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| Capability {
                name: text(&c[0]).to_owned(),
                mode: CapabilityMode::from_code(code(&c[1])).unwrap(),
            })
            .collect(),
        label: value["label"].as_str().map(str::to_owned),
        history: HistoryMode::from_code(code(&value["history"])).unwrap(),
        via: Via::from_code(code(&value["via"])).unwrap(),
        session: (!value["session"].is_null()).then(|| array(&value["session"])),
        replaces: None,
        grants,
        seniority: Seniority {
            epoch: 0,
            height: 0,
            hash: [0; 32],
            grant: event(&value["seniority_grant"]),
        },
        keys: None,
        source: (0, event(&value["source"])),
        expires_at: value["expires_at"].as_u64(),
        rank: None,
    })
}

/// The grant of step 15 the offer gives a device, as
/// `frasil_admission::grant::grant_change` makes it.
fn grant(offer: &Offer, joiner: DeviceId) -> Change {
    let mut change = Change::grant(
        MemberRef::device(joiner),
        offer.level,
        offer.history,
        Via::Code,
    );
    change.capabilities = offer.capabilities.clone();
    change.label = offer.label.clone();
    change.session = offer.session;
    change.replaces = offer.replaces;
    change.expires_at = offer.expires_at();
    change
}

#[test]
fn readmission_cases() {
    let family = family("readmission");
    let approver = DeviceId(array(&family["approver"]));
    let cases = family["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = text(&case["name"]);
        let joiner = DeviceId(array(&case["joiner"]));
        let offer = Offer::read(&bytes(&case["offer"]), JoinerType::Device).unwrap();
        let state = state(&case["state"]);
        let got = readmission(&approver, &joiner, state.as_ref(), &grant(&offer, joiner));
        let want = match text(&case["verdict"]) {
            "SelfGrant" => Readmission::SelfGrant,
            "grant" => Readmission::Grant,
            "AlreadyMember" => Readmission::AlreadyMember,
            "evidence" => Readmission::Evidence(event(&case["grant"])),
            other => panic!("{name}: verdict {other}"),
        };
        assert_eq!(got, want, "{name}");
    }
}
