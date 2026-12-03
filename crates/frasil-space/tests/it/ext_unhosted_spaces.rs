//! ext-unhosted-spaces.json (ext-unhosted-spaces.md, "The descriptor key",
//! and the table "A core implementation that lacks this extension"):
//!
//! - `descriptors`: with the extension, an unhosted space's descriptor reads
//!   as [`DescriptorKind::Unhosted`] and encodes to the same bytes; key 5 of
//!   another value is `Malformed`; key 5 beside key 2, or beside a key from
//!   6, is a later document's, and holds the space;
//! - `lacking`: read as an implementation that lacks the extension reads
//!   it ([`frasil_space::as_lacking_unhosted`], in every build), the same
//!   descriptor is a later document's, the genesis is valid and every later
//!   event is held `ExtensionRequired`, and the genesis still carries the
//!   mark, which every client recognises;
//! - `grant`: an edge of the grant graph to an unhosted space never counts
//!   (`GrantOfReserved`), with or without the extension.

use crate::common;

use common::{array, bytes, named, text};
use frasil_base::errors::Class;
use frasil_events::EventId;
use frasil_space::graph::{GrantInForce, GrantTarget, SpaceGrants, edge_verdicts};
use frasil_space::{Descriptor, DescriptorKind, Level};
use serde_json::Value as Json;
use std::collections::BTreeMap;

const FILE: &str = "ext-unhosted-spaces.json";

fn family(name: &str) -> Json {
    frasil_testkit::vectors::family(FILE, name)
}

#[cfg(feature = "ext-unhosted-spaces")]
#[test]
fn an_unhosted_descriptor_reads_and_encodes_and_others_are_refused_or_held() {
    let f = family("descriptors");
    for case in f["accepted"].as_array().unwrap() {
        let name = text(case, "name");
        let data = bytes(case, "descriptor");
        let descriptor = Descriptor::read(&data).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(descriptor.kind, DescriptorKind::Unhosted, "{name}");
        assert!(case["unhosted"].as_bool().unwrap(), "{name}");
        assert_eq!(descriptor.parent, None, "{name}");
        assert_eq!(
            descriptor.application.as_deref(),
            case["application"].as_str(),
            "{name}"
        );
        assert_eq!(descriptor.encode(), data, "{name}: one encoding");
        assert!(frasil_space::ext::check_descriptor(&descriptor).is_ok());
    }
    for case in f["refusals"].as_array().unwrap() {
        assert_eq!(
            Descriptor::read(&bytes(case, "descriptor"))
                .err()
                .map(|class| class.name()),
            Some(text(case, "error")),
            "{}",
            text(case, "name")
        );
    }
    for case in f["held"].as_array().unwrap() {
        let name = text(case, "name");
        let descriptor =
            Descriptor::read(&bytes(case, "descriptor")).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            descriptor.kind,
            DescriptorKind::Reserved(case["kind"].as_u64().unwrap()),
            "{name}"
        );
        assert_eq!(text(case, "outcome"), "ExtensionRequired");
    }
}

#[test]
fn without_the_extension_an_unhosted_space_is_held() {
    frasil_space::as_lacking_unhosted(held_as_lacking);
}

fn held_as_lacking() {
    use common::space::{Fixture, StandIn};
    use frasil_space::{KeyEventChecks, Limits, Options, OtherLogs, Space, Twins};
    let f = family("lacking");
    let case = &f["descriptor"];
    let descriptor = Descriptor::read(&bytes(case, "descriptor")).unwrap();
    assert_eq!(
        descriptor.kind,
        DescriptorKind::Reserved(case["kind"].as_u64().unwrap())
    );
    assert_eq!(text(case, "outcome"), "ExtensionRequired");
    assert_eq!(
        case["mark"].as_bool(),
        Some(Descriptor::marks_unhosted(&bytes(case, "descriptor")))
    );

    let case = &f["genesis"];
    let others = OtherLogs::none();
    let fixture = Fixture::new(text(case, "history_prefix"), &case["events"]);
    let options = Options {
        keys: &fixture.keys,
        limits: Limits::PROTOCOL,
        others: &others,
        units: &StandIn,
        twins: Twins::Assumed,
        key_checks: KeyEventChecks::Context,
        notices: None,
    };
    let space = Space::resolve(&fixture.log, None, options).unwrap();
    assert!(space.screened().genesis().descriptor.kind.is_reserved());
    assert!(
        space.screened().genesis().unhosted,
        "the mark is recognised"
    );
    for (event, want) in case["verdicts"].as_object().unwrap() {
        let got = fixture.show(space.status(fixture.id(event)).unwrap());
        assert_eq!(got, want.as_str().unwrap(), "{event}");
    }
    assert_eq!(space.valid(), vec![fixture.log.id()]);
}

#[test]
fn a_grant_of_an_unhosted_space_never_counts() {
    let case = family("grant");
    let lacking = family("lacking");
    // The space's own descriptor, as this build reads it: unhosted with
    // the extension, a later document's without it.
    let kind = Descriptor::read(&bytes(&lacking["descriptor"], "descriptor"))
        .unwrap()
        .kind;
    assert!(kind.never_granted());
    let (x, u) = (EventId(named("X")), EventId(named("U")));
    let edge = EventId(array(&case, "edge"));
    let grants = |kind, grants| SpaceGrants {
        kind,
        parent: None,
        grants,
    };
    let spaces = BTreeMap::from([
        (
            x,
            grants(
                DescriptorKind::Space,
                vec![GrantInForce {
                    event: edge,
                    target: GrantTarget::Space(u),
                    level: Level::Write,
                    session: false,
                    capabilities: Vec::new(),
                }],
            ),
        ),
        (u, grants(kind, Vec::new())),
    ]);
    let verdicts = edge_verdicts(&spaces);
    let (_, verdict) = verdicts
        .iter()
        .find(|(e, _)| e.event == edge)
        .expect("the edge has a verdict");
    assert_eq!(
        verdict.err().map(|class| class.name()),
        Some(text(&case, "verdict"))
    );
}

#[test]
fn the_descriptor_key_is_5_of_value_1() {
    let f = family("parameters");
    assert_eq!(
        f["descriptor_key"].as_u64(),
        Some(frasil_space::UNHOSTED_DESCRIPTOR_KEY)
    );
    assert_eq!(f["value"].as_u64(), Some(1));
}
