//! ext-unhosted-spaces.json's `welcome_key` family (admission.md, "The
//! welcome", key 10; ext-unhosted-spaces.md, "Admission and welcomes"),
//! read in every build: a welcome to an unhosted space carries key 10, which
//! a client that reads keys 1 to 9 only refuses; key 10 of another value is
//! refused; and a welcome whose key 10 disagrees with the genesis is
//! refused (`MarkMismatch`).

use crate::common;

use common::{bytes, text};
use frasil_admission::welcome::{UNHOSTED_KEY, Welcome, check_mark};
use frasil_base::errors::Class;
use serde_json::Value as Json;

fn family() -> Json {
    frasil_testkit::vectors::family("ext-unhosted-spaces.json", "welcome_key")
}

/// How a client that reads welcome keys 1 to 9 only reads a welcome: its
/// map with any other key is `Malformed`.
fn read_keys_1_to_9(data: &[u8]) -> &'static str {
    let value = frasil_base::cbor::decode(data).unwrap();
    let map = value.as_map().unwrap();
    if map.keys().all(|key| (1..=9).contains(key)) && Welcome::read(data).is_ok() {
        "read"
    } else {
        "Malformed"
    }
}

#[test]
fn key_10_marks_a_welcome_to_an_unhosted_space() {
    let f = family();
    assert_eq!(f["key"].as_u64(), Some(UNHOSTED_KEY));
    for case in f["welcomes"].as_array().unwrap() {
        let name = text(&case["name"]);
        let data = bytes(&case["welcome"]);
        let welcome = Welcome::read(&data).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(Some(welcome.unhosted), case["unhosted"].as_bool(), "{name}");
        assert_eq!(welcome.encode(), data, "{name}: one encoding");
        assert_eq!(
            read_keys_1_to_9(&data),
            text(&case["keys_1_to_9"]),
            "{name}"
        );
    }
    for case in f["refusals"].as_array().unwrap() {
        assert_eq!(
            Welcome::read(&bytes(&case["welcome"]))
                .err()
                .map(|class| class.name()),
            Some(text(&case["error"])),
            "{}",
            text(&case["name"])
        );
    }
}

#[test]
fn a_welcome_that_disagrees_with_the_genesis_is_refused() {
    for case in family()["marks"].as_array().unwrap() {
        let outcome = match check_mark(
            case["welcome_unhosted"].as_bool().unwrap(),
            case["genesis_unhosted"].as_bool().unwrap(),
        ) {
            Ok(()) => "taken",
            Err(class) => class.name(),
        };
        assert_eq!(outcome, text(&case["outcome"]), "{case}");
    }
}
