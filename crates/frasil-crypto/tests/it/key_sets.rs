//! `crypto.json` `key_set_statements`, `key_set_checks` and `key_set_pins`
//! (crypto.md, "Key sets", "Checking a key-set statement", "Key-set pins"
//! and "Test vectors"), through [`frasil_crypto::key_set`].

use frasil_crypto::continuity::ContinuityKey;
use frasil_crypto::device::{DeviceId, HybridKeys, IdentityKey, KeysCommitment, device_id};
use frasil_crypto::key_set::{
    self, Carrier, Entry, EntryState, Pin, PinOutcome, Statement, check_key_set, pin_key_set,
};
use frasil_crypto::schemes::Signer;
use frasil_crypto::{ErrorClass, sizes};
use frasil_testkit::hex;
use frasil_testkit::vectors;
use serde_json::Value as Json;

const FILE: &str = "crypto.json";

fn family(name: &str) -> Json {
    vectors::family(FILE, name)
}

fn bytes(value: &Json) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex")).expect("hex")
}

fn array<const N: usize>(value: &Json) -> [u8; N] {
    bytes(value).try_into().expect("length")
}

/// A fixture device of `fixtures`, as its signer.
fn fixture(name: &str) -> Signer {
    let f = &family("fixtures")[name];
    let xwing: [u8; sizes::XWING_PUBLIC] = array(&f["xwing"]);
    let signer = Signer::from_seeds(
        &array(&f["identity_seed"]),
        &array(&f["mldsa_seed"]),
        Some(&xwing),
    );
    assert_eq!(signer.device_id().0, array::<32>(&f["device_id"]), "{name}");
    signer
}

/// A unit's content with its writer's `ed`, `kc` and device ID, as a
/// case of `key_set_checks` gives them.
struct Read {
    content: Vec<u8>,
    ed: IdentityKey,
    kc: KeysCommitment,
    author: DeviceId,
}

fn read(case: &Json) -> Read {
    let ed = IdentityKey(array(&case["ed"]));
    let kc = KeysCommitment(array(&case["kc"]));
    Read {
        content: bytes(&case["content"]),
        author: device_id(&ed, &kc),
        ed,
        kc,
    }
}

fn carrier(read: &Read) -> Carrier<'_> {
    Carrier {
        content: &read.content,
        author: &read.author,
        ed: &read.ed,
        kc: &read.kc,
    }
}

fn pin_json(pin: &Pin) -> Json {
    serde_json::json!({
        "seq": pin.seq,
        "id": hex::encode(pin.id),
        "prev": pin.prev.map(hex::encode),
        "continuity": hex::encode(pin.continuity),
    })
}

fn pin_of(value: &Json) -> Pin {
    Pin {
        seq: value["seq"].as_u64().unwrap(),
        id: array(&value["id"]),
        prev: (!value["prev"].is_null()).then(|| array(&value["prev"])),
        continuity: array(&value["continuity"]),
    }
}

#[test]
fn statements_their_ids_and_signatures() {
    let family = family("key_set_statements");
    let laptop = fixture("laptop");
    let device = &family["device"];
    let seed: [u8; 32] = array(&device["identity_seed"]);
    let continuity = ContinuityKey::from_identity_seed(&seed);
    assert_eq!(
        continuity.public().as_bytes()[..],
        bytes(&device["continuity_key"])[..]
    );
    assert_eq!(device["device_id"], hex::encode(laptop.device_id().0));
    let codes = family["algorithm_codes"].as_array().unwrap();
    assert_eq!(codes[4]["public_key_bytes"], sizes::SLHDSA_PUBLIC);

    let cases = family["statements"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let entries = case["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| Entry {
                code: u16::try_from(entry["code"].as_u64().unwrap()).unwrap(),
                state: match entry["state"].as_u64().unwrap() {
                    0 => EntryState::Bound,
                    _ => EntryState::Retired,
                },
                hash: array(&entry["hash"]),
            })
            .collect();
        let statement = Statement {
            device: *laptop.device_id(),
            seq: case["seq"].as_u64().unwrap(),
            prev: (!case["prev"].is_null()).then(|| array(&case["prev"])),
            entries,
        };
        let encoded = statement.encode();
        assert_eq!(encoded, bytes(&case["statement"]), "{name}");
        assert_eq!(
            encoded.len() as u64,
            case["statement_bytes"].as_u64().unwrap()
        );
        assert_eq!(
            key_set::statement_id(&encoded),
            array::<32>(&case["statement_id"]),
            "{name}"
        );
        assert_eq!(key_set::tbs(&encoded), bytes(&case["tbs"]), "{name}");
        let signed = key_set::sign(&laptop, &encoded);
        assert_eq!(signed, bytes(&case["signed"]), "{name}");
        assert_eq!(signed.len() as u64, case["signed_bytes"].as_u64().unwrap());
        let decoded = key_set::decode(&signed).unwrap();
        assert_eq!(decoded.statement, statement, "{name}");
        assert_eq!(decoded.id(), key_set::statement_id(&encoded), "{name}");
    }
    // A protocol 1 device's statement is the first.
    let own = Statement::of_device(&laptop, continuity.public());
    assert_eq!(own.encode(), bytes(&cases[0]["statement"]));

    // The largest statement, sixteen entries at the largest `seq`, is the
    // bound a reader checks before decoding (crypto.md, 3.11, step 1).
    assert_eq!(
        family["max_signed_bytes"].as_u64().unwrap(),
        key_set::MAX_SIGNED_BYTES as u64
    );
    let mut too_long = bytes(&cases[0]["signed"]);
    too_long.resize(key_set::MAX_SIGNED_BYTES + 1, 0);
    assert_eq!(
        key_set::decode(&too_long).err(),
        Some(ErrorClass::Malformed)
    );
}

#[test]
fn each_step_of_check_key_set() {
    let laptop = fixture("laptop");
    let phone = fixture("phone");
    let cases = family("key_set_checks");
    let cases = cases.as_array().unwrap();
    let mut steps = std::collections::BTreeSet::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let read = read(case);
        let held: Vec<&HybridKeys> = match case["keys_held"].as_str().unwrap() {
            "the device's keys" => vec![laptop.keys(), phone.keys()],
            "another device's keys only" => vec![phone.keys()],
            other => panic!("{name}: keys {other}"),
        };
        let keys = HybridKeys::find(&read.kc, held);
        let got = check_key_set(&carrier(&read), keys);
        match case["result"].as_str().unwrap() {
            "accepted" => {
                let (_, pin) = got.unwrap_or_else(|class| panic!("{name}: {class:?}"));
                assert_eq!(pin_json(&pin), case["pin"], "{name}");
            }
            class => {
                let expected = ErrorClass::from_name(class).expect("a shared class");
                assert_eq!(got.err(), Some(expected), "{name}");
            }
        }
        steps.insert(name.split(':').next().unwrap().to_owned());
    }
    let expected: std::collections::BTreeSet<String> = ["accepted"]
        .into_iter()
        .map(str::to_owned)
        .chain((1..=10).map(|step| step.to_string()))
        .collect();
    assert_eq!(steps, expected, "a case for each step");
}

#[test]
fn each_step_of_pin_key_set() {
    let cases = family("key_set_pins");
    for case in cases.as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut pin: Option<Pin> = None;
        let mut kept: std::collections::BTreeMap<u64, Vec<Pin>> = Default::default();
        let mut runs = Vec::new();
        for offered in case["offered"].as_array().unwrap() {
            let s = pin_of(offered);
            kept.entry(s.seq).or_default().push(s);
            let (after, ran) = key_set::offer(&s, pin, &kept);
            for (statement, outcome) in ran {
                // Each run is pin_key_set against the pin before it.
                runs.push(serde_json::json!({
                    "statement": pin_json(&statement),
                    "outcome": match outcome {
                        PinOutcome::Pinned => "pinned",
                        PinOutcome::Unchanged => "unchanged",
                        PinOutcome::Conflict => "KeySetConflict",
                    },
                }));
            }
            pin = after;
        }
        let expected: Vec<Json> = case["runs"]
            .as_array()
            .unwrap()
            .iter()
            .map(
                |run| serde_json::json!({"statement": run["statement"], "outcome": run["outcome"]}),
            )
            .collect();
        assert_eq!(runs, expected, "{name}");
        assert_eq!(
            pin.as_ref().map(pin_json),
            Some(case["pin"].clone()),
            "{name}"
        );
        // The single step agrees with the first run of each offer.
        let first = pin_of(&case["offered"][0]);
        assert_eq!(pin_key_set(&first, None), PinOutcome::Pinned, "{name}");
    }
}

#[test]
fn a_device_holder_with_no_xwing_key_is_not_committed() {
    // Step 9: keys with no X-Wing key give entry 3 nothing to name.
    let laptop = fixture("laptop");
    let f = &family("fixtures")["laptop"];
    let no_xwing = Signer::from_seeds(&array(&f["identity_seed"]), &array(&f["mldsa_seed"]), None);
    let continuity = ContinuityKey::from_identity_seed(&array(&f["identity_seed"]));
    let mut statement = Statement::of_device(&laptop, continuity.public());
    statement.device = *no_xwing.device_id();
    let signed = key_set::sign(&no_xwing, &statement.encode());
    let author = *no_xwing.device_id();
    let carrier = Carrier {
        content: &signed,
        author: &author,
        ed: no_xwing.identity_key(),
        kc: no_xwing.kc(),
    };
    assert_eq!(
        check_key_set(&carrier, Some(no_xwing.keys())).err(),
        Some(ErrorClass::NotCommitted)
    );
}
