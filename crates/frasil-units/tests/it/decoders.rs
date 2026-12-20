//! The decoders' properties that the fuzz targets check (`fuzz/fuzz_targets/
//! units_*.rs`), run here over every byte string of units.json and
//! mutations of each: no decoder panics, and what one accepts is the one
//! encoding of what it returns.

use crate::common;

use common::*;
use frasil_crypto::primitives::sha256;
use frasil_units::body::Body;
use frasil_units::granted::{
    copy_entry_bytes, granted_copy_content, read_granted_copy, read_part_entry,
};
use frasil_units::inner::Inner;
use frasil_units::messages::{Received, SyncMessage};
use frasil_units::objects::check_stored_chunked;
use frasil_units::own::{ListEventsBody, SystemState};
use frasil_units::snapshot::{SpaceSnapshot, StreamSnapshot};
use frasil_units::statement::HeadStatement;
use frasil_units::types;
use frasil_units::unit::Unit;
use serde_json::Value as Json;

const STREAM: [u8; 16] = [1; 16];

fn strings(value: &Json, out: &mut Vec<Vec<u8>>) {
    match value {
        Json::String(text) => {
            if let Ok(bytes) = frasil_testkit::hex::decode(text)
                && !bytes.is_empty()
            {
                out.push(bytes);
            }
        }
        Json::Array(items) => items.iter().for_each(|item| strings(item, out)),
        Json::Object(map) => map.values().for_each(|item| strings(item, out)),
        _ => {}
    }
}

/// Each byte string, and its unit's or message's inner byte strings, with
/// a few mutations: truncated, a byte flipped, a byte appended.
fn inputs() -> Vec<Vec<u8>> {
    let file = frasil_testkit::vectors::VectorFile::load(FILE).unwrap();
    let mut out = Vec::new();
    for (_, value) in file.families() {
        strings(value, &mut out);
    }
    let mut more = Vec::new();
    for bytes in &out {
        if bytes.len() > 4096 {
            continue;
        }
        more.push(bytes[..bytes.len() / 2].to_vec());
        for at in [0, bytes.len() / 3, bytes.len() / 2, bytes.len() - 1] {
            let mut flipped = bytes.clone();
            flipped[at] ^= 0x01;
            more.push(flipped);
        }
        let mut longer = bytes.clone();
        longer.push(0);
        more.push(longer);
    }
    out.extend(more);
    out
}

fn check(data: &[u8]) {
    if let Ok(body) = Body::read(data) {
        assert_eq!(body.encode(), data);
    }
    for snapshot in [false, true] {
        if let Ok(inner) = Inner::read(data, snapshot, &STREAM, None) {
            assert_eq!(inner.encode(), data);
        }
    }
    if let Ok(unit) = Unit::check_at_peer(data) {
        assert_eq!(unit.body.encode(), unit.event.unverified_body());
    }
    if let Ok(state) = SystemState::read(data) {
        assert_eq!(state.encode().as_deref(), Ok(data));
    }
    if let Ok(body) = ListEventsBody::read(data) {
        assert_eq!(body.encode(), data);
    }
    if let Ok(copy) = read_granted_copy(data) {
        assert_eq!(granted_copy_content(&copy).as_deref(), Ok(data));
    }
    if let Ok(entry) = read_part_entry(data) {
        assert!(!entry.is_empty());
        assert_eq!(copy_entry_bytes(&entry).as_deref(), Ok(data));
    }
    if let Ok(snapshot) = StreamSnapshot::read(data, &STREAM, types::RECORDS) {
        assert_eq!(snapshot.encode(), data);
    }
    let mut locator = [0; 64];
    locator[32..].copy_from_slice(&sha256(&[data]));
    let _ = check_stored_chunked(data, &locator, 64);
    match SyncMessage::read(data) {
        Ok(Received::Message(message)) => assert_eq!(message.encode(), data),
        Ok(Received::Ignored { type_code }) => assert!(type_code >= 64),
        Err(_) => {}
    }
    let _ = HeadStatement::read(data, &space(), |_| true);
    if let Ok(snapshot) = SpaceSnapshot::decode(data) {
        assert_eq!(snapshot.encode().as_deref(), Ok(data));
    }
    let _ = SpaceSnapshot::read(data, &space(), &());
}

#[test]
fn decoders_accept_one_encoding_and_never_panic() {
    let inputs = inputs();
    assert!(inputs.len() > 500);
    for data in &inputs {
        check(data);
        // The CBOR byte strings inside each input, such as a snapshot's map
        // inside its signed array, or a unit's body inside its event.
        if let Ok(value) = frasil_base::cbor::decode(data) {
            let mut inner = Vec::new();
            collect(&value, &mut inner);
            for bytes in inner {
                check(&bytes);
            }
        }
    }
}

fn collect(value: &frasil_base::cbor::Value, out: &mut Vec<Vec<u8>>) {
    use frasil_base::cbor::Value;
    match value {
        Value::Bytes(bytes) if bytes.len() > 1 => out.push(bytes.clone()),
        Value::Array(items) => items.iter().for_each(|item| collect(item, out)),
        Value::Map(map) => map.values().for_each(|item| collect(item, out)),
        _ => {}
    }
}

/// units.md, 2.12, "Granted copies": one refusal per rule of the copy's
/// and the entry's tables, `UnsupportedVersion` for a later version's key
/// and `Malformed` for every other.
#[test]
fn a_granted_copy_refuses_what_its_tables_do_not_allow() {
    use frasil_base::ErrorClass::{Malformed, UnsupportedVersion};
    use frasil_base::cbor::{Map, Value};
    let fixtures = family("fixtures");
    let genesis = bytes(&fixtures["genesis"]["signed"]);
    let gid = array::<32>(&fixtures["genesis"]["id"]);
    let person = bytes(&fixtures["person"]["first_event"]);
    let b = |bytes: &[u8]| Value::from(bytes);
    let map = |pairs: Vec<(u64, Value)>| Value::Map(pairs.into_iter().collect::<Map>());
    let ids = |n: usize| -> Vec<Value> {
        let mut ids: Vec<[u8; 32]> = (0..n)
            .map(|i| sha256(&[&(i as u32).to_be_bytes()[..]]))
            .collect();
        ids.sort_unstable();
        ids.into_iter().map(Value::from).collect()
    };
    let locator = |n: u8| Value::from([n; 64]);
    let inline = |entry: Value| map(vec![(1, Value::from(gid)), (2, b(&entry.encode()))]);
    let by_parts = |parts: Vec<Value>| map(vec![(1, Value::from(gid)), (3, Value::Array(parts))]);
    let part = |n: u8, carries: Vec<Value>| Value::Array(vec![locator(n), Value::Array(carries)]);
    let stub = |items: Vec<Value>| map(vec![(2, Value::Array(vec![Value::Array(items)]))]);
    let stub_items = |kind: u64, stream: bool| {
        let mut items = vec![
            Value::from([1u8; 32]),
            Value::from([2u8; 32]),
            Value::from(1u64),
            Value::from(1u64),
            Value::from(kind),
        ];
        if stream {
            items.push(Value::from([3u8; 16]));
        }
        items
    };
    let unjoined = || (8, Value::Array(ids(1)));
    let good = inline(map(vec![unjoined()]));
    assert!(read_granted_copy(&good.encode()).is_ok());
    let mut indefinite = vec![0xbf];
    for (key, value) in [(1u64, Value::from(gid)), (8, Value::Array(ids(1)))] {
        indefinite.extend(Value::from(key).encode());
        indefinite.extend(value.encode());
    }
    indefinite.push(0xff);
    let cases: Vec<(&str, Vec<u8>, frasil_base::ErrorClass)> = vec![
        (
            "neither key 2 nor key 3",
            map(vec![(1, Value::from(gid))]).encode(),
            Malformed,
        ),
        (
            "a content key a later version defines",
            map(vec![
                (1, Value::from(gid)),
                (2, b(&map(vec![unjoined()]).encode())),
                (4, b(b"")),
            ])
            .encode(),
            UnsupportedVersion,
        ),
        (
            "content key 0",
            map(vec![
                (0, b(b"")),
                (1, Value::from(gid)),
                (2, b(&map(vec![unjoined()]).encode())),
            ])
            .encode(),
            Malformed,
        ),
        (
            "a 31-byte space",
            map(vec![
                (1, b(&gid[..31])),
                (3, Value::Array(vec![part(1, ids(1))])),
            ])
            .encode(),
            Malformed,
        ),
        (
            "65 parts",
            by_parts((0..65).map(|n| part(n, ids(1))).collect()).encode(),
            Malformed,
        ),
        (
            "parts out of order",
            by_parts(vec![part(2, ids(1)), part(1, ids(1))]).encode(),
            Malformed,
        ),
        (
            "an empty carries",
            by_parts(vec![part(1, Vec::new())]).encode(),
            Malformed,
        ),
        (
            "carries out of order",
            by_parts(vec![part(1, ids(2).into_iter().rev().collect())]).encode(),
            Malformed,
        ),
        (
            "an empty entry",
            inline(map(Vec::new())).encode(),
            Malformed,
        ),
        (
            "an entry key a later version defines",
            inline(map(vec![unjoined(), (10, b(b""))])).encode(),
            UnsupportedVersion,
        ),
        (
            "key 9 with neither key 6, 7 nor 8",
            inline(map(vec![
                (1, Value::Array(vec![b(&genesis)])),
                (9, Value::from([1u8; 32])),
            ]))
            .encode(),
            Malformed,
        ),
        (
            "a key 9 of 31 bytes",
            inline(map(vec![unjoined(), (9, b(&[1u8; 31]))])).encode(),
            Malformed,
        ),
        (
            "a stub of kind 2",
            inline(stub(stub_items(2, false))).encode(),
            Malformed,
        ),
        (
            "a stub of five elements",
            inline(stub(stub_items(4, false))).encode(),
            Malformed,
        ),
        (
            "placed out of order",
            inline(map(vec![(
                6,
                Value::Array(
                    ids(2)
                        .into_iter()
                        .rev()
                        .map(|id| Value::Array(vec![id, Value::Array(Vec::new())]))
                        .collect(),
                ),
            )]))
            .encode(),
            Malformed,
        ),
        (
            "an at of 65",
            inline(map(vec![(
                6,
                Value::Array(vec![Value::Array(vec![
                    Value::from([1u8; 32]),
                    Value::Array(ids(65)),
                ])]),
            )]))
            .encode(),
            Malformed,
        ),
        (
            "a record triple with a 63-byte locator",
            inline(map(vec![(
                7,
                Value::Array(vec![Value::Array(vec![
                    Value::from([1u8; 32]),
                    Value::from([2u8; 32]),
                    b(&[3u8; 63]),
                ])]),
            )]))
            .encode(),
            Malformed,
        ),
        (
            "a list event that is not two byte strings",
            inline(map(vec![(5, Value::Array(vec![b(b"no event")]))])).encode(),
            Malformed,
        ),
        ("indefinite-length CBOR", indefinite, Malformed),
    ];
    // The well-formed stub that the refusals of key 2 vary.
    assert!(read_granted_copy(&inline(stub(stub_items(4, true))).encode()).is_ok());
    for (name, content, class) in cases {
        assert_eq!(
            read_granted_copy(&content).map(|_| ()),
            Err(class),
            "{name}"
        );
    }

    // The events of keys 1 and 5 are not decoded: one that does not decode,
    // events of two logs or of another space than the copy's are read, and
    // left to whoever takes them.
    let unread = genesis[..genesis.len() - 1].to_vec();
    let forged = {
        let outer = frasil_base::cbor::decode(&genesis).unwrap();
        let [event, signature] = outer.as_array().unwrap() else {
            unreachable!()
        };
        let mut signature = signature.as_bytes().unwrap().to_vec();
        signature[0] ^= 1;
        Value::Array(vec![event.clone(), Value::from(signature.as_slice())]).encode()
    };
    for (name, events) in [
        ("an event that does not decode", vec![b(&unread)]),
        ("an event whose signature does not verify", vec![b(&forged)]),
        ("events of two logs", vec![b(&genesis), b(&person)]),
    ] {
        let content = inline(map(vec![(1, Value::Array(events))])).encode();
        let copy = read_granted_copy(&content).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(granted_copy_content(&copy).unwrap(), content, "{name}");
    }
    let other = map(vec![
        (1, Value::from([9u8; 32])),
        (
            2,
            b(&map(vec![(1, Value::Array(vec![b(&genesis)]))]).encode()),
        ),
    ])
    .encode();
    assert!(read_granted_copy(&other).is_ok(), "another space's events");
    let bad_list = forged.clone();
    let content = inline(map(vec![(5, Value::Array(vec![b(&bad_list)]))])).encode();
    assert!(
        read_granted_copy(&content).is_ok(),
        "a list event whose signature does not verify"
    );
}

/// units.md, 2.12, "Granted copies": each count of the copy's and the
/// entry's tables is read at its bound and refused one past it, an array
/// that is present holds an item, and an ID stands once in its array.
#[test]
fn a_granted_copy_holds_its_counts_at_their_bounds() {
    use frasil_base::cbor::{Map, Value};
    let fixtures = family("fixtures");
    let genesis = bytes(&fixtures["genesis"]["signed"]);
    let gid = array::<32>(&fixtures["genesis"]["id"]);
    let map = |pairs: Vec<(u64, Value)>| Value::Map(pairs.into_iter().collect::<Map>());
    let ids = |n: usize| -> Vec<Value> {
        let mut ids: Vec<[u8; 32]> = (0..n)
            .map(|i| sha256(&[&(i as u32).to_be_bytes()[..]]))
            .collect();
        ids.sort_unstable();
        ids.into_iter().map(Value::from).collect()
    };
    let twice = |id: Value| Value::Array(vec![id.clone(), id]);
    let locator = |n: usize| {
        let half = sha256(&[b"locator", &(n as u32).to_be_bytes()[..]]);
        let mut locator = [0u8; 64];
        locator[..32].copy_from_slice(&half);
        locator[32..].copy_from_slice(&half);
        locator
    };
    let locators = |n: usize| {
        let mut locators: Vec<[u8; 64]> = (0..n).map(locator).collect();
        locators.sort_unstable();
        locators
    };
    let inline = |key: u64, items: Vec<Value>| {
        map(vec![
            (1, Value::from(gid)),
            (
                2,
                Value::from(map(vec![(key, Value::Array(items))]).encode().as_slice()),
            ),
        ])
        .encode()
    };
    let by_parts =
        |parts: Vec<Value>| map(vec![(1, Value::from(gid)), (3, Value::Array(parts))]).encode();
    let part = |locator: [u8; 64], carries: Vec<Value>| {
        Value::Array(vec![Value::from(locator), Value::Array(carries)])
    };
    let parts = |n: usize| -> Vec<Value> {
        locators(n)
            .into_iter()
            .map(|locator| part(locator, ids(1)))
            .collect()
    };
    let stubs = |n: usize| -> Vec<Value> {
        ids(n)
            .into_iter()
            .map(|id| {
                Value::Array(vec![
                    id,
                    Value::from([2u8; 32]),
                    Value::from(1u64),
                    Value::from(1u64),
                    Value::from(4u64),
                    Value::from([3u8; 16]),
                ])
            })
            .collect()
    };
    let pairs = |n: usize, second: &dyn Fn() -> Value| -> Vec<Value> {
        ids(n)
            .into_iter()
            .map(|id| Value::Array(vec![id, second()]))
            .collect()
    };
    let body_key = || Value::from([7u8; 32]);
    let no_place = || Value::Array(Vec::new());
    let proofs = |n: usize| -> Vec<Value> {
        let proof = Value::Array(vec![
            Value::from(1u64),
            Value::from(&b"first"[..]),
            Value::from(&b"second"[..]),
        ])
        .encode();
        (0..n).map(|_| Value::from(proof.as_slice())).collect()
    };
    let records = |n: usize| -> Vec<Value> {
        ids(n)
            .into_iter()
            .map(|id| Value::Array(vec![id, Value::from([5u8; 32]), Value::from(locator(0))]))
            .collect()
    };
    let events = |n: usize| -> Vec<Value> { (0..n).map(|_| Value::from(&genesis[..])).collect() };
    // List events with distinct IDs, ascending: outer arrays whose event
    // bytes differ, which is all the reading of key 5 looks at.
    let lists = |n: usize| -> Vec<Value> {
        let mut lists: Vec<(frasil_events::EventId, Vec<u8>)> = (0..n)
            .map(|i| {
                let signed = Value::Array(vec![
                    Value::from(&(i as u32).to_be_bytes()[..]),
                    Value::from(&[0u8; 64][..]),
                ])
                .encode();
                (
                    frasil_units::granted::signed_event_id(&signed).unwrap(),
                    signed,
                )
            })
            .collect();
        lists.sort_unstable();
        lists
            .into_iter()
            .map(|(_, signed)| Value::from(signed.as_slice()))
            .collect()
    };
    let at = |n: usize| {
        vec![Value::Array(vec![
            Value::from([1u8; 32]),
            Value::Array(ids(n)),
        ])]
    };

    let accepted: Vec<(&str, Vec<u8>)> = vec![
        ("64 parts", by_parts(parts(64))),
        ("8,192 carries", by_parts(vec![part(locator(0), ids(8192))])),
        ("4,096 events", inline(1, events(4096))),
        ("8,192 stubs", inline(2, stubs(8192))),
        ("4,096 body keys", inline(3, pairs(4096, &body_key))),
        ("256 proofs", inline(4, proofs(256))),
        ("4,096 list events", inline(5, lists(4096))),
        ("4,096 places", inline(6, pairs(4096, &no_place))),
        ("an at of 64", inline(6, at(64))),
        ("16 records", inline(7, records(16))),
        ("4,096 unjoined", inline(8, ids(4096))),
    ];
    for (name, content) in accepted {
        let copy = read_granted_copy(&content).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(granted_copy_content(&copy).unwrap(), content, "{name}");
    }

    let one = || ids(1).remove(0);
    let mut after = inline(8, ids(1));
    after.push(0);
    let refused: Vec<(&str, Vec<u8>)> = vec![
        ("no part", by_parts(Vec::new())),
        ("8,193 carries", by_parts(vec![part(locator(0), ids(8193))])),
        (
            "a locator twice",
            by_parts(vec![part(locator(0), ids(1)), part(locator(0), ids(1))]),
        ),
        (
            "an ID twice in carries",
            by_parts(vec![Value::Array(vec![
                Value::from(locator(0)),
                twice(one()),
            ])]),
        ),
        ("no event", inline(1, Vec::new())),
        ("4,097 events", inline(1, events(4097))),
        ("8,193 stubs", inline(2, stubs(8193))),
        ("no body key", inline(3, Vec::new())),
        ("4,097 body keys", inline(3, pairs(4097, &body_key))),
        (
            "a body key's event twice",
            inline(3, vec![pairs(1, &body_key).remove(0); 2]),
        ),
        ("no proof", inline(4, Vec::new())),
        ("257 proofs", inline(4, proofs(257))),
        ("no list event", inline(5, Vec::new())),
        ("4,097 list events", inline(5, lists(4097))),
        (
            "a list event twice",
            inline(5, vec![Value::from(&genesis[..]); 2]),
        ),
        ("no place", inline(6, Vec::new())),
        ("4,097 places", inline(6, pairs(4097, &no_place))),
        (
            "a list event's place twice",
            inline(6, vec![pairs(1, &no_place).remove(0); 2]),
        ),
        ("an at of 65", inline(6, at(65))),
        (
            "an ID twice in at",
            inline(
                6,
                vec![Value::Array(vec![Value::from([1u8; 32]), twice(one())])],
            ),
        ),
        ("no record", inline(7, Vec::new())),
        ("17 records", inline(7, records(17))),
        (
            "records out of order",
            inline(7, records(2).into_iter().rev().collect()),
        ),
        (
            "a checkpoint twice",
            inline(7, vec![records(1).remove(0); 2]),
        ),
        ("no unjoined", inline(8, Vec::new())),
        ("4,097 unjoined", inline(8, ids(4097))),
        (
            "an ID twice in unjoined",
            map(vec![
                (1, Value::from(gid)),
                (
                    2,
                    Value::from(map(vec![(8, twice(one()))]).encode().as_slice()),
                ),
            ])
            .encode(),
        ),
        ("a byte after the content", after),
    ];
    for (name, content) in refused {
        assert_eq!(
            read_granted_copy(&content).map(|_| ()),
            Err(frasil_base::ErrorClass::Malformed),
            "{name}"
        );
    }
}

/// units.md, 2.12, "Parts": a part's entry holds keys 1 to 5 only, a later
/// version's key is told apart, and its plaintext is read at 4,194,304
/// bytes and refused one past it, before it is decoded.
#[test]
fn a_parts_entry_holds_what_verifies_by_itself_within_its_size() {
    use frasil_base::ErrorClass::{Malformed, TooLarge, UnsupportedVersion};
    use frasil_base::cbor::{Map, Value};
    use frasil_units::limits::granted::MAX_PART_BYTES;
    let fixtures = family("fixtures");
    let genesis = bytes(&fixtures["genesis"]["signed"]);
    let map = |pairs: Vec<(u64, Value)>| Value::Map(pairs.into_iter().collect::<Map>());
    let events = || (1, Value::Array(vec![Value::from(&genesis[..])]));
    let id = || Value::Array(vec![Value::from([1u8; 32])]);
    assert!(read_part_entry(&map(vec![events()]).encode()).is_ok());
    for (name, key, value, class) in [
        (
            "a place",
            6,
            Value::Array(vec![Value::Array(vec![
                Value::from([1u8; 32]),
                Value::Array(Vec::new()),
            ])]),
            Malformed,
        ),
        (
            "a record",
            7,
            Value::Array(vec![Value::Array(vec![
                Value::from([1u8; 32]),
                Value::from([2u8; 32]),
                Value::from([3u8; 64]),
            ])]),
            Malformed,
        ),
        ("an unjoined ID", 8, id(), Malformed),
        ("a checkpoint", 9, Value::from([1u8; 32]), Malformed),
        ("a later version's key", 10, id(), UnsupportedVersion),
    ] {
        assert_eq!(
            read_part_entry(&map(vec![events(), (key, value)]).encode()),
            Err(class),
            "{name}"
        );
    }
    // A map of key 1 holding one byte string: the map's head, the key, the
    // array's head and a byte string head of five bytes are 8 bytes.
    let sized = |total: u64| {
        let entry = map(vec![(
            1,
            Value::Array(vec![Value::from(vec![0u8; total as usize - 8].as_slice())]),
        )])
        .encode();
        assert_eq!(entry.len() as u64, total);
        entry
    };
    let at = read_part_entry(&sized(MAX_PART_BYTES)).unwrap();
    assert_eq!(copy_entry_bytes(&at).unwrap(), sized(MAX_PART_BYTES));
    assert_eq!(read_part_entry(&sized(MAX_PART_BYTES + 1)), Err(TooLarge));
    let mut past = sized(MAX_PART_BYTES);
    past.push(0);
    assert_eq!(read_part_entry(&past), Err(TooLarge), "checked before CBOR");
}
