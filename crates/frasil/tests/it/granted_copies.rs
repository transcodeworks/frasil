//! Granted copies at a replica (units.md, 2.12 and 3.11, "Granted
//! copies"): a `frasil:granted` unit of the system stream is kept valid by
//! every member, and its content is read by its checks. A well-formed copy
//! of a space the roster does not grant changes nothing else at a member;
//! content that fails the checks is refused, as `UnsupportedVersion` when a
//! later version's key is in it and as `Malformed` otherwise; and a system
//! type a replica does not implement stays valid with its content refused
//! (`WrongStream`), as section 2.7 says.

use frasil::advanced::platform::ManualClock;
use frasil::advanced::{AdapterRegistry, ContentOutcome, Engine, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::granted::{CopyEntry, GrantedCopy, Placed, granted_copy_content};
use frasil_units::types;
use std::sync::Arc;

async fn device(key: u8, clock: &Arc<ManualClock>) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone());
    Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .unwrap()
        .0
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &object).await.unwrap();
        }
    }
}

/// Alice, Bob and Carol, each writing in one space that Alice founded.
async fn members() -> (Vec<Engine>, EventId) {
    let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
    let mut d = Vec::new();
    for key in [41, 42, 43] {
        d.push(device(key, &clock).await);
    }
    let space = d[0].create_space().await.unwrap();
    for member in &d[1..] {
        d[0].grant_device(
            space,
            member.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    }
    for member in &d[1..] {
        carry(&d[0], member, space).await;
    }
    (d, space)
}

/// Writes a system unit at the first device and carries it to the others.
async fn write_system(d: &[Engine], space: EventId, type_: &str, content: Vec<u8>) -> EventId {
    let unit = d[0].write_system(space, type_, content).await.unwrap();
    for member in &d[1..] {
        carry(&d[0], member, space).await;
    }
    unit
}

async fn verdict(device: &Engine, space: EventId, unit: EventId) -> (bool, Option<ContentOutcome>) {
    device
        .read(&space, |r| {
            (
                r.status(&unit)
                    .is_some_and(|status| status.class().is_none()),
                r.content_outcome(&unit),
            )
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn a_space_keeps_a_copy_of_a_space_it_does_not_grant_and_takes_nothing_from_it() {
    let (d, space) = members().await;
    // Another space, of Alice alone, which the space does not grant, whose
    // events the copy carries.
    let other = d[0].create_space().await.unwrap();
    let genesis = d[0]
        .events(&other)
        .await
        .into_iter()
        .find(|signed| frasil_events::decode(signed).unwrap().id() == other)
        .expect("the genesis");
    let copy = GrantedCopy {
        space: other,
        entry: Some(CopyEntry {
            events: vec![genesis],
            placed: vec![Placed {
                list_event: EventId([7; 32]),
                at: vec![other],
            }],
            unjoined: vec![other],
            ..CopyEntry::default()
        }),
        parts: Vec::new(),
    };
    let content = granted_copy_content(&copy).unwrap();
    let mut before = Vec::new();
    for device in &d {
        before.push((device.spaces().await, device.missing_objects(&space).await));
    }
    let unit = write_system(&d, space, types::GRANTED, content).await;
    // A feature statement that states nothing, for what a member reports of
    // another system unit's content.
    let statement = write_system(&d, space, types::FEATURES, vec![0xa0]).await;
    for (n, device) in d.iter().enumerate() {
        let (valid, outcome) = verdict(device, space, unit).await;
        assert!(valid, "device {n} holds the copy valid");
        assert_eq!(
            (device.spaces().await, device.missing_objects(&space).await),
            before[n],
            "device {n} holds no replica and asks for no object it did not before"
        );
        if n > 0 {
            assert!(
                device.events(&other).await.is_empty(),
                "device {n} holds no event of the copied space"
            );
        }
        assert!(
            !matches!(
                outcome,
                Some(ContentOutcome::Refused("WrongStream" | "Malformed"))
            ),
            "device {n} reads the copy as a system unit: {outcome:?}"
        );
        assert_eq!(
            outcome,
            verdict(device, space, statement).await.1,
            "device {n} keeps the copy as it keeps another system unit"
        );
    }
}

#[tokio::test]
async fn a_malformed_granted_copy_leaves_its_unit_valid() {
    let (d, space) = members().await;
    // An empty map: neither an inline entry nor a part.
    let unit = write_system(&d, space, types::GRANTED, vec![0xa0]).await;
    for (n, device) in d.iter().enumerate() {
        let (valid, outcome) = verdict(device, space, unit).await;
        assert!(valid, "device {n} holds the unit valid");
        assert_eq!(
            outcome,
            Some(ContentOutcome::Refused("Malformed")),
            "device {n}"
        );
    }
}

/// units.md, 2.12: a copy that holds a key a later version defines, in its
/// content or its inline entry, is refused as `UnsupportedVersion`, so that
/// a reader can tell it from a broken one; the unit stays valid, and the
/// refusal stands as the system stream is read again.
#[tokio::test]
async fn a_granted_copy_of_a_later_version_is_told_apart_from_a_broken_one() {
    use frasil_base::cbor::{Map, Value};
    let (d, space) = members().await;
    let copy = |content_key: Option<u64>, entry_key: (u64, Value)| {
        let entry = Map::from([(8, Value::Array(vec![Value::from([1u8; 32])])), entry_key]);
        let mut content = Map::from([
            (1, Value::from([2u8; 32])),
            (2, Value::from(Value::Map(entry).encode().as_slice())),
        ]);
        if let Some(key) = content_key {
            content.insert(key, Value::from(&b""[..]));
        }
        Value::Map(content).encode()
    };
    let checkpoint = || (9, Value::from([3u8; 32]));
    let content_key = write_system(&d, space, types::GRANTED, copy(Some(4), checkpoint())).await;
    let entry_key = write_system(
        &d,
        space,
        types::GRANTED,
        copy(None, (10, Value::from(&b""[..]))),
    )
    .await;
    // A checkpoint of 31 bytes.
    let broken = write_system(
        &d,
        space,
        types::GRANTED,
        copy(None, (9, Value::from(&[3u8; 31][..]))),
    )
    .await;
    let well_formed = write_system(&d, space, types::GRANTED, copy(None, checkpoint())).await;
    for (n, device) in d.iter().enumerate() {
        let (valid, outcome) = verdict(device, space, well_formed).await;
        assert!(
            valid
                && !matches!(
                    outcome,
                    Some(ContentOutcome::Refused("Malformed" | "UnsupportedVersion"))
                ),
            "device {n}: {outcome:?}"
        );
    }
    for round in 0..2 {
        for (n, device) in d.iter().enumerate() {
            for (unit, class) in [
                (content_key, "UnsupportedVersion"),
                (entry_key, "UnsupportedVersion"),
                (broken, "Malformed"),
            ] {
                let (valid, outcome) = verdict(device, space, unit).await;
                assert!(valid, "round {round}, device {n} holds the unit valid");
                assert_eq!(
                    outcome,
                    Some(ContentOutcome::Refused(class)),
                    "round {round}, device {n}"
                );
            }
        }
        // More of the system stream, read again.
        write_system(&d, space, types::FEATURES, vec![0xa0]).await;
    }
}

/// units.md, 2.7: a replica that does not implement a system type reads
/// it as any other type, so its unit in the system stream stays valid and
/// its content is refused (`WrongStream`). A type this replica lacks
/// stands for it.
#[tokio::test]
async fn a_system_type_a_replica_lacks_stays_valid_with_its_content_refused() {
    let (d, space) = members().await;
    let unit = write_system(&d, space, "frasil:later", vec![0xa0]).await;
    for (n, device) in d.iter().enumerate() {
        let (valid, outcome) = verdict(device, space, unit).await;
        assert!(valid, "device {n} holds the unit valid");
        assert_eq!(
            outcome,
            Some(ContentOutcome::Refused("WrongStream")),
            "device {n}"
        );
    }
}
