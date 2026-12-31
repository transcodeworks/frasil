//! frasil-space's checkpoint record in both forms (roster.md, 2.8, "The two
//! forms"): a record whose keys 2, 3 and 10 come from arbitrary bytes. The
//! two readers agree with each other and with the rules for those keys, and
//! a record that reads writes its one encoding again.
#![no_main]

use frasil_base::ErrorClass;
use frasil_base::cbor::Value;
use frasil_events::EventId;
use frasil_space::checkpoint_record::{Record, names_later_feature, read_link};
use frasil_space::{ReadRecord, RecordFault, RecordMode, RecordSink, RecordStream};
use libfuzzer_sys::fuzz_target;

/// A value for key 3 or key 10 from the next bytes of `data`.
fn value(data: &mut &[u8]) -> Option<Value> {
    let (&kind, rest) = data.split_first()?;
    *data = rest;
    let mut take = |n: usize| -> Vec<u8> {
        let n = n.min(data.len());
        let (head, tail) = data.split_at(n);
        *data = tail;
        head.to_vec()
    };
    Some(match kind % 6 {
        0 => Value::Bytes(take(32)),
        1 => Value::Bytes(take(usize::from(kind >> 3))),
        2 => Value::Array(vec![Value::Bytes(take(32))]),
        3 => Value::Unsigned(u64::from(kind >> 3)),
        _ => {
            let count = usize::from(kind >> 3) % 20;
            let mut items = Vec::new();
            for _ in 0..count {
                let pair = take(2);
                let n = pair.iter().fold(0u64, |n, &b| n << 8 | u64::from(b));
                items.push(if kind % 6 == 4 {
                    Value::Unsigned(n % 8)
                } else {
                    Value::Unsigned(n)
                });
            }
            Value::Array(items)
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let mut data = data;
    let Some((&epoch, rest)) = data.split_first() else {
        return;
    };
    data = rest;
    let base = Record {
        epoch: 1,
        previous: None,
        members: Vec::new(),
        policy: Default::default(),
        tips: Default::default(),
        forks: Default::default(),
        heard: Vec::new(),
        uses: Vec::new(),
    };
    let Ok(Value::Map(mut map)) = frasil_base::cbor::decode(&base.encode()) else {
        unreachable!()
    };
    map.insert(2, Value::Unsigned(u64::from(epoch % 4)));
    if let Some(previous) = value(&mut data) {
        map.insert(3, previous);
    }
    if let Some(uses) = value(&mut data) {
        map.insert(10, uses);
    }
    let encoded = Value::Map(map.clone()).encode();
    let read = Record::read(&encoded);
    for mode in [RecordMode::Build, RecordMode::Summary] {
        let mut stream = RecordStream::new(mode);
        stream.feed(&encoded);
        match (stream.finish(), &read) {
            (Ok(ReadRecord::Built(record)), Ok(want)) => assert_eq!(&record, want),
            (Ok(ReadRecord::Summary(summary)), Ok(want)) => {
                assert_eq!(summary.uses, want.uses);
                assert_eq!(summary.previous, want.previous);
            }
            (Err(RecordFault::Class(got)), Err(want)) => assert_eq!(&got, want),
            (Err(RecordFault::Extension(link)), Err(want)) => {
                assert_eq!(*want, ErrorClass::ExtensionRequired.into());
                assert_eq!(link, read_link(&encoded));
            }
            _ => panic!("stream and whole record disagree"),
        }
    }
    let names_later = matches!(map.get(&10), Some(Value::Array(items))
        if items.iter().any(|f| matches!(f, Value::Unsigned(f) if names_later_feature(*f))));
    if names_later {
        assert_eq!(read, Err(ErrorClass::ExtensionRequired.into()));
    }
    if let Ok(record) = read {
        let second = map.contains_key(&10);
        assert_eq!(record.uses.is_empty(), !second);
        assert_eq!(
            matches!(map.get(&3), Some(Value::Array(_))),
            second && record.epoch > 1
        );
        assert!(!second || record.epoch > 1);
        let previous = match map.get(&3) {
            Some(Value::Array(items)) => items.first(),
            other => other,
        };
        assert_eq!(
            record.previous,
            previous.map(|v| EventId(v.as_byte_array::<32>().unwrap()))
        );
        assert_eq!(record.encode(), encoded);
    }
});
