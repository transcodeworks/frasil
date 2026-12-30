//! Helpers the tests share.

use frasil_base::errors::Class;
use frasil_base::time::Reading;
use frasil_crypto::primitives::sha256;
use frasil_store::tables::{DroppedOrigin, Head, KeyValue, TableValue};
use serde_json::{Value as Json, json};
use std::future::Future;
use std::task::{Context, Poll, Waker};

/// The vector file.
pub const FILE: &str = "at-rest.json";

/// A family of `at-rest.json`, as JSON.
pub fn family(name: &str) -> Json {
    frasil_testkit::vectors::family(FILE, name)
}

/// The bytes of a hex string.
pub fn unhex(text: &str) -> Vec<u8> {
    frasil_testkit::hex::decode(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

/// The bytes of a hex string field.
pub fn bytes(value: &Json, key: &str) -> Vec<u8> {
    let text = value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is not a string"));
    unhex(text)
}

/// The bytes of a hex string field, as an array.
pub fn array<const N: usize>(value: &Json, key: &str) -> [u8; N] {
    bytes(value, key)
        .try_into()
        .unwrap_or_else(|_| panic!("{key} is not {N} bytes"))
}

/// The bytes of a hex string field that may be `null`.
pub fn optional<const N: usize>(value: &Json, key: &str) -> Option<[u8; N]> {
    (!value[key].is_null()).then(|| array(value, key))
}

/// A string field.
pub fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is not a string"))
}

/// The class name a result failed with, or `"accepted"` if it passed, as
/// the vectors write it.
pub fn outcome<T, C: Class>(result: Result<T, C>) -> &'static str {
    result.err().map_or("accepted", Class::name)
}

/// The reference's fixed inputs: SHA-256 of a description, so no value is
/// magic.
pub fn example(name: &str) -> [u8; 32] {
    sha256(&[b"frasil spec example/", name.as_bytes()])
}

/// One byte changed, as the reference changes it: the low bit flipped.
pub fn flip(data: &[u8], at: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    out[at] ^= 1;
    out
}

/// Runs a future that is ready when first polled, as every future of the
/// crate's stores is.
pub fn ready<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the future was not ready"),
    }
}

fn hex(bytes: impl AsRef<[u8]>) -> Json {
    Json::String(frasil_testkit::hex::encode(bytes))
}

fn reading(r: &Reading) -> Json {
    let mut out = json!({"1": r.timeline, "2": r.run});
    if let Some(wall) = r.wall {
        out["3"] = json!(wall);
    }
    out
}

fn ids(ids: &[[u8; 32]]) -> Json {
    Json::Array(ids.iter().map(hex).collect())
}

/// The head as the vectors show an opened one.
pub fn head_json(head: &Head) -> Json {
    let tips: Vec<Json> = head
        .tips
        .iter()
        .map(|t| json!([hex(t.log), hex(t.author), t.seq, hex(t.event)]))
        .collect();
    let mut out = json!({"1": hex(head.store_id), "2": head.generation, "3": tips});
    if let Some(restore) = &head.restore {
        out["4"] = json!(restore.found_at);
        out["5"] = ids(&restore.synced);
    }
    if let Some(revision) = head.revision {
        out["6"] = json!(revision);
    }
    out
}

/// An opened value as the vectors show it: bytes in hex, map keys as text,
/// and the reference's names for the values it splits.
pub fn opened_json(value: &TableValue) -> Json {
    match value {
        TableValue::Head(head) => head_json(head),
        TableValue::Log(log) => {
            json!({"kind": log.kind.code(), "log_key": hex(log.log_key.expose())})
        }
        TableValue::Timeline(r) => reading(r),
        TableValue::Epoch(epoch) => json!(epoch),
        TableValue::NextEndpoint(seed) => hex(seed.expose()),
        TableValue::DepositKeys(keys) => {
            let mut out = json!({
                "1": keys.seen.iter().map(|(id, first)| json!([hex(id), first])).collect::<Vec<_>>(),
                "2": keys
                    .latest
                    .iter()
                    .map(|(id, public, role)| json!([hex(id), hex(public), role]))
                    .collect::<Vec<_>>(),
            });
            if keys.inconsistent {
                out["3"] = json!(1);
            }
            if let Some(paused) = &keys.paused {
                out["4"] = reading(paused);
            }
            out
        }
        TableValue::Token(token) => hex(token.expose()),
        TableValue::Deposit(deposit) => {
            let mut out = json!({
                "1": deposit.peer,
                "2": hex(deposit.address),
                "3": hex(&deposit.item),
                "4": reading(&deposit.first),
                "5": deposit.attempts,
                "6": deposit.next,
            });
            if let Some(token) = &deposit.token {
                out["7"] = hex(token.expose());
            }
            out
        }
        TableValue::Forgotten(forgotten) => {
            let mut out = json!({
                "1": ids(&forgotten.grants),
                "2": forgotten.since,
            });
            if !forgotten.welcomed.is_empty() {
                out["3"] = ids(&forgotten.welcomed);
            }
            if forgotten.noticed {
                out["5"] = json!(1);
            }
            out
        }
        TableValue::Expected(since) => json!({"1": since}),
        TableValue::Notice(notice) => {
            let mut out = json!({
                "1": hex(notice.space),
                "2": ids(&notice.grants),
                "3": notice.since,
                "4": notice.expires_at,
            });
            if let Some(did) = notice.did {
                out["5"] = json!(did.code());
            }
            out
        }
        TableValue::KeySet(pin) => {
            let mut out = json!({
                "1": pin.seq,
                "2": hex(pin.statement),
                "4": hex(pin.continuity),
            });
            if let Some(prev) = pin.prev {
                out["3"] = json!(hex(prev));
            }
            if !pin.conflicts.is_empty() {
                out["5"] = Json::Array(
                    pin.conflicts
                        .iter()
                        .map(|conflict| {
                            json!([conflict.seq, hex(conflict.statement), hex(conflict.space)])
                        })
                        .collect(),
                );
            }
            out
        }
        TableValue::Declined(declined) => {
            let items = |items: &[([u8; 32], Vec<u8>)]| {
                Json::Array(
                    items
                        .iter()
                        .map(|(device, item)| json!([hex(device), hex(item)]))
                        .collect(),
                )
            };
            let mut out = json!({
                "1": declined.requests.iter().map(|r| json!([
                    hex(r.request),
                    [r.member.0, hex(r.member.1)],
                    items(&r.items),
                ])).collect::<Vec<_>>(),
                "2": declined.grants.iter().map(hex).collect::<Vec<_>>(),
                "4": declined.since,
            });
            if let Some((outcome, at)) = declined.settled {
                out["5"] = json!([outcome.code(), at]);
            } else {
                out["3"] = Json::Array(
                    declined
                        .devices
                        .iter()
                        .map(|d| json!([hex(d.device), hex(d.ed), hex(&d.mldsa), hex(&d.xwing)]))
                        .collect(),
                );
            }
            if !declined.peers.is_empty() {
                out["6"] = json!(declined.peers);
            }
            out
        }
        TableValue::Hold(hold) => {
            let mut out = json!({"1": hold.since});
            if hold.was_forgotten {
                out["2"] = json!(1);
            }
            if let Some(with) = &hold.with {
                out["3"] = hex(with);
            }
            out
        }
        TableValue::Leave(leave) => {
            let mut out = json!({"2": leave.since, "4": [leave.member.0, hex(leave.member.1)]});
            if leave.acted_on() {
                out["3"] = json!(1);
            } else {
                out["1"] = Json::Array(
                    leave
                        .items
                        .iter()
                        .map(|(device, item)| json!([hex(device), hex(item)]))
                        .collect(),
                );
            }
            out
        }
        TableValue::Announced(key) => hex(key),
        TableValue::Event(event) => {
            let mut out = json!({
                "1": hex(&event.signed),
                "2": event.state.code(),
                "3": event.flags,
            });
            if let Some(class) = &event.class {
                out["4"] = json!(class);
            }
            if let Some(first) = &event.first_sight {
                out["5"] = reading(first);
            }
            if let Some(frozen) = &event.frozen {
                out["6"] = Json::Array(
                    frozen
                        .capabilities
                        .iter()
                        .map(|(name, mode)| json!([name, mode]))
                        .collect(),
                );
                if !frozen.attribution.is_empty() {
                    out["7"] = Json::Array(
                        frozen
                            .attribution
                            .iter()
                            .map(|(kind, id, label)| match label {
                                Some(label) => json!([kind, hex(id), label]),
                                None => json!([kind, hex(id)]),
                            })
                            .collect(),
                    );
                }
                if !frozen.voided_by.is_empty() {
                    out["8"] = ids(&frozen.voided_by);
                }
            }
            out
        }
        TableValue::Object(bytes) | TableValue::Host(bytes) | TableValue::Endpoint(bytes) => {
            hex(bytes)
        }
        TableValue::Held(held) => {
            json!({"1": hex(&held.token), "2": held.size, "3": hex(&held.stamp)})
        }
        TableValue::Peers(peers) => {
            let mut out = json!({});
            if !peers.hints.is_empty() {
                out["1"] = json!(peers.hints);
            }
            if let Some(home) = &peers.home {
                out["2"] = json!(home);
            }
            out
        }
        TableValue::Key(KeyValue::Bundle(bundle)) => {
            let mut out = json!({});
            for (name, slot) in [
                ("content", &bundle.content),
                ("upload", &bundle.upload),
                ("grant", &bundle.grant),
            ] {
                if let Some(secret) = slot {
                    out[name] = hex(secret.expose());
                }
            }
            out
        }
        TableValue::Key(KeyValue::BodyKey(body)) => json!({
            "source": if body.handed_by.is_some() { 2 } else { 1 },
            "body_key": hex(body.key.expose()),
            "handed_by": body.handed_by.map_or(Json::Null, hex),
        }),
        TableValue::Key(KeyValue::RecordKey(record)) => json!({
            "source": if record.handed { 2 } else { 1 },
            "record_key": hex(record.key.expose()),
        }),
        TableValue::Dropped(origin) => match origin {
            DroppedOrigin::Held { kind, height, gave } => {
                let mut out = json!({"1": 1, "2": kind});
                if let Some(height) = height {
                    out["3"] = json!(height);
                }
                if let Some(gave) = gave {
                    out["4"] = Json::Array(gave.iter().map(|id| hex(id.0)).collect());
                }
                out
            }
            DroppedOrigin::Missing => json!({"1": 2}),
        },
        TableValue::Retention(retention) => match retention {
            frasil_store::tables::Retention::Kept => json!({"1": 1}),
            frasil_store::tables::Retention::Cached { read } => json!({"1": 2, "2": read}),
            frasil_store::tables::Retention::Put { keep: false } => json!({"1": 3}),
            frasil_store::tables::Retention::Put { keep: true } => json!({"1": 3, "3": 1}),
        },
        TableValue::Welcome(welcome) => {
            let mut out = json!({
                "1": hex(welcome.event),
                "2": hex(&welcome.sealed),
                "3": welcome.since,
            });
            if !welcome.deposited.is_empty() {
                out["4"] = json!(welcome.deposited);
            }
            out
        }
        TableValue::Outbox(id) => hex(id),
        TableValue::Ack(heads) => ids(heads),
        TableValue::Listing(listing) => json!({"1": hex(&listing.served), "2": listing.at}),
        TableValue::State(state) => {
            let mut out = json!({});
            if let Some(heads) = &state.base_heads {
                out["1"] = ids(heads);
            }
            if let Some(stubs) = &state.base_stubs {
                out["2"] = Json::Array(stubs.iter().map(hex).collect());
            }
            if let Some(r) = &state.last_sync {
                out["3"] = reading(r);
            }
            if let Some(grants) = &state.left {
                out["4"] = ids(grants);
            }
            if state.personal {
                out["5"] = json!(1);
            }
            if let Some(entry) = &state.claiming {
                out["6"] = hex(entry);
            }
            if let Some(checkpoint) = &state.kept_checkpoint {
                out["7"] = hex(checkpoint);
            }
            if let Some(devices) = &state.erasing {
                out["9"] = Json::Array(
                    devices
                        .iter()
                        .map(|(id, key)| json!([hex(id), hex(key)]))
                        .collect(),
                );
            }
            if let Some(expressed) = &state.expressed_again {
                out["8"] = Json::Array(
                    expressed
                        .0
                        .iter()
                        .map(|(stream, incarnation)| json!([hex(stream), incarnation]))
                        .collect(),
                );
            }
            if state.fetches_from_peers {
                out["10"] = json!(1);
            }
            out
        }
        TableValue::Pseudonym(pseudonym) => {
            let mut out = json!({});
            if let Some(token) = &pseudonym.token {
                out["1"] = hex(token.expose());
            }
            if let Some((ed25519, mldsa)) = &pseudonym.seeds {
                out["2"] = hex(ed25519.expose());
                out["3"] = hex(mldsa.expose());
            }
            out
        }
        TableValue::Invite(record) | TableValue::Claim(record) => json!({
            "space": hex(record.space),
            "invite_entry": hex(record.invite_entry),
            "secret": hex(record.secret.expose()),
        }),
        TableValue::Replay(window) => json!({
            "epoch": window.epoch,
            "counter": window.counter,
            "window": window.window,
        }),
        TableValue::Vouched(person) => json!({ "person": hex(person) }),
        TableValue::KeySetWritten(seq) => json!({ "1": seq }),
        other => panic!("no vector shows {other:?}"),
    }
}
